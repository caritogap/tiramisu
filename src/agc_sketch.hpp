// AGC Sketch (Li et al., "AGC Sketch: An effective and accurate per-flow measurement to adapt flow size distribution",
// Computer Communications 221, 2024), from the authors' code (github.com/Future-Internet-Research-Lab-TJU/AGCSketch:
// agc.h, assault.h, guide_candidate.h, param.h; clone in ext/agcsketch) for flows given as dense ids. The published
// code does not run the algorithm it describes (see "Fixes"), so this is the intended algorithm, kept as close to it as
// possible.
//
// Assault (heavy) part: buckets (key, count); a flow hashes to slot i and probes i, i+1, i+2 (mod size):
//   key found -> count += 1; empty slot -> take it (count 1); else the packet goes to the guide-candidate part, and the
//   smallest of the three probed buckets is remembered.
// Guide-candidate (light) part, d = 2 hashes over P positions: a 2-bit guide per position gives its level g;
//   level 0: own 2-bit counter (max 3); level 1: 4-bit counter shared by positions 2k, 2k+1 (max 15);
//   level 2: 8-bit counter shared by positions 4k..4k+3 (max 255). Four equal arrays (guides, L0, L1, L2) of P/16
//   32-bit words each. Insert: if the two positions' levels differ only the lower-level one is updated, else both;
//   the counter at the position's level +1 if below its max, else the guide goes up and the wider counter is set to 4
//   (0 -> 1) or 16 (1 -> 2) by direct assignment (the authors' choice: it overwrites what a neighbour had there); a
//   level-2 counter saturates at 255. Light estimate = min over the d positions of the counter at its level.
// Swap: after a light insert, if the flow's light estimate >= 2 x the smallest probed heavy bucket, the flow takes
//   that bucket with count = its light estimate and the evicted (key, count) is written into the light part: at both
//   of its positions the guide is set to the smallest level whose max holds the count and that counter is set to it.
// Query: heavy count if the key is in one of its three slots, else the light estimate.
// Memory: heavy buckets 13 B key + 4 B count = 17 B (the authors charge 8 B); light part = light_ratio of the bytes
//   (authors' frequency.cpp: 50 KiB of 512 KiB = 0.09765625).
//
// Fixes to the published code: (1) insert updated local copies of the guide words, so guides never changed;
// (2) swap_insert assigned whole guide words (clearing 16 guides) with a stale shift; (3) the light query returned a
// member variable (the last value computed) instead of the min (its query0 has the min; we use that); (4) the heavy
// insert's wrap-around branch did not assign the slot, and its "smaller than min" test used a minimum never reset
// between packets, so most colliding packets fell off the end of the function (no return) and were lost; we reset the
// minimum per packet and send every non-matching packet to the light part; (5) the equal-level branch promoted at
// value + 1 < max, the other at value + 1 <= max; we use <= in both; (6) after a light insert the estimate compared
// with 2 x min is the light query (the code used the last updated position's counter).
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <functional>

#ifndef AGC_SKETCH_H
#define AGC_SKETCH_H

class AGCSketch {
public:
    static constexpr size_t HEAVY_BUCKET_BYTES = 17;
    static constexpr int D = 2, PROBE = 3;
    size_t nb = 0, P = 0, words = 0;
    uint64_t swaps = 0;

    AGCSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, double light_ratio = 50.0 / 512.0)
        : hash(std::move(hash)) {
        const size_t light = (size_t) (bytes * light_ratio);
        words = light / 16;               // 4 arrays of `words` 32-bit words
        P = words * 16;
        nb = (bytes - words * 16) / HEAVY_BUCKET_BYTES;
        key.assign(nb, EMPTY); cnt.assign(nb, 0);
        for (auto &a : arr) a.assign(words, 0);
    }
    size_t bytes_used() const { return nb * HEAVY_BUCKET_BYTES + words * 16; }

    void insert(uint32_t f) {
        const size_t h = hash(f, 0) % nb;
        size_t min_pos = 0; uint32_t min_val = UINT32_MAX;
        for (int i = 0; i < PROBE; i++) {
            const size_t p = (h + i) % nb;
            if (key[p] == f) { cnt[p]++; return; }
            if (key[p] == EMPTY) { key[p] = f; cnt[p] = 1; return; }
            if (cnt[p] < min_val) { min_val = cnt[p]; min_pos = p; }
        }
        light_insert(f);
        const uint32_t v = light_query(f);
        if (v >= 2ull * min_val) {
            const uint32_t ek = key[min_pos], ev = cnt[min_pos];
            key[min_pos] = f; cnt[min_pos] = v;
            light_set(ek, ev); swaps++;
        }
    }

    int64_t query(uint32_t f) const {
        const size_t h = hash(f, 0) % nb;
        for (int i = 0; i < PROBE; i++) { const size_t p = (h + i) % nb; if (key[p] == f) return cnt[p]; }
        return light_query(f);
    }

private:
    static constexpr uint32_t EMPTY = 0xffffffffu;
    static constexpr uint32_t MASK[3] = {3, 15, 255};
    std::function<uint32_t (uint32_t, int)> hash;
    std::vector<uint32_t> key, cnt;
    std::vector<uint32_t> arr[4];         // 0 guides (2-bit), 1 L0 (2-bit), 2 L1 (4-bit), 3 L2 (8-bit)

    size_t pos(uint32_t f, int j) const { return hash(f, 1 + j) % P; }
    uint32_t guide(size_t x) const { return (arr[0][x >> 4] >> ((x & 15) << 1)) & 3; }
    void set_guide(size_t x, uint32_t g) { uint32_t &w = arr[0][x >> 4]; const int s = (x & 15) << 1; w = (w & ~(3u << s)) | (g << s); }
    // field of the level-g counter of position x: word index and shift
    static void field(size_t x, uint32_t g, size_t &wi, int &s) {
        wi = x >> 4;
        if (g == 0) s = (int) ((x & 15) << 1);
        else if (g == 1) s = (int) (((x >> 1) & 7) << 2);
        else s = (int) (((x >> 2) & 3) << 3);
    }
    uint32_t get(size_t x, uint32_t g) const { size_t wi; int s; field(x, g, wi, s); return (arr[1 + g][wi] >> s) & MASK[g]; }
    void put(size_t x, uint32_t g, uint32_t v) {
        size_t wi; int s; field(x, g, wi, s); uint32_t &w = arr[1 + g][wi]; w = (w & ~(MASK[g] << s)) | (v << s);
    }
    void bump(size_t x) {
        const uint32_t g = guide(x), v = get(x, g);
        if (v + 1 <= MASK[g]) put(x, g, v + 1);
        else if (g < 2) { set_guide(x, g + 1); put(x, g + 1, g == 0 ? 4 : 16); }
    }
    void light_insert(uint32_t f) {
        const size_t x0 = pos(f, 0), x1 = pos(f, 1);
        const uint32_t g0 = guide(x0), g1 = guide(x1);
        if (g0 != g1) bump(g0 < g1 ? x0 : x1);
        else { bump(x0); if (x1 != x0) bump(x1); }
    }
    uint32_t light_query(uint32_t f) const {
        uint32_t v = UINT32_MAX;
        for (int j = 0; j < D; j++) { const size_t x = pos(f, j); v = std::min(v, get(x, guide(x))); }
        return v;
    }
    void light_set(uint32_t f, uint32_t v) {
        if (f == EMPTY) return;
        const uint32_t g = v <= 3 ? 0 : v <= 15 ? 1 : 2;
        v = std::min<uint32_t>(v, 255);
        for (int j = 0; j < D; j++) { const size_t x = pos(f, j); set_guide(x, g); put(x, g, v); }
    }
};

#endif
