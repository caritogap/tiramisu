// Elastic Sketch (Yang et al., "Elastic Sketch: Adaptive and Fast Network-wide Measurements", SIGCOMM 2018; technical
// report and the authors' CPU code, github.com/BlockLiu/ElasticSketchCode, clone ext/elasticsketch:
// src/CPU/elastic/{param.h, HeavyPart-noSIMD.h, LightPart.h, ElasticSketch.h}), for flows given as dense ids with
// precomputed hashes. Where the paper and the code differ we follow the code (2026-12-10).
//
// Heavy part: B buckets of N entries (paper and code: 7 flows + one vote- per bucket; the code's 8th cell holds vote-).
// Each entry = (key, vote+, flag); each bucket also has one vote- counter.
// Packet of flow f, bucket b = H(f):
//   1. f is in b                           -> its vote+ += 1.
//   2. f is not in b, b has an empty entry -> (f, vote+ = 1, flag = 0) takes it.
//   3. b is full: vote- += 1; if vote- > lambda * (smallest vote+ in b) the smallest entry is ousted, f takes its
//      place with (vote+ = 1, flag = 1) and vote- is reset to 0 (code: JUDGE_IF_SWAP(min, guard) = guard > min << 3,
//      lambda = 8, strict; the paper writes vote-/vote+ >= lambda); otherwise f's packet goes to the light part (+1).
//      The ousted entry goes to the light part (code, ElasticSketch::insert): flag = 1 -> its vote+ is added to its
//      light counters; flag = 0 -> each counter becomes max(counter, min(vote+, 255)) (LightPart::swap_insert).
//      The paper's Case 4 adds vote+ in both cases (add_ousted = true: thresholdhh -E BYTES:paper).
// Light part: Count-Min of d rows of 8-bit counters saturating at 255 (paper's software setup and code: one row, one
// hash); adding n packets adds n to each of the flow's counters (capped). Query: f in the heavy part -> vote+ (+ the
// light estimate if flag = 1, i.e. f may have packets in the light part from before it entered); otherwise the light
// estimate (min of rows).
//
// Memory (charged as in the hardware layout): entry = 13-byte key + 4-byte vote+ (with the flag bit) = 17 B, plus 4 B
// of vote- per bucket; light counter = 1 B. heavy_frac of the bytes go to the heavy part (paper: 150 KB of the default
// 600 KB = 1/4), the rest to the light part.
//
// Hashes: hash(f, j) must return a 32-bit hash of flow f for j = 0 (bucket) and j = 1 .. d (light rows), independent.
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <functional>

#ifndef ELASTIC_PAPER_H
#define ELASTIC_PAPER_H

class ElasticPaper {
public:
    static constexpr size_t ENTRY_BYTES = 17, VOTE_NEG_BYTES = 4;
    size_t n_entries, buckets, light_d, light_w;
    double lambda;
    bool add_ousted = false;  // paper's Case 4: an ousted flag-0 entry adds vote+ (default: the code's max)
    uint64_t ousts = 0;  // entries ousted from the heavy part

    // bytes: total memory; n_entries: entries per bucket; heavy_frac: share of bytes for the heavy part; d: light rows
    ElasticPaper(size_t bytes, size_t n_entries, std::function<uint32_t (uint32_t, int)> hash,
                 double heavy_frac = 0.25, size_t d = 1, double lambda = 8.0, bool add_ousted = false)
        : n_entries(n_entries), light_d(d), lambda(lambda), add_ousted(add_ousted), hash(std::move(hash)) {
        size_t bucket_bytes = ENTRY_BYTES * n_entries + VOTE_NEG_BYTES;
        buckets = std::max<size_t>(1, (size_t) (heavy_frac * (double) bytes) / bucket_bytes);
        light_w = (bytes - buckets * bucket_bytes) / d;
        key.assign(buckets * n_entries, EMPTY);
        pos.assign(buckets * n_entries, 0);
        flag.assign(buckets * n_entries, 0);
        neg.assign(buckets, 0);
        light.assign(light_d * light_w, 0);
    }

    void insert(uint32_t f) {
        size_t bi = hash(f, 0) % buckets, b = bi * n_entries;
        size_t empty = SIZE_MAX, mn = SIZE_MAX;
        for (size_t i = 0; i < n_entries; i++) {
            if (key[b + i] == f) { pos[b + i]++; return; }
            if (key[b + i] == EMPTY) { if (empty == SIZE_MAX) empty = i; }
            else if (mn == SIZE_MAX || pos[b + i] < pos[b + mn]) mn = i;
        }
        if (empty != SIZE_MAX) {
            key[b + empty] = f; pos[b + empty] = 1; flag[b + empty] = 0;
            return;
        }
        neg[bi]++;
        if ((double) neg[bi] > lambda * (double) pos[b + mn]) {
            if (!add_ousted && !flag[b + mn]) light_max(key[b + mn], pos[b + mn]); else light_add(key[b + mn], pos[b + mn]);
            key[b + mn] = f; pos[b + mn] = 1; flag[b + mn] = 1;
            neg[bi] = 0;
            ousts++;
        } else {
            light_add(f, 1);
        }
    }

    int64_t query(uint32_t f) const {
        size_t b = (hash(f, 0) % buckets) * n_entries;
        for (size_t i = 0; i < n_entries; i++)
            if (key[b + i] == f) return pos[b + i] + (flag[b + i] ? light_query(f) : 0);
        return light_query(f);
    }

private:
    static constexpr uint32_t EMPTY = 0xffffffffu;
    std::function<uint32_t (uint32_t, int)> hash;
    std::vector<uint32_t> key, pos, neg;
    std::vector<uint8_t> flag, light;
    void light_add(uint32_t f, uint32_t n) {
        for (size_t r = 0; r < light_d; r++) {
            uint8_t &c = light[r * light_w + hash(f, 1 + (int) r) % light_w];
            c = (uint8_t) std::min<uint32_t>(255, c + n);
        }
    }
    void light_max(uint32_t f, uint32_t n) {
        const uint8_t v = (uint8_t) std::min<uint32_t>(255, n);
        for (size_t r = 0; r < light_d; r++) { uint8_t &c = light[r * light_w + hash(f, 1 + (int) r) % light_w]; if (c < v) c = v; }
    }
    int64_t light_query(uint32_t f) const {
        int64_t m = 255;
        for (size_t r = 0; r < light_d; r++) m = std::min<int64_t>(m, light[r * light_w + hash(f, 1 + (int) r) % light_w]);
        return m;
    }
};

#endif
