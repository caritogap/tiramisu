// HeavySeparation (J. Lu, H. Chen, Z. Zhang, "HeavySeparation: A Generic framework for stream processing faster and
// more accurate", Computer Communications 223 (2024) 36-43), ported from the authors' code (github.com/luwangli/
// HeavySep_ano: HS3/HS-CU.h, HS3/HS-CM.h, Task_FlowFre/main.cpp; clone in ext/heavysep) for flows given as dense ids.
//
// Filter layer: hs_width buckets of SLOT slots (key, 32-bit word = 1-bit lock | 7-bit nvote | 24-bit pvote); a flow
//   hashes to one bucket (hash 0).
//   key in a slot -> pvote += 1 (stored);
//   else the slot with the smallest pvote (locked slots included) is the candidate, tmp = its pvote; if not locked,
//   with probability (beta / tmp)^alpha (>= 1 when tmp = 0, i.e. an empty slot) nvote += 1; then if nvote >= tmp the
//   packet's flow takes the slot (pvote 1, nvote 0; stored, the evicted count is discarded), else if nvote > 100 the
//   slot is locked (exclusive mode: nvote cleared, never voted on again);
//   not stored -> the packet goes to the sketch part: d = 3 rows of 10-bit counters (max 1023; an increment that
//   would reach 1024 is dropped); CU: standard conservative update, +1 on every one of the d counters equal to their
//   minimum (the paper, Sec. 2: "the CU sketch only increments the smallest counter(s)"; 2026-12-10); cu_first = true:
//   +1 on the first smallest counter only (the authors' code, HS-CU.h and their stand-alone cu.h); CM: +1 on all d.
// Query: pvote if the key is in its bucket, else the min of the d sketch counters.
// Defaults (paper and main.cpp): filter share 0.6, alpha 0.4, beta 1, 8 slots, d 3, hashes: filter = row 0's hash.
// Memory: filter slot 13 B key + 4 B = 17 B (the authors store a 4 B source IP); sketch 10 bits per counter.
//
// Fixes: the authors' HS-CM adds every sketch packet twice (`if (c + f < 1024) c += f; ... c += f;`), doubling the CM
//   estimates and bypassing the cap: we add once with the cap, as their HS-CU does. rand() -> std::mt19937 (seed 1).
// Paper vs code (we follow the code): the paper empties an evicted slot (the next packet takes it) and seems not to
//   send a packet that raised nvote to the sketch; the code gives the slot to the winning packet at once and sends
//   every non-stored packet to the sketch. The paper's lock threshold ("pvote large enough") is unspecified; the code
//   locks at nvote > 100.
#include <cstdint>
#include <cstddef>
#include <cmath>
#include <vector>
#include <random>
#include <functional>

#ifndef HEAVYSEP_SKETCH_H
#define HEAVYSEP_SKETCH_H

class HeavySepSketch {
public:
    size_t SLOT_BYTES;  // key bytes + 4
    int slots, d = 3;
    bool cm;
    bool cu_first = false;  // the authors' code's CU update (first minimum only); default: standard CU
    double alpha, beta;
    size_t hs_width = 0, w = 0;
    uint64_t evictions = 0, evicted_pkts = 0, overflow_pkts = 0, locks = 0, to_sketch = 0;  // to_sketch: packets sent to the sketch part

    HeavySepSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, bool cm = false, double ratio = 0.6,
                   double alpha = 0.4, double beta = 1, int slots = 8, size_t key_bytes = 13)
        : SLOT_BYTES(key_bytes + 4), slots(slots), cm(cm), alpha(alpha), beta(beta), hash(std::move(hash)), rng(1) {
        hs_width = (size_t) std::floor(bytes * ratio / (SLOT_BYTES * slots));
        w = (size_t) std::floor(bytes * (1 - ratio) * 8 / (10.0 * d));
        key.assign(hs_width * slots, EMPTY); word.assign(hs_width * slots, 0);
        sk.assign((size_t) d * w, 0);
    }
    size_t bytes_used() const { return hs_width * slots * SLOT_BYTES + ((size_t) d * w * 10 + 7) / 8; }

    void insert(uint32_t f) {
        const size_t b = (size_t) (hash(f, 0) % hs_width) * slots;
        for (int i = 0; i < slots; i++) if (key[b + i] == f) { word[b + i]++; return; }
        size_t pos = b; uint32_t mn = UINT32_MAX;
        for (int i = 0; i < slots; i++) { const uint32_t c = word[b + i] & PV; if (c < mn) { mn = c; pos = b + i; } }
        const uint32_t tmp = mn;
        if (U(rng) < std::pow(beta / tmp, alpha) && (word[pos] >> 31) == 0) {
            word[pos] += NV1;
            if ((word[pos] >> 24) >= tmp) {
                if (key[pos] != EMPTY) { evictions++; evicted_pkts += tmp; }
                key[pos] = f; word[pos] = 1; return;
            }
            if ((word[pos] >> 24) > 100) { word[pos] = (word[pos] & PV) | LOCK; locks++; }
        }
        sketch_add(f);
    }

    int64_t query(uint32_t f) const {
        const size_t b = (size_t) (hash(f, 0) % hs_width) * slots;
        for (int i = 0; i < slots; i++) if (key[b + i] == f) return word[b + i] & PV;
        uint32_t v = UINT32_MAX;
        for (int i = 0; i < d; i++) v = std::min<uint32_t>(v, sk[(size_t) i * w + hash(f, i) % w]);
        return v;
    }

private:
    static constexpr uint32_t EMPTY = 0xffffffffu, PV = 0x00ffffffu, NV1 = 0x01000000u, LOCK = 0x80000000u;
    std::function<uint32_t (uint32_t, int)> hash;
    std::vector<uint32_t> key, word;
    std::vector<uint16_t> sk;
    std::mt19937 rng;
    std::uniform_real_distribution<double> U{0.0, 1.0};

    void sketch_add(uint32_t f) {
        to_sketch++;
        if (cm) {
            for (int i = 0; i < d; i++) { uint16_t &c = sk[(size_t) i * w + hash(f, i) % w]; if (c + 1 < 1024) c++; else overflow_pkts++; }
            return;
        }
        if (!cu_first) {  // standard CU
            size_t ps[8]; uint32_t mv = UINT32_MAX;
            for (int i = 0; i < d; i++) { ps[i] = (size_t) i * w + hash(f, i) % w; mv = std::min<uint32_t>(mv, sk[ps[i]]); }
            if (mv + 1 >= 1024) { overflow_pkts++; return; }
            for (int i = 0; i < d; i++) if (sk[ps[i]] == mv) sk[ps[i]]++;
            return;
        }
        size_t mp = 0; uint32_t mv = 0;
        for (int i = 0; i < d; i++) { const size_t p = (size_t) i * w + hash(f, i) % w; if (i == 0 || sk[p] < mv) { mv = sk[p]; mp = p; } }
        if (sk[mp] + 1 < 1024) sk[mp]++; else overflow_pkts++;
    }
};

#endif
