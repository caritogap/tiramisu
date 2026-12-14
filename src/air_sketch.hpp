// Air Sketch (Ma et al., "Air Sketch: A Fast and Accurate Traffic Measurement Sketch with Multi-Class Overflow",
// Electronics 14(11) 2143, 2025; paper in electronics-14-02143-v2.pdf, no public code: "Data are contained within the
// article") implemented from Algorithms 1 and 2 and Section 3, for flows given as dense ids.
//
// Small part: CU sketch, d rows x w0 counters of 8 bits (T0 = 255). L1: w1 buckets (flowID, Val_E 16-bit, Val_C
// 16-bit; T1 = 65535), probed at h_i(f) % w1, i = 1..d. L2: w2 buckets (flowID, Val_E 32-bit) at h_1(f) % w2 with linear
// traversal. Global hashes: the same h_i index CU row i and L1.
// Insert (Algorithm 1):
//   L1: the first i with L1[h_i].flowID = f gives match = Val_E, and Val_E += 1 if match < T1 (no match: T1 + 1);
//   match = T1 - 1 (L1 counter just reached T1): put (f, T1) into an empty L2 slot;
//   match = T1 (already overflowed): L2 count of f += 1;
//   no match: cu = min of the d CU counters;
//     cu < T0: conservative update (+1 on the minimum counters); if cu + 1 = T0 (just overflowed): if one of the d L1
//       buckets is empty, it gets (f, Val_E = 1), else +1 on the minimum of their Val_C (conservative update);
//     cu = T0 (overflowed before): emin = min Val_E of the d buckets (bucket j), cmin = min Val_C; conservative update
//       of Val_C; if (cmin + 1) / emin > lambda (1.2): bucket j gets (f, cmin + 1) and the d Val_C of the evicted flow
//       are assigned emin. An empty bucket among the d counts as emin = 0 (taken, nothing evicted).
// Query (Algorithm 2): CU min if < T0; else L1: Val_E of f's bucket if present, else min Val_C; if < T1 return it
//   + T0 - 1; else L2 count of f + T0 - 1 if present, else T1 + T0 - 1.
// Memory: L1 bucket 13 B key + 2 + 2 = 17 B, L2 bucket 13 + 4 = 17 B, CU 1 B per counter. Paper defaults: d = 3,
//   lambda = 1.2, L1 115 KB, L2 1 KB (totals 400-900 KB; CU gets the rest).
// Reading choices (the pseudocode is ambiguous): the `break` of Algorithm 1 line 17 ends the L1 scan on a match; Val_C
// saturates at 65535; the evicted flow's Val_C are overwritten with emin as written (not max-ed); L2 full -> the flow
// stays at T1 in L1.
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <functional>

#ifndef AIR_SKETCH_H
#define AIR_SKETCH_H

class AirSketch {
public:
    static constexpr size_t L1_BUCKET = 17, L2_BUCKET = 17;
    static constexpr uint32_t T0 = 255, T1 = 65535;
    int d;
    double lambda;
    size_t w0 = 0, w1 = 0, w2 = 0;
    uint64_t replacements = 0, l2_full = 0;

    AirSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, size_t l1_bytes = 115 * 1024,
              size_t l2_bytes = 1024, int d = 3, double lambda = 1.2)
        : d(d), lambda(lambda), hash(std::move(hash)) {
        w1 = l1_bytes / L1_BUCKET; w2 = std::max<size_t>(1, l2_bytes / L2_BUCKET);
        w0 = (bytes - w1 * L1_BUCKET - w2 * L2_BUCKET) / d;
        cu.assign((size_t) d * w0, 0);
        id1.assign(w1, EMPTY); ve1.assign(w1, 0); vc1.assign(w1, 0);
        id2.assign(w2, EMPTY); ve2.assign(w2, 0);
    }
    size_t bytes_used() const { return (size_t) d * w0 + w1 * L1_BUCKET + w2 * L2_BUCKET; }

    void insert(uint32_t f) {
        uint32_t h[8]; for (int i = 0; i < d; i++) h[i] = hash(f, i);
        // L1
        for (int i = 0; i < d; i++) {
            const size_t b = h[i] % w1;
            if (id1[b] != f) continue;
            const uint32_t match = ve1[b];
            if (match < T1) ve1[b] = match + 1;
            if (match == T1 - 1) l2_put(f, h[0], T1);
            else if (match == T1) l2_add(f, h[0]);
            return;
        }
        // CU
        uint32_t cmin = UINT32_MAX;
        for (int i = 0; i < d; i++) cmin = std::min<uint32_t>(cmin, cu[(size_t) i * w0 + h[i] % w0]);
        if (cmin < T0) {
            for (int i = 0; i < d; i++) { uint8_t &c = cu[(size_t) i * w0 + h[i] % w0]; if (c == cmin) c = (uint8_t) (cmin + 1); }
            if (cmin + 1 == T0) {   // just overflowed: an empty L1 bucket, else Val_C
                for (int i = 0; i < d; i++) { const size_t b = h[i] % w1; if (id1[b] == EMPTY) { id1[b] = f; ve1[b] = 1; return; } }
                vc_update(h);
            }
            return;
        }
        // overflowed before: candidate in L1
        size_t j = 0; uint32_t emin = UINT32_MAX, vmin = UINT32_MAX;
        for (int i = 0; i < d; i++) {
            const size_t b = h[i] % w1;
            const uint32_t e = id1[b] == EMPTY ? 0 : ve1[b];
            if (e < emin) { emin = e; j = b; }
            vmin = std::min<uint32_t>(vmin, vc1[b]);
        }
        vc_update(h);
        if (emin == 0 || (double) (vmin + 1) / emin > lambda) {
            const uint32_t ef = id1[j];
            id1[j] = f; ve1[j] = std::min<uint32_t>(vmin + 1, T1);
            if (ef != EMPTY) {
                replacements++;
                for (int i = 0; i < d; i++) vc1[hash(ef, i) % w1] = (uint16_t) std::min<uint32_t>(emin, 65535);
            }
        }
    }

    int64_t query(uint32_t f) const {
        uint32_t h[8]; for (int i = 0; i < d; i++) h[i] = hash(f, i);
        uint32_t r0 = UINT32_MAX;
        for (int i = 0; i < d; i++) r0 = std::min<uint32_t>(r0, cu[(size_t) i * w0 + h[i] % w0]);
        if (r0 < T0) return r0;
        int64_t r1 = -1;
        for (int i = 0; i < d; i++) { const size_t b = h[i] % w1; if (id1[b] == f) { r1 = ve1[b]; break; } }
        if (r1 < 0) { uint32_t m = UINT32_MAX; for (int i = 0; i < d; i++) m = std::min<uint32_t>(m, vc1[h[i] % w1]); r1 = m; }
        if (r1 < T1) return r1 + T0 - 1;
        for (size_t k = 0; k < w2; k++) { const size_t b = (h[0] + k) % w2; if (id2[b] == f) return (int64_t) ve2[b] + T0 - 1; if (id2[b] == EMPTY) break; }
        return (int64_t) T1 + T0 - 1;
    }

private:
    static constexpr uint32_t EMPTY = 0xffffffffu;
    std::function<uint32_t (uint32_t, int)> hash;
    std::vector<uint8_t> cu;
    std::vector<uint32_t> id1, id2, ve2;
    std::vector<uint16_t> ve1, vc1;

    void vc_update(const uint32_t *h) {
        uint32_t m = UINT32_MAX;
        for (int i = 0; i < d; i++) m = std::min<uint32_t>(m, vc1[h[i] % w1]);
        if (m >= 65535) return;
        for (int i = 0; i < d; i++) { uint16_t &c = vc1[h[i] % w1]; if (c == m) c = (uint16_t) (m + 1); }
    }
    void l2_put(uint32_t f, uint32_t h0, uint32_t v) {
        for (size_t k = 0; k < w2; k++) { const size_t b = (h0 + k) % w2; if (id2[b] == EMPTY) { id2[b] = f; ve2[b] = v; return; } }
        l2_full++;
    }
    void l2_add(uint32_t f, uint32_t h0) {
        for (size_t k = 0; k < w2; k++) { const size_t b = (h0 + k) % w2; if (id2[b] == f) { ve2[b]++; return; } if (id2[b] == EMPTY) return; }
    }
};

#endif
