// LogLog Filter + CU (LF+CU; "LogLog Filter: Filtering Cold Items within a Large Range over High Speed Data Streams",
// ICDE 2021), ported from the authors' code (github.com/ICDE2021/LogLogFilter, LogLogFilter/src: LF.h, LF_CUSketch.h,
// CUSketch.h, main.cpp; clone in ext/loglogfilter) for flows given as dense ids.
//
// Filter: w registers of NUM_BITS = 4 bits (values 0..threshold = 10), d = 3 index hashes.
// Packet of flow f (the t-th packet of the stream):
//   v = min of f's d registers. If v < threshold: F += 1 (packets absorbed by the filter); for each row i, g_i = the
//   number of leading zeros of a 32-bit random hash (P(g >= k) = 2^-k), capped at threshold; register_i =
//   max(register_i, g_i). Else the packet goes to the CU (+1).
// CU: one shared array of w_cu 32-bit counters, 3 hashes, conservative update (counter = max(counter, min + 1)).
// Query (LF_CUSketch.h): if min of the d registers < threshold ("cold"):
//     s = mean of the d registers; est = (w d / (w - d)) (2^s / PHI / d - F / w), PHI = 0.77351;
//     if est <= 0: est = 2^s / PHI / d.
//   else ("hot"): est = (w d / (w - d)) (2^threshold / PHI / d - F / w) + CU estimate.
// Memory (authors' charging): 4 bits per register, 4 B per CU counter. Authors' main.cpp: filter 1 MiB + CU 2 MiB,
// i.e. filter share 1/3 (default here).
//
// Fix: the authors draw g_i from ValueHash[i](key & timestamp) reading 12 bytes from a 4-byte variable (8 bytes of
//   stack contents), and `key & timestamp` (bitwise AND) repeats across packets; the design needs an independent
//   draw per packet and row: we hash (f, t, i). Hashes: hash(f, j): j = 0..2 register rows, 3..5 CU.
#include <cstdint>
#include <cstddef>
#include <cmath>
#include <vector>
#include <algorithm>
#include <functional>

#ifndef LOGLOG_FILTER_H
#define LOGLOG_FILTER_H

class LogLogFilterSketch {
public:
    static constexpr int MAXD = 4, CU_D = 3, NUM_BITS = 4;
    int D = 3;  // registers per flow (authors: 3), 1..MAXD
    static constexpr double PHI = 0.77351;
    int threshold;
    bool authors_seed = false;  // the authors' draw: hash_i(f & t) (8 stack bytes they also read taken as 0)
    size_t w = 0, cu_w = 0;
    uint64_t F = 0, t = 0, cu_pkts = 0;

    LogLogFilterSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, double filter_share = 1.0 / 3,
                       int threshold = 10, int d = 3)
        : D(std::min(std::max(d, 1), MAXD)), threshold(threshold), hash(std::move(hash)) {
        const size_t fb = (size_t) std::floor(bytes * filter_share);
        w = fb * 8 / NUM_BITS;
        cu_w = (bytes - fb) / 4;
        L.assign(w, 0); cu.assign(cu_w, 0);
    }
    size_t bytes_used() const { return (w * NUM_BITS + 7) / 8 + cu_w * 4; }

    void insert(uint32_t f) {
        size_t idx[MAXD]; int v = 1 << 30;
        for (int i = 0; i < D; i++) { idx[i] = hash(f, i) % w; v = std::min<int>(v, L[idx[i]]); }
        if (v < threshold) {
            F++;
            for (int i = 0; i < D; i++) {
                const uint32_t r = authors_seed ? (uint32_t) (mix64(((uint64_t) (f & (uint32_t) t) << 8) | (uint64_t) (i + 1)) >> 32)
                                                : (uint32_t) (mix64(((uint64_t) f << 32) ^ (t * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t) (i + 1) << 60)) >> 32);
                const int g = std::min<int>(r == 0 ? 32 : __builtin_clz(r), threshold);
                if (L[idx[i]] < g) L[idx[i]] = (uint8_t) g;
            }
        } else { cu_add(f); cu_pkts++; }
        t++;
    }

    double query(uint32_t f) const {
        int v = 1 << 30; double s = 0;
        for (int i = 0; i < D; i++) { const int x = L[hash(f, i) % w]; v = std::min(v, x); s += x; }
        const double k = (double) (w * D) / (double) (w - D);
        if (v < threshold) {
            s /= D;
            const double e = k * (std::pow(2.0, s) / PHI / D - (double) F / w);
            return e > 0 ? e : std::pow(2.0, s) / PHI / D;
        }
        return k * (std::pow(2.0, threshold) / PHI / D - (double) F / w) + (double) cu_query(f);
    }
    bool hot(uint32_t f) const { int v = 1 << 30; for (int i = 0; i < D; i++) v = std::min<int>(v, L[hash(f, i) % w]); return v >= threshold; }
    // fraction of registers at each value 0..threshold
    std::vector<double> register_hist() const {
        std::vector<double> h(threshold + 1, 0); for (auto x : L) h[x]++; for (auto &x : h) x /= (double) w; return h;
    }

private:
    std::function<uint32_t (uint32_t, int)> hash;
    std::vector<uint8_t> L;
    std::vector<uint32_t> cu;
    static uint64_t mix64(uint64_t x) { x += 0x9e3779b97f4a7c15ULL; x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL; x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL; return x ^ (x >> 31); }
    void cu_add(uint32_t f) {
        size_t idx[CU_D]; uint32_t m = UINT32_MAX;
        for (int i = 0; i < CU_D; i++) { idx[i] = hash(f, MAXD + i) % cu_w; m = std::min(m, cu[idx[i]]); }
        for (int i = 0; i < CU_D; i++) cu[idx[i]] = std::max(cu[idx[i]], m + 1);
    }
    uint32_t cu_query(uint32_t f) const {
        uint32_t m = UINT32_MAX; for (int i = 0; i < CU_D; i++) m = std::min(m, cu[hash(f, MAXD + i) % cu_w]); return m;
    }
};

#endif
