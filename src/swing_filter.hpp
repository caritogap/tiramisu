// Swing Filter + Count-Min ("Swing Filter: A Low-overhead Filter with Larger Filtering Range for Network Traffic
// Measurement"; journal version "Compact Filters with Extended Filtering Range for Network Traffic Measurement",
// Swing-Size Filter), ported from the authors' code (github.com/wangzhaojie82/SwingFilter, clone ext/swingfilter:
// CPU Implementation/Python/filters/SwingFilter.py, Exp_Flow_Size_Estimation_.py, sketches/CountMin.py, and the C++
// CPU Implementation/Cpp/SwingFilter.cpp, CountMin.cpp, main.cpp) for flows given as dense ids.
//
// Memory: filter 33% of the bytes (main.cpp / Exp_Flow_Size_Estimation_.py: round(memory * 0.33)), Count-Min the rest.
// Filter: 2 layers of signed counters, 50% of the filter's bits each: layer 0 4-bit (-8..7), layer 1 8-bit
//   (-128..127); d = 3 positions per flow and layer: index_l(f, i) = H(f, i) % n_l (the same H for both layers).
// Packet t of flow f: i = t % d (C++: packet_id % d); for layer 0 then 1: j = index_l(f, i), s = sign_l(f, j) in
//   {+1, -1}; if counter + s stays in range: counter += s, done; else try the next layer. Both overflow -> the packet
//   goes to the Count-Min (4 rows x 32-bit, +1 on every row).
// Query: for layer 0 then 1: S = sum over i < d of counter[index_l(f, i)] * sign_l(f, index_l(f, i)); add S; if
//   S < d * max_positive_l the flow is small: stop (return the sum so far); else go on. Large after both layers:
//   + the Count-Min min.
// Departure: the C++ report multiplies by the 0/1 sign bit (`counters[i][j] * op_`, op_ in {0, 1}), dropping the
//   counters where the flow's sign is negative; the Python code and the design (signed cancellation) use +-1: we do.
// Hashes: hash(f, j): j = 0..2 positions (H(f, i)), 3 + layer: sign seed with the counter index, 8..11 CM rows.
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <functional>
#include <cmath>

#ifndef SWING_FILTER_H
#define SWING_FILTER_H

class SwingFilterSketch {
public:
    static constexpr int D = 3, CM_D = 4;
    static constexpr int BITS[2] = {4, 8}, MAXP[2] = {7, 127}, MINN[2] = {-8, -128};
    size_t n[2] = {0, 0}, cm_w = 0;
    uint64_t t = 0, to_cm = 0;
    // diagnostics (optional, track = true): per flow, packets recorded in layer 2 and in the CM
    bool track = false; std::vector<uint32_t> n_l2, n_cm;
    void note(std::vector<uint32_t> &v, uint32_t f) { if (f >= v.size()) v.resize((size_t) f * 2 + 1024, 0); v[f]++; }

    SwingFilterSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, double filter_share = 0.33)
        : hash(std::move(hash)) {
        const size_t fbits = (size_t) std::llround(bytes * filter_share) * 8, b0 = (size_t) std::llround(fbits * 0.5);
        n[0] = b0 / BITS[0]; n[1] = (fbits - b0) / BITS[1];
        cm_w = (bytes - fbits / 8) / (4 * CM_D);
        c[0].assign(n[0], 0); c[1].assign(n[1], 0); cm.assign((size_t) CM_D * cm_w, 0);
    }
    size_t bytes_used() const { return (n[0] * BITS[0] + n[1] * BITS[1] + 7) / 8 + (size_t) CM_D * cm_w * 4; }

    void insert(uint32_t f) {
        const int i = (int) (t++ % D);
        const uint32_t h = hash(f, i);
        for (int l = 0; l < 2; l++) {
            const size_t j = h % n[l];
            const int s = sign(f, l, j), v = c[l][j] + s;
            if (v <= MAXP[l] && v >= MINN[l]) { c[l][j] = (int8_t) v; if (track && l == 1) note(n_l2, f); return; }
        }
        to_cm++;
        if (track) note(n_cm, f);
        for (int r = 0; r < CM_D; r++) { uint32_t &x = cm[(size_t) r * cm_w + hash(f, 8 + r) % cm_w]; if (x != UINT32_MAX) x++; }
    }

    // the query's parts: s[0] = layer-1 sum, s[1] = layer-2 sum, s[2] = CM min (-1 if not read)
    void parts(uint32_t f, int64_t s[3]) const {
        s[0] = s[1] = 0; s[2] = -1;
        for (int l = 0; l < 2; l++) for (int i = 0; i < D; i++) { const size_t j = hash(f, i) % n[l]; s[l] += (int64_t) c[l][j] * sign(f, l, j); }
        if (s[0] >= (int64_t) D * MAXP[0] && s[1] >= (int64_t) D * MAXP[1]) { uint32_t m = UINT32_MAX; for (int r = 0; r < CM_D; r++) m = std::min(m, cm[(size_t) r * cm_w + hash(f, 8 + r) % cm_w]); s[2] = m; }
    }
    uint32_t got(const std::vector<uint32_t> &v, uint32_t f) const { return f < v.size() ? v[f] : 0; }
    int64_t query(uint32_t f) const {
        int64_t est = 0;
        for (int l = 0; l < 2; l++) {
            int64_t S = 0;
            for (int i = 0; i < D; i++) { const size_t j = hash(f, i) % n[l]; S += (int64_t) c[l][j] * sign(f, l, j); }
            est += S;
            if (S < (int64_t) D * MAXP[l]) return est;
        }
        uint32_t m = UINT32_MAX;
        for (int r = 0; r < CM_D; r++) m = std::min(m, cm[(size_t) r * cm_w + hash(f, 8 + r) % cm_w]);
        return est + m;
    }

private:
    std::function<uint32_t (uint32_t, int)> hash;
    std::vector<int8_t> c[2];
    std::vector<uint32_t> cm;
    static uint64_t mix64(uint64_t x) { x += 0x9e3779b97f4a7c15ULL; x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL; x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL; return x ^ (x >> 31); }
    // sign of flow f at counter j of layer l (authors: hash of (label, counter index) parity)
    int sign(uint32_t f, int l, size_t j) const { return (mix64(((uint64_t) hash(f, 3 + l) << 32) ^ (uint64_t) j) & 1) ? -1 : 1; }
};

#endif
