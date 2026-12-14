// SALSA Count Sketch (Ben Basat et al., "SALSA: Self-Adjusting Lean Streaming Analytics", ICDE 2021, Sec. V "Count
// Sketch (CS)"), written from the paper for use as the big sketch (thresholdhh -B salsacs@BYTES).
//
// d rows of w counters. A counter starts at s = 8 bits in sign-magnitude form (the paper: sign-magnitude makes the
// overflow event sign-symmetric, which keeps the sketch unbiased); a counter of s * 2^l bits holds |v| <= 2^(s 2^l - 1) - 1
// (127, 32767, 2^31 - 1, 2^63 - 1). An update that would exceed that merges the counter with its aligned neighbour block
// of the same size by SUM-merge (max-merge is not valid with signed values): the new block of 2^(l+1) slots holds the
// counter's value plus the values of every counter in the neighbour block; repeated until the value fits (8 -> 16 ->
// 32 -> 64 bits; the paper's main variant stops at 32, 64 is a safety level). Updates are signed and weighted, so
// deletions (negative updates) work; merges are never undone. Row r: column col(r), sign sg(r) = +-1; a flow's estimate
// in a row is sg(r) times the value of the block holding its column; the estimate is the median over rows (for even d
// the rounded mean of the two middle values, as our CountSketchFlex).
//
// Memory: 8 bits + 1 merge bit per counter (the paper's simple encoding; an aligned group of 8 counters needs 7 merge
// bits, so a group fits a 72-bit memory word); w = floor(bytes * 8 / (9 d)) rounded down to a multiple of 8.
// Simulation: values are kept as int64 at each block's first slot and a level per slot; the charged layout is above.
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <cmath>
#include <stdexcept>

#ifndef SALSA_CS_H
#define SALSA_CS_H

class SalsaCountSketch {
public:
    static constexpr int MAXLVL = 3;  // 8 << 3 = 64 bits
    size_t d, w;
    uint64_t merges = 0;

    SalsaCountSketch(size_t bytes, size_t rows = 4) : d(rows) {
        w = bytes * 8 / (9 * d) / 8 * 8;
        if (w < 8) throw std::invalid_argument("SalsaCountSketch: budget below 8 counters per row");
        val.assign(d * w, 0); lvl.assign(d * w, 0);
    }
    size_t memory_bytes() const { return (d * w * 9 + 7) / 8; }

    // add sg[r] * k to the counter of column col[r] in every row r (k may be negative)
    void update(const size_t *col, const int *sg, int64_t k) {
        if (!k) return;
        for (size_t r = 0; r < d; r++) add(r, col[r], sg[r] * k);
    }
    int64_t query(const size_t *col, const int *sg) const {
        int64_t v[16];
        for (size_t r = 0; r < d; r++) { const size_t i = r * w + col[r]; v[r] = sg[r] * val[block(i, lvl[i], r)]; }
        std::sort(v, v + d);
        return d % 2 ? v[d / 2] : (int64_t) std::llround((v[d / 2 - 1] + v[d / 2]) / 2.0);
    }
    // share of counters at each level (diagnostic)
    void level_shares(double out[MAXLVL + 1]) const {
        size_t h[MAXLVL + 1] = {0};
        for (uint8_t l : lvl) h[l]++;
        for (int l = 0; l <= MAXLVL; l++) out[l] = (double) h[l] / (double) lvl.size();
    }

private:
    std::vector<int64_t> val;   // value of each block, kept at the block's first slot (row-major, d x w)
    std::vector<uint8_t> lvl;   // level of the block holding each slot (0 = 8 bits ... 3 = 64 bits)

    static int64_t cap(int l) { return l >= MAXLVL ? INT64_MAX : ((int64_t) 1 << ((8 << l) - 1)) - 1; }
    // first slot (global index) of the level-l block holding global slot i of row r
    size_t block(size_t i, int l, size_t r) const { const size_t c = i - r * w; return r * w + (c & ~(((size_t) 1 << l) - 1)); }
    void add(size_t r, size_t c, int64_t k) {
        const size_t i = r * w + c;
        int l = lvl[i];
        size_t b = block(i, l, r);
        int64_t v = val[b] + k;
        while ((v > cap(l) || v < -cap(l)) && l < MAXLVL) {
            // sum-merge with the aligned neighbour block of 2^l slots (whatever levels its sub-blocks are at)
            const size_t n = (size_t) 1 << l, cb = b - r * w, nb = r * w + (cb ^ n);
            for (size_t k2 = nb; k2 < nb + n;) { const int lk = lvl[k2]; v += val[k2]; val[k2] = 0; k2 += (size_t) 1 << lk; }
            val[b] = 0;
            l++;
            b = block(i, l, r);
            for (size_t k2 = b; k2 < b + ((size_t) 1 << l); k2++) lvl[k2] = (uint8_t) l;
            merges++;
        }
        if (v > cap(l)) v = cap(l); else if (v < -cap(l)) v = -cap(l);  // only at 64 bits
        val[b] = v;
    }
};

#endif
