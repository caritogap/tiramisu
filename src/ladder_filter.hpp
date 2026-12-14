// LadderFilter + CU Count-Min (LaF-CU), as in the SieveSketch authors' repository (github.com/aGGCat/SeiveSketch,
// src/LadderFilter.hpp, src/LaF_CU.hpp, Experiments/5.2_Frequency_Estimation/main_laf.cpp), for flows given as dense
// ids. The original LadderFilter repository and paper text were not available to check (2026-11-16); parameters are
// those the SieveSketch authors used for their frequency-estimation comparison.
//
// Filter (10% of the bytes): two arrays of buckets, L1 (99% of the filter's buckets) and L2 (1%), each bucket an LRU
// queue of 8 cells (16-bit fingerprint, 8-bit counter saturating at 255) = 24 B per bucket.
// Packet of flow f (fingerprint fp(f) in 1..65535, bucket h1(f) in L1, h2(f) in L2):
//   1. fp in its L1 bucket: move the cell to the front (most recent), counter += 1 (cap 255); result = counter.
//   2. else fp in its L2 bucket: the same there.
//   3. else a free cell in the L1 bucket: f takes it at the front with counter 1.
//   4. else the least recent L1 cell is dequeued; if its counter >= thres2 (2) it is "promising" and moves to the
//      front of its L2 bucket (a free cell, else replacing that bucket's least recent cell, which is dropped); f takes
//      the freed L1 cell at the front with counter 1. A dropped or non-promising item's count is lost.
// The result r (the item's filter counter after this packet) decides what goes to the CU Count-Min (90% of the bytes,
// 3 rows of 32-bit counters, conservative update): r == thres1 (18) inserts 18 at once; r > thres1 inserts 1.
// Query: the CU estimate if non-zero, else the filter's counter for fp(f) (L1, then L2), else 0.
//
// Departures: the authors' code keys the filter by fingerprint only, so two flows with the same fingerprint in the same
// bucket share a cell; kept. Hashes are ours (hash(f, j): j = 0 fingerprint, 1 L1 bucket, 2 L2 bucket, 3..5 CU rows).
// Memory is charged as the authors do (3 B per cell, 4 B per CU counter); no keys are stored. The CU gets the bytes left
// after the filter's buckets (the authors give it 90% of the bytes, which with the rounded-up L2 count can exceed the
// budget by a few bytes).
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <functional>
#include <cmath>

#ifndef LADDER_FILTER_H
#define LADDER_FILTER_H

class LadderFilterSketch {
public:
    static constexpr int COLS = 8, CELL_BYTES = 3, CU_ROWS = 3;
    static constexpr uint32_t CMAX = 255;
    size_t b1, b2, cu_w;
    int thres1, thres2;

    LadderFilterSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, int filter_percent = 10,
                       int thres1 = 18, int thres2 = 2)
        : thres1(thres1), thres2(thres2), hash(std::move(hash)) {
        const double fb = (double) bytes * 0.01 * filter_percent, nb = fb / (COLS * CELL_BYTES);
        b1 = std::max<size_t>(1, (size_t) (nb * 0.99));
        b2 = std::max<size_t>(1, (size_t) std::ceil(nb * 0.01));
        cu_w = (bytes - std::min(bytes, (b1 + b2) * COLS * CELL_BYTES)) / (CU_ROWS * 4);  // the rest (authors: 90% of bytes)
        fp1.assign(b1 * COLS, 0); c1.assign(b1 * COLS, 0);
        fp2.assign(b2 * COLS, 0); c2.assign(b2 * COLS, 0);
        cu.assign(CU_ROWS * cu_w, 0);
    }
    size_t bytes_used() const { return (b1 + b2) * COLS * CELL_BYTES + CU_ROWS * cu_w * 4; }

    // diagnostics (optional): per flow, the count it sent to the CU (fwd)
    std::vector<uint32_t> fwd; bool track = false;
    void insert(uint32_t f) {
        const uint32_t r = filter_insert(f);
        if (r >= (uint32_t) thres1) {
            const uint32_t v = r == (uint32_t) thres1 ? (uint32_t) thres1 : 1;
            cu_update(f, v);
            if (track) { if (f >= fwd.size()) fwd.resize((size_t) f * 2 + 1024, 0); fwd[f] += v; }
        }
    }
    uint32_t forwarded(uint32_t f) const { return f < fwd.size() ? fwd[f] : 0; }

    int64_t query(uint32_t f) const {
        const int64_t c = cu_query(f);
        if (c != 0) return c;
        const uint16_t fp = fingerprint(f);
        size_t b = (hash(f, 1) % b1) * COLS;
        for (int i = 0; i < COLS; i++) if (fp1[b + i] == fp) return c1[b + i];
        b = (hash(f, 2) % b2) * COLS;
        for (int i = 0; i < COLS; i++) if (fp2[b + i] == fp) return c2[b + i];
        return 0;
    }

private:
    std::function<uint32_t (uint32_t, int)> hash;
    std::vector<uint16_t> fp1, fp2;
    std::vector<uint8_t> c1, c2;
    std::vector<uint32_t> cu;

    uint16_t fingerprint(uint32_t f) const { return (uint16_t) (hash(f, 0) % 0xFFFF + 1); }
    // move cell p of the bucket starting at b to the front, shifting cells 0..p-1 back by one
    static void to_front(std::vector<uint16_t> &fp, std::vector<uint8_t> &c, size_t b, int p) {
        for (int i = p; i > 0; i--) { std::swap(fp[b + i], fp[b + i - 1]); std::swap(c[b + i], c[b + i - 1]); }
    }
    uint32_t filter_insert(uint32_t f) {
        const uint16_t fp = fingerprint(f);
        const size_t x1 = (hash(f, 1) % b1) * COLS, x2 = (hash(f, 2) % b2) * COLS;
        for (int i = 0; i < COLS; i++)
            if (fp1[x1 + i] == fp) { to_front(fp1, c1, x1, i); if (c1[x1] < CMAX) c1[x1]++; return c1[x1]; }
        for (int i = 0; i < COLS; i++)
            if (fp2[x2 + i] == fp) { to_front(fp2, c2, x2, i); if (c2[x2] < CMAX) c2[x2]++; return c2[x2]; }
        for (int i = 0; i < COLS; i++)
            if (fp1[x1 + i] == 0) { to_front(fp1, c1, x1, i); fp1[x1] = fp; c1[x1] = 1; return 1; }
        // L1 bucket full: dequeue its least recent cell; a promising one moves to the front of its L2 bucket
        if (c1[x1 + COLS - 1] >= (uint32_t) thres2) {
            int p = COLS - 1;  // a free L2 cell, else the least recent one is replaced
            for (int i = 0; i < COLS; i++) if (fp2[x2 + i] == 0) { p = i; break; }
            to_front(fp2, c2, x2, p);
            fp2[x2] = fp1[x1 + COLS - 1]; c2[x2] = c1[x1 + COLS - 1];
        }
        to_front(fp1, c1, x1, COLS - 1);
        fp1[x1] = fp; c1[x1] = 1;
        return 1;
    }
    void cu_update(uint32_t f, uint32_t v) {
        size_t idx[CU_ROWS];
        uint32_t m = UINT32_MAX;
        for (int r = 0; r < CU_ROWS; r++) { idx[r] = r * cu_w + hash(f, 3 + r) % cu_w; m = std::min(m, cu[idx[r]]); }
        const uint64_t t = (uint64_t) m + v;
        for (int r = 0; r < CU_ROWS; r++) if (cu[idx[r]] < t) cu[idx[r]] = (uint32_t) std::min<uint64_t>(t, UINT32_MAX);
    }
    int64_t cu_query(uint32_t f) const {
        uint32_t m = UINT32_MAX;
        for (int r = 0; r < CU_ROWS; r++) m = std::min(m, cu[r * cu_w + hash(f, 3 + r) % cu_w]);
        return m;
    }
};

#endif
