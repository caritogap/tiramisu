// ReliableSketch (Wu et al., "Approaching 100% Confidence in Stream Summary through ReliableSketch", arXiv 2406.00376,
// 2024) with its mice filter, as the authors' CPU code (github.com/ReliableSketch/ReliableSketch, CPU/src/sketch/rs.cpp,
// insert(v) for one packet, query_freq), for flows given as dense ids. Defaults = paper Sec. 6.1 = code main.cpp:
// mice filter 20% of the bytes, 2 hashes, 2-bit counters (threshold 3); R_w = 2, R_lambda = 2.5, up to 20 layers,
// user-defined error threshold Lambda = 25 (the layers get Lambda - 3 = 22, split as below).
//
// Mice filter (MF): 2 rows of 2-bit counters, conservative update (only the flow's minimum counters are raised),
// saturating at 3. While the flow's minimum is below 3 the packet stays in the MF.
// Layers (error-sensible buckets): layer i has w_i buckets (ID, YES, NO, locked) and threshold lambda_i;
// w_{i+1} = ceil(w_i / R_w), lambda_0 = ceil(22 / R_lambda * (R_lambda - 1)) = 14, lambda_{i+1} = floor(lambda_i / R_lambda)
// (14, 5, 2, 0, 0, ...); a layer exists while w_i >= 1 and lambda_i >= 0; w_0 is the largest that fits the bytes.
// Packet of f past the MF, layer by layer: bucket b = h_i(f); if b is locked and its ID is not f, go to the next layer;
// otherwise, if YES <= NO, f takes the bucket (ID = f); then YES += 1 if ID = f, else NO += 1 and the bucket locks when
// NO >= lambda_i; stop. A packet that passes every layer (all locked by other flows) is dropped ("out of control").
// Query: MF minimum if below 3; else 3 + over the layers, for each bucket locked by another flow add its NO and go on;
// at the first other bucket add YES if its ID is f, else NO, and stop (sum so far if every layer is locked).
//
// Memory: paper bucket = 32-bit YES + 16-bit NO + 32-bit ID = 10 B (the code's RS_BUCKET_SIZE). We charge the ID as a
// 13-byte 5-tuple key: 19 B per bucket. MF counters 2 bits. Departures: empty buckets are marked by an EMPTY id (the
// code uses id 0); hashes are ours (hash(f, j): j = 0, 1 MF rows, 2 + i layer i).
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <functional>
#include <cmath>

#ifndef RELIABLE_SKETCH_H
#define RELIABLE_SKETCH_H

class ReliableSketch {
public:
    static constexpr size_t BUCKET_BYTES = 19, MF_HASH = 2;
    static constexpr int MAX_LEVELS = 20;
    int mf_thr, levels = 0;
    double rw, rl;
    size_t mf_w = 0;                 // MF counters per row
    std::vector<size_t> w;           // buckets per layer
    std::vector<int> lam;            // threshold per layer
    uint64_t out_of_control = 0;     // packets that passed every layer

    ReliableSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, int Lambda = 25, double mem_ratio = 0.2,
                   int mf_threshold = 3, double rw = 2.0, double rl = 2.5)
        : mf_thr(mf_threshold), rw(rw), rl(rl), hash(std::move(hash)) {
        int mf_bits = 1;
        while ((1 << mf_bits) - 1 < mf_thr) mf_bits++;  // ceil(log2(threshold + 1)) bits; 2 for 3 (code: ceil(log2 3))
        const double mf_mem = (double) bytes * mem_ratio, rs_mem = (double) bytes - mf_mem;
        mf_w = (size_t) (mf_mem * 8 / mf_bits) / MF_HASH;
        mfb = mf_bits;
        lam0 = (int) std::ceil((double) (Lambda - mf_thr) / rl * (rl - 1));
        // largest w_0 whose layers fit in rs_mem (the code's binary search)
        size_t lo = 0, hi = (size_t) (rs_mem / BUCKET_BYTES), w0 = 0;
        while (lo <= hi) { size_t mid = (lo + hi) / 2; if (layers_mem(mid) <= rs_mem) { w0 = mid; lo = mid + 1; } else { if (!mid) break; hi = mid - 1; } }
        size_t now = w0; int err = lam0;
        for (int i = 0; i < MAX_LEVELS && now >= 1 && err >= 0; i++) {
            w.push_back(now); lam.push_back(err);
            now = (size_t) std::ceil((double) now / rw); err = (int) std::floor((double) err / rl);
        }
        levels = (int) w.size();
        mf.assign(MF_HASH * mf_w, 0);
        for (int i = 0; i < levels; i++) { off.push_back(id.size()); id.resize(id.size() + w[i], EMPTY); }
        yes.assign(id.size(), 0); no.assign(id.size(), 0); locked.assign(id.size(), 0);
    }
    size_t bytes_used() const {
        size_t b = 0; for (size_t x : w) b += x * BUCKET_BYTES;
        return b + (MF_HASH * mf_w * mfb + 7) / 8;
    }

    void insert(uint32_t f) {
        if (mf_w) {
            uint8_t *c[MF_HASH]; int m = mf_thr;
            for (size_t j = 0; j < MF_HASH; j++) { c[j] = &mf[j * mf_w + hash(f, (int) j) % mf_w]; m = std::min<int>(m, *c[j]); }
            if (m < mf_thr) { for (size_t j = 0; j < MF_HASH; j++) if (*c[j] == m) *c[j] = (uint8_t) std::min(m + 1, mf_thr); return; }
        }
        for (int i = 0; i < levels; i++) {
            const size_t b = off[i] + hash(f, 2 + i) % w[i];
            bool match = id[b] == f;
            if (locked[b] && !match) continue;
            if (yes[b] <= no[b]) { id[b] = f; match = true; }
            if (match) yes[b]++;
            else if (++no[b] >= (uint32_t) lam[i]) locked[b] = 1;
            return;
        }
        out_of_control++;
    }

    int64_t query(uint32_t f) const {
        int64_t sum = 0;
        if (mf_w) {
            int m = mf_thr;
            for (size_t j = 0; j < MF_HASH; j++) m = std::min<int>(m, mf[j * mf_w + hash(f, (int) j) % mf_w]);
            if (m < mf_thr) return m;
            sum += mf_thr;
        }
        for (int i = 0; i < levels; i++) {
            const size_t b = off[i] + hash(f, 2 + i) % w[i];
            const bool match = id[b] == f;
            const int64_t est = match ? yes[b] : no[b];
            if (locked[b] && !match) { sum += est; continue; }
            return sum + est;
        }
        return sum;
    }

private:
    static constexpr uint32_t EMPTY = 0xffffffffu;
    std::function<uint32_t (uint32_t, int)> hash;
    int mfb = 2, lam0 = 0;
    std::vector<uint8_t> mf, locked;
    std::vector<uint32_t> id, yes, no;
    std::vector<size_t> off;

    double layers_mem(size_t w0) const {
        double s = 0; size_t now = w0; int err = lam0;
        for (int i = 0; i < MAX_LEVELS && now >= 1 && err >= 0; i++) {
            s += (double) now * BUCKET_BYTES;
            now = (size_t) std::ceil((double) now / rw); err = (int) std::floor((double) err / rl);
        }
        return s;
    }
};

#endif
