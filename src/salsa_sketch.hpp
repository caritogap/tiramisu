// SalsaSketch: SALSA CUS (Ben Basat, Einziger, Mitzenmacher, Vargaftik, "SALSA: Self-Adjusting Lean Streaming
// Analytics", IEEE ICDE 2021, arXiv:2102.12531), for flows given as dense ids. Ported from the authors' code
// (github.com/SALSA-ICDE2021/SALSA, Salsa/SalsaCMSBaseline.cpp, class MaximumSalsaCUSBaseline).
//
// Variant: the paper applies SALSA to CMS, CUS and CS (+ UnivMon, AEE estimators, Cold Filter). For per-flow counts in a
//   Cash Register stream (+1 updates) the strongest one is SALSA CUS, which the paper requires to use max-merge (Thm
//   V.3; Sec. VI "in SALSA CUS, we need to use max-merging"). The authors' repository has, besides it:
//   SalsaCMSBaseline (CMS, sum merge), MaximumSalsaCMSBaseline (CMS, max merge; the README's "main class"),
//   FineGrainedSalsa* (s = 1/2/4/8-bit base counters), SalsaCMSSanity / SalsaAnalyticalErrorCMS (SALSA AEE: merging
//   combined with downsampling, i.e. estimators), smartSALSA.* (Smart/Fast/Stupid/StupiderEncodingSALSA: the < 0.6
//   bit/counter merge encodings of Appendix A), TangoCMS* (Tango: fine-grained merges to any multiple of s, Sec. IV).
//   We port MaximumSalsaCUSBaseline; conservative = false gives MaximumSalsaCMSBaseline (CMS + max merge).
//
// Parameters (paper Sec. VI "Sketch Configuration Parameters" = code): d = 4 rows; s = 8-bit base counters; simple
//   encoding with one merge bit per counter; counters double (8 -> 16 -> 32 -> 64 bits) by merging with the aligned
//   neighbouring block: counter i (level l, block i >> l) merges with block (i >> l) ^ 1; the 64-bit level is final.
// Merge bits (paper Sec. IV / Fig. 1, code log_counter_size): per aligned group of 16 counters a 16-bit word; the pair
//   <2k, 2k+1> merged -> bit 2k; quad <4k..4k+3> -> bit 4k+1; octet <8k..8k+7> -> bit 8k+3 (bits within the group).
//   Level of counter i: bit (i & 14) clear -> 8 bits; else bit ((i & 12) | 1) clear -> 16; else bit ((i & 8) | 3)
//   clear -> 32; else 64. A merged counter's value is stored little-endian in its aligned block's bytes.
// Update (CUS, +1): read the d counters, m = min; every counter equal to m becomes m + 1 (= max(c, m + 1)). If m + 1
//   does not fit the counter's size, the counter max-merges with its neighbour block, repeatedly, until it fits: the
//   merged value is max(m + 1, values of the absorbed counters) (the code writes 2^(8 2^l) directly, which is the same
//   since every absorbed counter is smaller). conservative = false: plain CMS, every row's counter += 1, same merge.
// Query: min over the d rows of the counter (at whatever level) holding the flow's index.
//
// Memory: every counter is charged 8 bits + 1 merge bit = 9 bits (as the paper charges, "we include the encoding
//   overheads"; the code allocates one uint16_t per 16 counters, 14 bits of which are used). w = counters per row =
//   floor(bytes * 8 / (9 d)) rounded down to a multiple of 16 (a full merge-bit word), so d * w * 9 / 8 <= bytes.
//
// Deviations from the authors' code / paper:
//   - Row width: paper and code use power-of-two widths ("for implementation efficiency") with index = hash & (w - 1);
//     we use the largest multiple of 16 that fits and index = hash % w, so the whole budget is used as for our other
//     baselines (a power of two would waste up to half the budget). pow2 = true restores the authors' widths.
//   - Hashes: hash(f, r) (row r = 0..d-1) instead of BobHash over the 13-byte 5-tuple with seeds seed*(7+r)+r+100.
//   - The 64-bit level saturates at 2^64 - 1 instead of wrapping (unreachable in practice).
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <functional>
#include <stdexcept>

#ifndef SALSA_SKETCH_H
#define SALSA_SKETCH_H

class SalsaSketch {
public:
    static constexpr int S = 8, MAXLVL = 3;  // base counter bits; largest level (8 << 3 = 64 bits)
    size_t d, w;
    bool cu;
    uint64_t merges = 0;  // number of merge operations (all levels, all rows)

    // hash(f, r): independent 32-bit hashes of flow f, r = 0..d-1 (one per row)
    SalsaSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, size_t rows = 4, bool conservative = true,
                bool pow2 = false)
        : d(rows), cu(conservative), hash(std::move(hash)) {
        w = bytes * 8 / (9 * d) / 16 * 16;
        if (pow2 && w) { size_t p = 16; while (p * 2 <= w) p *= 2; w = p; }
        if (w < 16) throw std::invalid_argument("SalsaSketch: budget below 16 counters per row");
        cnt.assign(d * w, 0);
        mrg.assign(d * (w / 16), 0);
        idx.resize(d); val.resize(d);
    }

    size_t memory_bytes() const { return (d * w * 9 + 7) / 8; }  // charged: 8-bit counters + 1 merge bit each

    void insert(uint32_t f) {
        if (!cu) {
            for (size_t r = 0; r < d; r++) {
                size_t i = hash(f, (int) r) % w;
                uint64_t v = read(r, i);
                if (v != UINT64_MAX) set(r, i, v + 1);
            }
            return;
        }
        uint64_t m = UINT64_MAX;
        for (size_t r = 0; r < d; r++) {
            idx[r] = hash(f, (int) r) % w;
            val[r] = read(r, idx[r]);
            m = std::min(m, val[r]);
        }
        if (m == UINT64_MAX) return;
        for (size_t r = 0; r < d; r++)
            if (val[r] == m) set(r, idx[r], m + 1);
    }

    // Weighted update with precomputed column indices (one per row, each < w), for use as a big sketch keyed by packets:
    // CUS: every counter below m + k is raised to m + k (m = min of the rows), the conservative update for weight k;
    // CMS: every counter += k. Same merging as insert().
    void insert_idx(const size_t *col, uint64_t k) {
        if (!k) return;
        uint64_t m = UINT64_MAX;
        for (size_t r = 0; r < d; r++) { idx[r] = col[r]; val[r] = read(r, idx[r]); m = std::min(m, val[r]); }
        if (!cu) { for (size_t r = 0; r < d; r++) set(r, idx[r], val[r] > UINT64_MAX - k ? UINT64_MAX : val[r] + k); return; }
        const uint64_t t = m > UINT64_MAX - k ? UINT64_MAX : m + k;
        for (size_t r = 0; r < d; r++) if (val[r] < t) set(r, idx[r], t);
    }
    int64_t query_idx(const size_t *col) const {
        uint64_t m = UINT64_MAX;
        for (size_t r = 0; r < d; r++) m = std::min(m, read(r, col[r]));
        return (int64_t) std::min<uint64_t>(m, INT64_MAX);
    }

    int64_t query(uint32_t f) const {
        uint64_t m = UINT64_MAX;
        for (size_t r = 0; r < d; r++) m = std::min(m, read(r, hash(f, (int) r) % w));
        return (int64_t) std::min<uint64_t>(m, INT64_MAX);
    }

    // level of counter i of row r: 0 = 8 bits, 1 = 16, 2 = 32, 3 = 64
    int level(size_t r, size_t i) const {
        uint16_t mw = mrg[r * (w / 16) + i / 16];
        size_t j = i & 15;
        if (!(mw >> (j & 14) & 1)) return 0;
        if (!(mw >> ((j & 12) | 1) & 1)) return 1;
        if (!(mw >> ((j & 8) | 3) & 1)) return 2;
        return 3;
    }
    uint64_t read(size_t r, size_t i) const { return read_block(r, i, level(r, i)); }

private:
    std::function<uint32_t (uint32_t, int)> hash;
    std::vector<uint8_t> cnt;    // d rows x w bytes
    std::vector<uint16_t> mrg;   // d rows x w/16 merge words
    std::vector<size_t> idx;
    std::vector<uint64_t> val;

    uint64_t read_block(size_t r, size_t i, int l) const {
        size_t n = (size_t) 1 << l, b = r * w + (i & ~(n - 1));
        uint64_t v = 0;
        for (size_t k = n; k-- > 0;) v = (v << 8) | cnt[b + k];  // little-endian
        return v;
    }
    void write_block(size_t r, size_t i, int l, uint64_t v) {
        size_t n = (size_t) 1 << l, b = r * w + (i & ~(n - 1));
        for (size_t k = 0; k < n; k++) { cnt[b + k] = (uint8_t) v; v >>= 8; }
    }
    static uint64_t cap(int l) { return l >= MAXLVL ? UINT64_MAX : (((uint64_t) 1 << (S << l)) - 1); }
    // max over all counters (at their own levels) inside the aligned block of 2^l base counters containing i
    uint64_t block_max(size_t r, size_t i, int l) const {
        size_t n = (size_t) 1 << l, b = i & ~(n - 1);
        uint64_t m = 0;
        for (size_t k = b; k < b + n;) {
            int lk = level(r, k);
            m = std::max(m, read_block(r, k, lk));
            k = (k & ~(((size_t) 1 << lk) - 1)) + ((size_t) 1 << lk);
        }
        return m;
    }
    // set counter i of row r to v, max-merging with neighbour blocks while v does not fit
    void set(size_t r, size_t i, uint64_t v) {
        int l = level(r, i);
        while (v > cap(l) && l < MAXLVL) {
            v = std::max(v, block_max(r, i, l + 1));  // max merge
            l++;
            size_t j = i & 15;
            uint16_t bit = (uint16_t) (1u << (l == 1 ? (j & 14) : l == 2 ? ((j & 12) | 1) : ((j & 8) | 3)));
            // every sub-block of the merged block is marked merged up to level l (as the code's recursive merges)
            uint16_t &mw = mrg[r * (w / 16) + i / 16];
            size_t n = (size_t) 1 << l, b = j & ~(n - 1);
            for (size_t k = b; k < b + n; k += 2) mw |= (uint16_t) (1u << (k & 14));
            if (l >= 2) for (size_t k = b; k < b + n; k += 4) mw |= (uint16_t) (1u << ((k & 12) | 1));
            mw |= bit;
            merges++;
        }
        write_block(r, i, l, std::min(v, cap(l)));
    }
};

#endif
