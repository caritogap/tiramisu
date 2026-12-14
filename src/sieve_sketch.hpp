// SieveSketch (Zhang, Xu, Tang, "SieveSketch: A Fine-grained and Adaptive Sketch Framework for Accurate Frequency
// Estimation", Proc. ACM Manag. Data 3(4), SIGMOD 2025, Article 264), for flows given as dense ids.
//
// Hot Part (HP): A arrays of WH entries (key, Vt, flag; WH = 7 with authors_code, else 8) + one vote- counter per array (vote replacement as in
//   Elastic, lambda = 8; the paper recommends vote replacement, Sec. 3.2 / 5.5).
// Cold Part (CP): L1 = w1 counters of delta1 = 4 bits (T1 = 15), k1 = 3 hashes, with adaptive scaling (sampling
//   probability p, Alg. 3: while more than Tx = 0.6321 w1 counters are non-zero, p /= 2 and every counter is halved);
//   L2 = w2 counters of delta2 = 8 bits (T2 = 255), k2 = 3 hashes, conservative update. L1 : L2 memory = 7 : 3.
// Warm Part (WP): Count-Min with d_wp rows (paper experiments: one row) of 16-bit counters capped at 65,535 (authors_code;
//   32-bit without).
// Memory HP : CP : WP = 3 : 6 : 1 (Sec. 3.4 / 5.1). HP entry charged 17 B (13-byte key + 4-byte Vt with the flag bit),
// + 4 B vote- per array (as our ElasticPaper). vs_entry = true (thresholdhh -V BYTES:vs): the paper's four-field bucket
// (key, Vt, Vs, flag), a 4-byte Vs charged on every entry (21 B) and no per-array charge; the logic is unchanged (vote+ = Vt,
// vote- per array), only the number of hot-part arrays A shrinks. authors_block = true (thresholdhh default; -V BYTES:unit
// turns it off): the authors' code's L1 update for evicted blocks at p < 1 (see cp_update); identical for single packets.
// Hashes: our L1 positions are 3 independent hashes. The authors' code takes them from one 64-bit hash (index = h %
// filter_num1, nibble = bit 4 of h, then h >>= 8 per row); when filter_num1 is a multiple of 32 (e.g. 500 KiB) bit 4 of h
// is bit 4 of the byte index, so only one nibble of each byte is ever used: half of L1, whose non-zero share can then
// never reach Tx = 0.6321 w1, and p stays 1 (adaptive scaling never runs). Checked 2026-12-10 against the authors' code
// with only that fixed (one hash per row): same final p and ARE within 0.003-0.013 on 4 zipf streams
// (tests/sieve_vs_authors; see the notes).
//
// Update (Alg. 1, v = 1): e in its HP array -> Vt += 1. Free entry -> (e, 1, flag 0). Else vote- += 1; if vote- >
//   lambda * min Vt: the min entry's (key, Vt) goes to CP (overflow to WP), e takes it with (Vt = 1, flag = 1), vote-
//   = 0. Otherwise e's packet goes to CP (Alg. 1 as printed drops it; that contradicts flag = 1 meaning "part of the
//   frequency is in CP", so we follow Elastic).
// CP update (Alg. 4): while v > 0 and V1 < T1: with probability p raise the k1 counters to max(V1 + 1, c) (counting
//   0 -> 1 transitions in nx); v -= 1 for every unit (as printed, v only decreases when sampled, which would record
//   every unit and contradict Lemma 1, E[y] = n p). Rest: L2 conservative update up to T2, overflow to WP. Then Alg. 3.
// Query (Alg. 2, 5): e in HP with flag 0 -> Vt. Else est = (Vt if in HP) + V1 / p (+ V2 if V1 = T1); if both CP layers
//   are saturated (V1 = T1, V2 = T2; the printed test "est_c <= T1/p + T2" is always true) + WP.
// Authors' code (github.com/aGGCat/SeiveSketch, src/Ours.hpp, Experiments/5.2_Frequency_Estimation/main_our.cpp; clone
// ext/seivesketch) vs the paper, 2026-12-10: with authors_code = true (default) we follow the code on (1) 7 flows + one
// vote- per hot array (COUNTERS_PER_BUCKET 7; the paper's "8 buckets per array" cites Elastic, whose 8 cells are 7
// flows + vote-), (4) the warm part's counters are 16-bit, saturating at 65,535 (charged 2 B), (5) evicted blocks at
// p < 1 use the code's block rule (authors_block, set by the caller), (6) the halving test is nx >= Tx (code: ones /
// (2 filter_num1) >= frac; paper nx > Tx). Kept from the paper (user's choice): L1 : L2 = 7 : 3 (code 0.65) and
// T2 = 255 = 2^8 - 1 (code 241). authors_code = false: the version before 2026-12-10 (8 flows, 32-bit warm part, nx >
// Tx), kept for oracleremoval. Already as the code before: a packet that evicts nothing goes to the cold part, and the
// warm part is read when V2 >= T2.
#include <cstdint>
#include <cstddef>
#include <vector>
#include <random>
#include <algorithm>
#include <functional>
#include <cmath>

#ifndef SIEVE_SKETCH_H
#define SIEVE_SKETCH_H

class SieveSketch {
public:
    static constexpr size_t ENTRY_BYTES = 17, VOTE_BYTES = 4, K1 = 3, K2 = 3;
    size_t WH = 7;          // flows per hot array (authors' code 7; 8 with authors_code = false)
    bool code = true;       // authors_code
    uint32_t wp_cap = 65535; // warm-part counter maximum (16-bit; UINT32_MAX with authors_code = false)
    static constexpr int T1 = 15, T2 = 255;
    size_t A, w1, w2, wwp, dwp;
    double p = 1.0, lambda, tx;
    bool blk = false;  // authors_block (thresholdhh default; -V BYTES:unit = false): the code's block rule, see cp_update
    size_t nx = 0;
    uint64_t evictions = 0, rounds = 0, to_wp = 0;

    // hash(f, j): independent 32-bit hashes of flow f, j = 0 (HP array), 1..3 (L1), 4..6 (L2), 7.. (WP rows)
    SieveSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, double hp = 0.3, double cp = 0.6,
                double l1_frac = 0.7, size_t dwp = 1, double tx_frac = 0.6321, double lambda = 8.0, uint32_t seed = 1,
                bool vs_entry = false, bool authors_block = false, bool authors_code = true)
        : dwp(dwp), lambda(lambda), blk(authors_block), hash(std::move(hash)), rng(seed) {
        code = authors_code; WH = code ? 7 : 8; wp_cap = code ? 65535u : UINT32_MAX;
        size_t hb = (size_t) (hp * (double) bytes), cb = (size_t) (cp * (double) bytes);
        A = std::max<size_t>(1, hb / (vs_entry ? WH * (ENTRY_BYTES + 4) : WH * ENTRY_BYTES + VOTE_BYTES));
        size_t l1b = (size_t) (l1_frac * (double) cb);
        w1 = l1b * 8 / 4;
        w2 = cb - l1b;  // 8-bit counters
        wwp = (bytes - hb - cb) / (code ? 2 : 4) / dwp;  // 16-bit (code) or 32-bit counters
        tx = tx_frac * (double) w1;
        key.assign(A * WH, EMPTY); vt.assign(A * WH, 0); flag.assign(A * WH, 0); neg.assign(A, 0);
        L1.assign(w1, 0); L2.assign(w2, 0); wp.assign(dwp * wwp, 0);
    }

    void insert(uint32_t f) {
        size_t a = hash(f, 0) % A, b = a * WH, empty = SIZE_MAX, mn = SIZE_MAX;
        for (size_t i = 0; i < WH; i++) {
            if (key[b + i] == f) { vt[b + i]++; return; }
            if (key[b + i] == EMPTY) { if (empty == SIZE_MAX) empty = i; }
            else if (mn == SIZE_MAX || vt[b + i] < vt[b + mn]) mn = i;
        }
        if (empty != SIZE_MAX) { key[b + empty] = f; vt[b + empty] = 1; flag[b + empty] = 0; return; }
        neg[a]++;
        if ((double) neg[a] > lambda * (double) vt[b + mn]) {
            cp_update(key[b + mn], vt[b + mn]);
            key[b + mn] = f; vt[b + mn] = 1; flag[b + mn] = 1;
            neg[a] = 0;
            evictions++;
        } else {
            cp_update(f, 1);
        }
    }

    int64_t query(uint32_t f) const {
        size_t b = (hash(f, 0) % A) * WH;
        double est = 0;
        for (size_t i = 0; i < WH; i++)
            if (key[b + i] == f) {
                if (!flag[b + i]) return vt[b + i];
                est = vt[b + i];
                break;
            }
        int v1 = l1_min(f);
        if (v1 < T1) return std::llround(est + v1 / p);
        int v2 = l2_min(f);
        est += T1 / p + v2;
        if (v2 >= T2) est += wp_query(f);
        return std::llround(est);
    }

private:
    static constexpr uint32_t EMPTY = 0xffffffffu;
    std::function<uint32_t (uint32_t, int)> hash;
    std::mt19937_64 rng;
    std::uniform_real_distribution<double> uni{0.0, 1.0};
    std::vector<uint32_t> key, vt, neg, wp;
    std::vector<uint8_t> flag, L1, L2;

    int l1_min(uint32_t f) const {
        int m = T1;
        for (size_t i = 0; i < K1; i++) m = std::min<int>(m, L1[hash(f, 1 + (int) i) % w1]);
        return m;
    }
    int l2_min(uint32_t f) const {
        int m = T2;
        for (size_t i = 0; i < K2; i++) m = std::min<int>(m, L2[hash(f, 4 + (int) i) % w2]);
        return m;
    }
    int64_t wp_query(uint32_t f) const {
        int64_t m = INT64_MAX;
        for (size_t r = 0; r < dwp; r++) m = std::min<int64_t>(m, wp[r * wwp + hash(f, 7 + (int) r) % wwp]);
        return m;
    }
    void l1_raise(uint32_t f, int to) {
        for (size_t i = 0; i < K1; i++) {
            uint8_t &c = L1[hash(f, 1 + (int) i) % w1];
            if (c == 0) nx++;
            c = (uint8_t) std::max<int>(to, c);
        }
    }
    void cp_update(uint32_t f, int64_t v) {
        int v1 = l1_min(f);
        // authors_block, p < 1 (github.com/aGGCat/SeiveSketch, Ours.hpp ColdPart_insert_withR): draw per unit until the
        // first sampled one, discarding the units before it; then add the remaining units x p (truncated; 1 if at most
        // 1/p remain) to V1 at once and stop. If that passes T1, L1 is set to T1 and the remaining units minus
        // (T1 - V1) / p go to L2 (never negative: V1 + floor(tmp p) > T1 implies tmp > (T1 - V1) / p; the clamp is only a
        // guard). No unit sampled: all discarded.
        if (blk && p < 1.0 && v1 < T1) {
            int64_t tmp = v;
            v = 0;
            while (tmp > 0) {  // one draw per remaining unit; an unsampled unit is discarded
                if (uni(rng) < p) {
                    int64_t to = v1 + ((double) tmp > 1.0 / p ? (int64_t) ((double) tmp * p) : 1);
                    if (to <= T1) l1_raise(f, (int) to);
                    else {
                        l1_raise(f, T1);
                        v = std::max<int64_t>(0, tmp - (int64_t) ((double) (T1 - v1) / p));
                    }
                    break;
                }
                tmp--;
            }
            v1 = T1;  // skip the per-unit loop below
        }
        while (v > 0 && v1 < T1) {
            if (uni(rng) < p) {
                for (size_t i = 0; i < K1; i++) {
                    uint8_t &c = L1[hash(f, 1 + (int) i) % w1];
                    if (c == 0) nx++;
                    c = (uint8_t) std::max<int>(v1 + 1, c);
                }
                v1++;
            }
            v--;
        }
        if (v > 0) {
            int v2 = l2_min(f);
            if (v2 + v < T2) {
                for (size_t i = 0; i < K2; i++) { uint8_t &c = L2[hash(f, 4 + (int) i) % w2]; c = (uint8_t) std::max<int64_t>(v2 + v, c); }
            } else {
                for (size_t i = 0; i < K2; i++) L2[hash(f, 4 + (int) i) % w2] = T2;
                int64_t rest = v - (T2 - v2);
                if (rest > 0) {
                    for (size_t r = 0; r < dwp; r++) { uint32_t &c = wp[r * wwp + hash(f, 7 + (int) r) % wwp]; c = (uint32_t) std::min<uint64_t>((uint64_t) c + (uint64_t) rest, wp_cap); }
                    to_wp += rest;
                }
            }
        }
        // Alg. 3: adjust the sampling rate
        while (code ? (double) nx >= tx : (double) nx > tx) {
            p /= 2;
            nx = 0;
            for (auto &c : L1) { c >>= 1; if (c) nx++; }
            rounds++;
        }
    }
};

#endif
