// XY-Sketch (Y. Liu and X. Xie, "XY-Sketch: on Sketching Data Streams at Web Scale", WWW 2021; extended in IEEE/ACM
// ToN 2023, "A Probabilistic Sketch for Summarizing Cold Items of Data Streams"), ported from the authors' code
// (github.com/dgyf/ProjectXYSketch, Point_Queries/src: Pbsketch_distr_space.h, Space_allocation.h, main.cpp; clone in
// ext/xysketch) for keys given as up to 128 bits.
//
// No hashing: the key is `range` bits. Training: the first N1 items (authors: 50,000) give each bit's entropy
// (p0, p1 over those items); bits are ordered by decreasing entropy. Decomposition: get_size() (verbatim port of
// Space_allocation::get_size) splits the ordered bits into d groups of c_1..c_d bits from the counter budget
// (space / 4 counters of 4 B). Group g < d has an array of 2^{c_g} counters indexed by the item's bits of that group.
// Last group: `num` strata of 2^{c_d} counters, the stratum = (index of group d-1) % num, with a per-stratum total.
// Insert: +1 on the d counters (and the stratum total). Query: N * prod_{g<d} cnt_g / N * cnt_d / stratum_total,
// rounded up (independence of the groups; the last group conditional on the stratum). d = 1 (the whole key fits):
// exact counting.
//
// Choices (not in the authors' code): the training items are buffered and then inserted too (the authors skip them:
// their sketch never counts the first N1 items, while the ground truth does); the entropy uses all distinct training
// items (their loop `i < Max` skips the last one); a stratum with total 0 returns 0 (theirs divides 0 / 0);
// the order on equal entropy is the authors' (`>=`: the highest bit index first).
#include <cstdint>
#include <cstddef>
#include <vector>
#include <cmath>
#include <algorithm>
#include <stdexcept>

#ifndef XY_SKETCH_H
#define XY_SKETCH_H

struct XYKey { uint64_t w[2] = {0, 0}; int bit(int j) const { return (int) ((w[j >> 6] >> (j & 63)) & 1); } };

class XYSketch {
public:
    int range, d = 0, num = 0;
    size_t n1;
    std::vector<int> c_head, order;
    bool trained = false;

    XYSketch(size_t bytes, int range, size_t n1 = 50000) : range(range), n1(n1), space((int) bytes) {}
    // counters only, as the authors charge (the per-stratum totals equal the sums of their strata's counters)
    size_t bytes_used() const { size_t s = 0; for (auto &v : cnt) s += v.size(); return 4 * s; }

    // Space_allocation::get_size, verbatim (int room, double pow; temp[0] = d, temp[1..d] = group widths).
    static std::vector<int> get_size(int space, int ran) {
        int room = space / 4, rg = ran, count = 1, swit = 0;
        std::vector<int> temp(ran + 2, 0);
        while (swit == 0) {
            if (count > ran) throw std::runtime_error("XYSketch::get_size did not converge");
            int index_c = floor(log(room) / log(2));
            double ram = pow(2, rg - index_c);
            if (ram > 1 && ram > (room - pow(2, index_c)) && (room - pow(2, index_c)) > 2 * (rg - index_c)) {
                temp[count] = index_c; rg = rg - index_c; room = room - pow(2, index_c);
            } else if (ram > 1 && room - pow(2, index_c) <= 2 * (rg - index_c)) {
                temp[count] = index_c - 1; rg = rg - index_c + 1; room = room - pow(2, index_c - 1);
            } else if (ram <= 1) {
                swit = 1; temp[count] = rg; temp[0] = count;
            }
            if (ram <= room - pow(2, index_c) && ram > 1) {
                temp[count] = index_c; temp[count + 1] = rg - index_c; swit = 1; temp[0] = count + 1;
            }
            count += 1;
        }
        temp.resize(temp[0] + 1);
        return temp;
    }

    void insert(const XYKey &k) {
        if (!trained) { buf.push_back(k); if (buf.size() >= n1) train(); return; }
        add(k);
    }
    void finish() { if (!trained) train(); }

    int64_t query(const XYKey &k) {
        finish();
        if (d == 1) return cnt[0][gather(k, 0, range)];
        double outp = (double) sum;
        size_t point = 0; int pos = 0;
        for (int g = 0; g < d - 1; g++) {
            point = gather(k, pos, c_head[g]); pos += c_head[g];
            outp = outp * (double) cnt[g][point] / (double) sum;
        }
        const size_t local = point % num, p = gather(k, pos, c_head[d - 1]);
        if (last_sum[local] == 0) return 0;
        outp = outp * (double) cnt[d - 1][local * ((size_t) 1 << c_head[d - 1]) + p] / (double) last_sum[local];
        return (int64_t) std::ceil(outp);
    }

private:
    int space;
    uint64_t sum = 0;
    std::vector<std::vector<uint32_t>> cnt;
    std::vector<uint64_t> last_sum;
    std::vector<XYKey> buf;

    // the item's bits order[pos .. pos + w - 1] as an index, order[pos] the lowest bit (authors' `<< re_cl`)
    size_t gather(const XYKey &k, int pos, int w) const {
        size_t x = 0; for (int i = 0; i < w; i++) x |= (size_t) k.bit(order[pos + i]) << i; return x;
    }
    void add(const XYKey &k) {
        sum++;
        if (d == 1) { cnt[0][gather(k, 0, range)]++; return; }
        size_t point = 0; int pos = 0;
        for (int g = 0; g < d - 1; g++) { point = gather(k, pos, c_head[g]); pos += c_head[g]; cnt[g][point]++; }
        const size_t local = point % num;
        cnt[d - 1][local * ((size_t) 1 << c_head[d - 1]) + gather(k, pos, c_head[d - 1])]++;
        last_sum[local]++;
    }
    void train() {
        // entropy of each bit over the distinct training items, weighted by their counts (= over the items)
        std::vector<double> ones(range, 0);
        for (auto &k : buf) for (int j = 0; j < range; j++) ones[j] += k.bit(j);
        std::vector<double> entr(range, 0);
        for (int j = 0; j < range; j++) {
            const double p2 = buf.empty() ? 0 : ones[j] / buf.size(), p1 = 1 - p2;
            entr[j] = (p1 == 0 || p2 == 0) ? 0 : -p1 * log(p1) / log(2) - p2 * log(p2) / log(2);
        }
        order.assign(range, 0);
        for (int i = 0; i < range; i++) {
            double m = -1;
            for (int j = 0; j < range; j++) if (entr[j] >= m) { m = entr[j]; order[i] = j; }
            entr[order[i]] = -1;
        }
        const auto w = get_size(space, range);
        d = w[0]; c_head.assign(w.begin() + 1, w.end());
        cnt.resize(d);
        long long temp = space / 4;
        for (int g = 0; g < d - 1; g++) { cnt[g].assign((size_t) 1 << c_head[g], 0); temp -= (long long) 1 << c_head[g]; }
        if (d == 1) { cnt[0].assign((size_t) 1 << c_head[0], 0); num = 0; }
        else {
            num = (int) (temp / ((long long) 1 << c_head[d - 1]));
            if (num < 1) throw std::runtime_error("XYSketch: no room for the last group");
            cnt[d - 1].assign((size_t) num << c_head[d - 1], 0);
            last_sum.assign(num, 0);
        }
        trained = true;
        for (auto &k : buf) add(k);
        buf.clear(); buf.shrink_to_fit();
    }
};

// Best case of XY-Sketch with one group per 5-tuple field (32/32/16/16/8 bits): exact per-field counts (unbounded
// memory; direct indexing would need 2^32 counters per IP group) and estimate = N * prod_f count_f(value_f) / N,
// i.e. the independence-of-groups estimate with no counter error. No stratification (the authors' last-group
// conditioning on index % num would be on the 16-bit dst port group: protocol given dst port mod num).
#include <unordered_map>
class XYFieldOracle {
public:
    void insert(const XYKey &k) { n++; for (int f = 0; f < 5; f++) m[f][field(k, f)]++; }
    int64_t query(const XYKey &k) const {
        double o = (double) n;
        for (int f = 0; f < 5; f++) { auto it = m[f].find(field(k, f)); o *= it == m[f].end() ? 0.0 : (double) it->second / n; }
        return (int64_t) std::ceil(o);
    }
private:
    uint64_t n = 0;
    std::unordered_map<uint32_t, uint64_t> m[5];
    static uint32_t field(const XYKey &k, int f) {
        switch (f) { case 0: return (uint32_t) k.w[0]; case 1: return (uint32_t) (k.w[0] >> 32);
                     case 2: return (uint32_t) (k.w[1] & 0xffff); case 3: return (uint32_t) ((k.w[1] >> 16) & 0xffff);
                     default: return (uint32_t) ((k.w[1] >> 32) & 0xff); }
    }
};

#endif
