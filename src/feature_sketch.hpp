// Feature sketch used by flowfeatures.cpp and onlineefdt.cpp: either the Count-Min CU sketch (cms-cu.hpp) or a
// Tower CU sketch whose rows have different counter widths (e.g. 2, 4, 8, 16 and 32 bits) and equal memory each.
// Same method names as CountCuSketch, so both programs can switch with a command-line option.
//
// =====================================================================================================================
// OVERVIEW
// =====================================================================================================================
//   TowerCuFlex          Tower sketch with conservative update (CU). k rows; row i has counters of bits[i] bits and
//                        every row gets the same memory (total_bytes / k), so a row of b-bit counters has
//                            width_i = row_bytes * 8 / b_i counters        (integer division)
//                        e.g. -T "8,8,16,32@1048576": row_bytes = 262144 -> widths 262144, 262144, 131072, 65536,
//                        maxima 255, 255, 65535, 4294967295.
//                        Narrow rows have many counters (few collisions) but saturate early; wide rows hold large
//                        counts but are more crowded. The estimate takes the minimum only over rows whose counter is
//                        not saturated, so small flows are measured by the precise narrow rows and large flows by
//                        the wide rows.
//   FeatureSketchConfig  Which sketch to build and its size, filled from the command line (-T, -W, -d).
//   FeatSketch           Thin wrapper holding either a CountCuSketch or a TowerCuFlex behind one interface
//                        (InsertSketch, InsertSketchN, QuerySketch, QueryRows, Clone, RawRows, RowCaps).
//
// MEMORY NOTE: the Tower "memory" (total_bytes) is the LOGICAL memory of a hardware implementation with b-bit
//   counters. In this software model every counter is stored in a uint32_t, so the real RAM used is
//   sum_i width_i * 4 bytes (e.g. 4x the logical size for an all-8-bit row).
//
// HASHING: row i of TowerCuFlex uses packet::hash(seeds[i]) (murmurhash of the 5-tuple, 32 bits) MODULO width_i
//   (widths need not be powers of 2), while CountCuSketch takes the low w bits of the hash.
// =====================================================================================================================
#include <cstdint>
#include <memory>
#include <string>
#include <sstream>
#include <vector>
#include <algorithm>
#include <limits>
#include <cstdlib>
#include "packet.hpp"
#include "cms-cu.hpp"

#ifndef FEATURE_SKETCH_H
#define FEATURE_SKETCH_H

// Tower sketch with conservative update. Row i has counters of bits[i] bits; every row gets the same memory, so
// narrow rows have more counters. A counter that reaches its maximum is "overflowed": it is ignored when taking the
// minimum and is never incremented again (as in TowerSketchCU of towersketch.hpp).
//
// Invariant (CU): every NON-saturated counter of a flow is >= the flow's true count, so the minimum over the
// non-saturated rows never underestimates. A saturated counter (value == maxv[i]) carries no information except
// "the count in this cell reached maxv[i]"; it is frozen at maxv[i] forever.
class TowerCuFlex {
    // bits[i]   : logical counter width of row i, in bits (from the -T list, in the given order).
    std::vector<int> bits;
    // width[i]  : number of counters in row i = row_bytes * 8 / bits[i].
    std::vector<size_t> width;
    // maxv[i]   : saturation value of row i = 2^bits[i] - 1 (or 2^32 - 1 when bits[i] >= 32).
    std::vector<uint32_t> maxv;
    // seeds[i]  : hash seed of row i (rand() after srand(10); identical for every TowerCuFlex with the same rows).
    std::vector<uint32_t> seeds;
    std::vector<std::vector<uint32_t>> rows;  // counters stored as 32-bit values; their logical width is bits[i]

    // Column of packet p in row i: 32-bit murmurhash with row seed, modulo the row width.
    // (Takes a non-const reference because packet::hash is not const; callers pass their by-value copy.)
    // POSSIBLE ISSUE: if width[i] == 0 (row_bytes * 8 < bits[i], e.g. a tiny @bytes), this is a modulo by zero.
    size_t pos(packet &p, size_t i) const { return p.hash(seeds[i]) % width[i]; }

public:
    // b = counter widths in bits, one entry per row (e.g. {8,8,16,32}); total_bytes = logical memory of the whole
    // sketch. Each row gets row_bytes = total_bytes / k (integer division, remainder unused) and
    // width = row_bytes * 8 / b counters (integer division), all initialised to 0.
    // POSSIBLE ISSUE: an empty b (e.g. -T "@1048576") divides by zero (bits.size() == 0), and b = 0 divides by zero
    // in the width; b > 32 is accepted but the counter is still capped at 2^32 - 1 (uint32 storage).
    TowerCuFlex(const std::vector<int> &b, size_t total_bytes) : bits(b)
    {
        // Same fixed seed as CountCuSketch: deterministic and identical seeds across instances (snapshots / resets).
        srand(10);
        size_t row_bytes = total_bytes / bits.size();
        for (int w : bits) {
            width.push_back(row_bytes * 8 / w);
            // Saturation value: 2^w - 1 for w < 32 (computed in unsigned 32-bit), else UINT32_MAX.
            maxv.push_back(w >= 32 ? std::numeric_limits<uint32_t>::max() : (1u << w) - 1);
            seeds.push_back(rand());
            rows.emplace_back(width.back(), 0);
        }
    }

    // Minimum over the rows whose counter has not overflowed (largest row maximum if all have)
    // mn = -1 means "no non-saturated row seen yet". cap = max_i maxv[i] (e.g. 2^32 - 1 when a 32-bit row exists).
    // If every row is saturated the true count is unknown beyond the cells' capacity, so cap is returned.
    // NOTE: in that all-saturated case the value cap is an upper bound of what can be represented, not a guaranteed
    // upper bound of the true count (e.g. with rows 8,8,16 a flow above 65535 packets is reported as 65535); with a
    // 32-bit row this cannot happen in practice.
    int64_t QuerySketch(packet p) const
    {
        int64_t mn = -1, cap = 0;
        for (size_t i = 0; i < rows.size(); i++) {
            uint32_t v = rows[i][pos(p, i)];
            if (v < maxv[i]) mn = mn < 0 ? v : std::min<int64_t>(mn, v);
            cap = std::max<int64_t>(cap, maxv[i]);
        }
        return mn < 0 ? cap : mn;
    }

    // Counters of the rows that have not overflowed (the estimate alone if all have)
    // Used for the spread features (mean, var, max_c) and, in flowfeatures -e, mi = min of this vector, which is
    // exactly QuerySketch(p). Unlike CountCuSketch::QueryRows the LENGTH of the result varies per flow and over time
    // (between 1 and k): saturated rows are dropped, so mean/var/max_c are taken only over the informative rows.
    // The values mix rows of different widths (and different collision levels).
    std::vector<int64_t> QueryRows(packet p) const
    {
        std::vector<int64_t> out;
        for (size_t i = 0; i < rows.size(); i++) {
            uint32_t v = rows[i][pos(p, i)];
            if (v < maxv[i]) out.push_back(v);
        }
        if (out.empty()) out.push_back(QuerySketch(p));
        return out;
    }

    // Conservative update adding n: raise every non-overflowed counter to at least (minimum + n), capped at its max
    // Step 1: mn = min over the non-saturated counters of p (the current estimate); column positions cached in ps.
    // Step 2: every non-saturated counter v with v < mn + n becomes min(mn + n, maxv[i]). A counter that reaches
    //         maxv[i] here becomes saturated and is excluded from all later queries/updates. Saturated counters are
    //         never touched. Counters already >= mn + n are left as they are (that is the CU rule).
    // If all rows are saturated (mn stays -1) the insert is dropped: nothing can be recorded any more.
    // n <= 0 leaves everything unchanged (no counter is < mn + n <= mn). mn + n is computed in int64_t (no overflow).
    // cu = false (thresholdhh -B cm:BITS,...@BYTES): plain Count-Min instead of the conservative update: every
    // non-saturated counter += n (capped at its max; n < 0 deletes, floored at 0, so -Z works); queries are unchanged
    // (min over the non-saturated rows).
    bool cu = true;
    void InsertSketchN(packet p, int64_t n)
    {
        if (!cu) {  // linear: n < 0 deletes (floored at 0); saturated counters are frozen
            if (n == 0) return;
            for (size_t i = 0; i < rows.size(); i++) {
                uint32_t &v = rows[i][pos(p, i)];
                if (v < maxv[i]) v = (uint32_t) std::clamp<int64_t>((int64_t) v + n, 0, (int64_t) maxv[i]);
            }
            return;
        }
        int64_t mn = -1;
        std::vector<size_t> ps(rows.size());
        for (size_t i = 0; i < rows.size(); i++) {
            ps[i] = pos(p, i);
            uint32_t v = rows[i][ps[i]];
            if (v < maxv[i]) mn = mn < 0 ? v : std::min<int64_t>(mn, v);
        }
        if (mn < 0) return;  // every row overflowed
        for (size_t i = 0; i < rows.size(); i++) {
            uint32_t &v = rows[i][ps[i]];
            if (v < maxv[i] && v < mn + n)
                v = (uint32_t) std::min<int64_t>(mn + n, maxv[i]);
        }
    }

    // One packet = conservative update by 1.
    void InsertSketch(packet p) { InsertSketchN(p, 1); }

    // Every row's counter for this item, overflowed ones included, and each row's maximum (for tracing)
    // RawRows: k values in row order (saturated counters appear as maxv[i]). Used by flowtrace.cpp.
    std::vector<int64_t> RawRows(packet p) const
    {
        std::vector<int64_t> out;
        for (size_t i = 0; i < rows.size(); i++) out.push_back(rows[i][pos(p, i)]);
        return out;
    }
    // RowCaps: maxv[i] per row (saturation values). RowWidths: width[i] per row (counters per row).
    std::vector<int64_t> RowCaps() const { return std::vector<int64_t>(maxv.begin(), maxv.end()); }
    std::vector<size_t> RowWidths() const { return width; }
};

// Count Sketch feature sketch (-K "d,bits@bytes", e.g. "4,16@1048576"): d rows of signed counters of `bits` bits
// (16 -> clamped to [-32767, 32767], as CS16 in onlineefdt -X; 32 -> int32 range), width = bytes * 8 / (bits * d).
// Row r: column = hash(seed_r) % width, sign = +1/-1 from bit 0 of hash(sign_seed_r). Linear, so a flow can be
// deleted by inserting -estimate (onlineefdt -Z).
//   QuerySketch: median over rows of sign_r * counter (even d: mean of the two middle values, rounded), clamped at
//                0 (a negative count is meaningless and log2(mi + 1) needs mi >= 0).
//   QueryRows  : the d signed per-row estimates sign_r * counter (may be negative); used for mean / var / max_c.
//                Their MINIMUM is NOT the estimate (callers must use QuerySketch for mi).
class CountSketchFlex {
    size_t width;
    int64_t maxv;
    std::vector<uint32_t> seeds, sseeds;
    std::vector<std::vector<int32_t>> rows;
    size_t pos(packet &p, size_t r) const { return p.hash(seeds[r]) % width; }
    int sgn(packet &p, size_t r) const { return (p.hash(sseeds[r]) & 1) ? 1 : -1; }

public:
    CountSketchFlex(size_t d, int bits, size_t total_bytes)
        : width(total_bytes * 8 / ((size_t) bits * d)),
          maxv(bits >= 32 ? std::numeric_limits<int32_t>::max() : (1ll << (bits - 1)) - 1)
    {
        srand(11);
        for (size_t r = 0; r < d; r++) {
            seeds.push_back(rand());
            sseeds.push_back(rand());
            rows.emplace_back(width, 0);
        }
    }
    std::vector<int64_t> QueryRows(packet p) const
    {
        std::vector<int64_t> out;
        for (size_t r = 0; r < rows.size(); r++) out.push_back((int64_t) sgn(p, r) * rows[r][pos(p, r)]);
        return out;
    }
    int64_t QuerySketch(packet p) const
    {
        std::vector<int64_t> v = QueryRows(p);
        std::sort(v.begin(), v.end());
        size_t d = v.size();
        int64_t med = d % 2 ? v[d / 2] : (int64_t) std::llround((v[d / 2 - 1] + v[d / 2]) / 2.0);
        return std::max<int64_t>(med, 0);
    }
    // The same median without the clamp at 0 (may be negative): option C (-q) admits / deletes this exact value so the
    // sketch stays linear; the floor is applied only to reported estimates.
    int64_t QuerySketchSigned(packet p) const
    {
        std::vector<int64_t> v = QueryRows(p);
        std::sort(v.begin(), v.end());
        size_t d = v.size();
        return d % 2 ? v[d / 2] : (int64_t) std::llround((v[d / 2 - 1] + v[d / 2]) / 2.0);
    }
    // Adds n packets (n < 0 deletes), every row's counter += sign * n, clamped to [-maxv, maxv].
    void InsertSketchN(packet p, int64_t n)
    {
        for (size_t r = 0; r < rows.size(); r++) {
            int32_t &c = rows[r][pos(p, r)];
            c = (int32_t) std::clamp<int64_t>((int64_t) c + sgn(p, r) * n, -maxv, maxv);
        }
    }
    void InsertSketch(packet p) { InsertSketchN(p, 1); }
    std::vector<int64_t> RowCaps() const { return std::vector<int64_t>(rows.size(), maxv); }
};

// Which feature sketch to build: set once from the command line, then make() everywhere.
// (NOTE: there is no make() member; the programs build sketches with FeatSketch(config).)
// Fields:
//   tower        false -> Count-Min CU (CountCuSketch), true -> TowerCuFlex. Set to true by set_tower() (-T).
//   tower_bits   counter widths in bits, one per Tower row, in the order given on the command line.
//   tower_bytes  logical memory of the whole Tower sketch in bytes (default 1 << 20 = 1 MiB); split equally per row.
//   cms_bits     Count-Min index bits w (2^w counters per row; default 18). flowfeatures copies -W into it.
//   cms_depth    Count-Min rows d (default 8). flowfeatures copies -d into it.
struct FeatureSketchConfig {
    bool tower = false;
    std::vector<int> tower_bits;
    size_t tower_bytes = 1 << 20;
    size_t cms_bits = 18, cms_depth = 8;
    // -K "d,bits@bytes": Count Sketch feature sketch (cs = true); cs_bytes = total memory in bytes.
    bool cs = false;
    size_t cs_depth = 4, cs_bytes = 1 << 20;
    int cs_bits = 16;
    void set_cs(const std::string &spec)
    {
        cs = true;
        size_t at = spec.find('@'), comma = spec.find(',');
        cs_depth = std::stoul(spec.substr(0, comma));
        cs_bits = std::stoi(spec.substr(comma + 1, at == std::string::npos ? std::string::npos : at - comma - 1));
        if (at != std::string::npos) cs_bytes = std::stoul(spec.substr(at + 1));
    }
    // Logical memory of the configured feature sketch in bytes (CMS: 4-byte counters).
    double bytes() const
    {
        return cs ? (double) cs_bytes : tower ? (double) tower_bytes : (double) cms_depth * (1u << cms_bits) * 4.0;
    }

    // "2,4,8,16,32" or "2,4,8,16,32@1048576" (total bytes per sketch, default 1 MiB)
    // Parsing: the text before '@' is split on ',' and each token converted with std::stoi (throws
    // std::invalid_argument on a non-number; empty tokens such as a trailing ',' are skipped by getline only at
    // the very end, an empty token in the middle would throw). The text after '@' (if any) is the total byte count
    // (std::stoul). Without '@' the previous tower_bytes (default 1 MiB) is kept.
    void set_tower(const std::string &spec)
    {
        tower = true;
        std::string list = spec, mem;
        size_t at = spec.find('@');
        if (at != std::string::npos) { list = spec.substr(0, at); mem = spec.substr(at + 1); }
        std::stringstream ss(list);
        std::string tok;
        tower_bits.clear();
        while (std::getline(ss, tok, ','))
            tower_bits.push_back(std::stoi(tok));
        if (!mem.empty()) tower_bytes = std::stoul(mem);
    }
};

// FeatSketch: one of the two sketches behind a common interface. Exactly one of cm / tw is non-null.
// COPY SEMANTICS: the implicit copy constructor / assignment copy the shared_ptr, so "a = b" makes a and b share
// the same underlying sketch (updates through one are seen by the other). flowfeatures -E relies on this
// ("prev_sk = cms;" followed by "cms = FeatSketch(FS);" hands the old counters to prev_sk without copying).
// Clone() makes an independent deep copy (used for snapshots).
class FeatSketch {
    std::shared_ptr<CountCuSketch> cm;
    std::shared_ptr<TowerCuFlex> tw;
    std::shared_ptr<CountSketchFlex> cs;  // -K: Count Sketch (takes precedence over -T)

public:
    // Builds a fresh, all-zero sketch of the configured kind and size.
    explicit FeatSketch(const FeatureSketchConfig &c)
    {
        if (c.cs) cs = std::make_shared<CountSketchFlex>(c.cs_depth, c.cs_bits, c.cs_bytes);
        else if (c.tower) tw = std::make_shared<TowerCuFlex>(c.tower_bits, c.tower_bytes);
        else cm = std::make_shared<CountCuSketch>(c.cms_bits, c.cms_depth);
    }
    // Deep copy: TowerCuFlex has only std::vector members, so its copy constructor copies all counters;
    // CountCuSketch needs its Clone() because its rows are behind shared_ptrs.
    FeatSketch Clone() const
    {
        FeatSketch s = *this;
        if (cs) s.cs = std::make_shared<CountSketchFlex>(*cs);
        else if (tw) s.tw = std::make_shared<TowerCuFlex>(*tw);
        else s.cm = std::make_shared<CountCuSketch>(cm->Clone());
        return s;
    }
    // Forwarders. InsertSketch: CU +1 (one packet). InsertSketchN: CU +n. QuerySketch: estimate (min over rows,
    // Tower: over non-saturated rows). QueryRows: per-row counters used for mean/var/max_c (CMS: all d rows;
    // Tower: only non-saturated rows). RawRows: all rows including saturated ones (CMS: same as QueryRows).
    // RowCaps(d): per-row maxima; for the CMS d copies of INT32_MAX (the caller passes d, since the CMS depth is not
    // exposed by this wrapper).
    // CS: InsertSketchN with n < 0 deletes (linear); for CU / Tower n <= 0 does nothing.
    void InsertSketch(packet p) { if (cs) cs->InsertSketch(p); else if (tw) tw->InsertSketch(p); else cm->InsertSketch(p); }
    void InsertSketchN(packet p, int32_t n)
    {
        if (cs) cs->InsertSketchN(p, n); else if (tw) tw->InsertSketchN(p, n); else cm->InsertSketchN(p, n);
    }
    int64_t QuerySketch(packet p) { return cs ? cs->QuerySketch(p) : tw ? tw->QuerySketch(p) : cm->QuerySketch(p); }
    // Count Sketch: the unclamped median (option C, -q); other sketches: QuerySketch.
    int64_t QuerySigned(packet p) { return cs ? cs->QuerySketchSigned(p) : QuerySketch(p); }
    std::vector<int64_t> QueryRows(packet p) { return cs ? cs->QueryRows(p) : tw ? tw->QueryRows(p) : cm->QueryRows(p); }
    std::vector<int64_t> RawRows(packet p) { return cs ? cs->QueryRows(p) : tw ? tw->RawRows(p) : cm->QueryRows(p); }
    std::vector<int64_t> RowCaps(size_t d) const
    {
        return cs ? cs->RowCaps() : tw ? tw->RowCaps() : std::vector<int64_t>(d, std::numeric_limits<int32_t>::max());
    }
};

#endif
