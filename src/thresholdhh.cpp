// thresholdhh: online heavy-hitter detection with the THRESHOLD RULE only (no tree, no features, no cold filters).
//
// This is the "old system" of the EFDT notes, separated from onlineefdt.cpp so that it can be read and changed on its
// own. With the same options it reproduces onlineefdt's results exactly:
//   thresholdhh -f T -o OUT -t 0.00001 -s 0.00001 -K 4,16@1310720 -M 16384 -P min -w 0 -Z
//   == onlineefdt -f T -o OUT -t 0.00001 -R share:0.00001 -K 4,16@1310720 -M 16384 -P min -w 0 -Z -Q 0 -B 8 -m TREE
// (checked on the summary, category and per-HH outputs for the exact table; see check_thresholdhh.sh). The PQA (-A)
// is the pq_array class of pq_array.hpp in its exact-counting mode, NOT onlineefdt's -A (different hashing).
//
// Design simulated, packet by packet (FPGA-style data plane):
//   - Count Sketch (CS) of d rows of signed counters (-K d,bits@bytes); estimate = median over rows of sign * counter,
//     floored at 0.
//   - Table of -M entries: exact table (fully associative), or with -A a PQA (pq_array.hpp): -M / W queues of W ways,
//     a flow's queue and fingerprint from one hash (seed 2000).
//   - A packet of a flow in the table is counted exactly in its entry. Any other packet goes into the CS; then the
//     threshold rule is checked on the flow's CS estimate mi (which includes this packet):
//         flag  <=>  mi / count >= S        (count = packets seen so far in the trace, S = -s, default -t)
//     i.e. the flow's estimated share of the traffic so far reaches the HH share (miR >= 1 x thr with S = -t).
//   - A flagged flow is admitted if the table has room; if it is full and the policy is "min", the smallest entry is
//     evicted when the newcomer's estimate is strictly larger (PQA: the smallest entry of the newcomer's queue).
//     PQA: a free way of the flow's queue, else (policy "min") the smallest entry of THAT queue is evicted when the
//     newcomer's estimate is strictly larger. Otherwise the flag is rejected (rejected_full, counted per packet).
//   - Admission: the entry starts at the CS estimate est_now; with -Z, est_now is deleted from the CS (inserted with
//     a negative count; the CS is linear), so the flow stops adding noise to the others.
//   - Eviction: the entry's exact count since admission (+ est_now with -Z, i.e. the whole entry) is written back
//     into the CS, and the flow is checked by the rule again on its next packets (it may be readmitted).
//
// Ground truth (pass 1): exact final size of every flow; HH = size >= thr = -t x total packets.
// Flow = 5-tuple; only IPv4 TCP/UDP packets are parsed (flow_parse.hpp, shared with every other tool).
//
// Options [default]:
//   -f FILE    pcap trace (required)
//   -o PREFIX  output prefix ["threshold"]
//   -t FRAC    HH threshold as a fraction of all packets [0.00001]
//   -s FRAC    rule share S: flag when estimate / packets so far >= S [= -t]
//   -K SPEC    Count Sketch "d,bits@bytes" [4,16@1048576]
//   -M N       table entries [16384]
//   -P POL     "min" (evict the smallest entry if the newcomer is larger) or "none" (first come, first kept) [min]
//   -w S       warm-up: no rule checks while ts < S seconds (packets are still counted) [0]
//   -O         perfect oracle instead of the rule (upper bound, not FPGA-feasible): flag exactly the true HH (pass-1
//              ground truth) at their first packet after the warm-up, no false positives. The entry starts at the
//              flow's TRUE count so far (1 without warm-up) instead of the CS estimate, and with -Z exactly that count
//              is deleted from the CS; the eviction test (PQA / full table) compares that count. Otherwise as the
//              rule. (onlineefdt -R oracle starts at the CS estimate, so the two differ.)
//   -C CM,T,BF,K  cold Count-Min for small flows in front of the CS (same logic as onlineefdt -C 4,4,CM,T,track,bf:BF:K):
//              4 rows of 4-bit counters (CM bytes in total, row r hashed with seed 3000 + r, plain update, saturating
//              at 15) take a flow's packets until its Count-Min estimate (min of rows) reaches T; then the flow is
//              promoted: that estimate is subtracted from its counters and added to the CS, and the flow is set in a
//              Bloom filter (BF bytes, K hashes, seeds 4000 + i), whose members' packets go to the CS from then on.
//              Estimate: the CS if the flow is in the Bloom filter, else the Count-Min. Admission (-Z): a promoted
//              flow's estimate is deleted from the CS, an unpromoted one's from the Count-Min, and the flow is set in
//              the Bloom filter, so its eviction write-back lands in the CS. E.g. -C 131072,15,262144,2.
//              A fifth field "csonly" (-C 131072,15,262144,2,csonly): only flows in the CS (in the Bloom filter) are
//              checked by the rule, so a flow still in the Count-Min cannot enter the table yet.
//              Field "bits:B" (e.g. -C 131072,31,393216,2,csonly,bits:5): B-bit counters (default 4), saturating at
//              2^B - 1 (T must not exceed it); width = CM bytes * 8 / B / 4. Diagnostic field "cap:N": saturate at N
//              instead (e.g. bits:5,cap:15 = fewer counters, same saturation as 4-bit).
//              Field "cs": the small-flow sketch is a Count Sketch instead of a Count-Min: 4 rows of signed B-bit
//              counters (clamped to +-(2^(B-1) - 1)), row r: column hash seed 3000 + r, sign from bit 0 of hash seed
//              3100 + r; estimate = median of sign * counter (even rows: mean of the two middle values, rounded),
//              floored at 0. Promotion when the estimate reaches T; the estimate is then subtracted (signed) from the
//              flow's counters. E.g. -C 131072,7,393216,2,csonly,cs,bits:5.
//              Field "s1:BYTES:T1": a first stage in front of it (two-stage design): a plain Count-Min of 4 rows (seeds
//              5000 + r) with the smallest counter width holding T1, capped at T1. A flow's packets stay there until
//              all its stage-1 counters reach T1 (saturation is the hand-off mark: nothing is ever subtracted from
//              stage 1); then they go to the second stage (the sketch above). Estimate: stage 1 while below T1, else
//              T1 + the second stage. Promotion when T1 + the second stage's estimate reaches T: the second stage's part
//              is subtracted from it and T1 + that part is added to the CS. E.g. ...,cs,bits:5,s1:65536:3.
//              Field "rows:N": rows of the small sketch (default 4; width = CM bytes * 8 / bits / N). Row r keeps the
//              seeds 3000 + r (column) and 3100 + r (sign), so rows 0-3 are the same as with 4 rows.
//              Field "dk:BYTES:SECONDS": doorkeeper in front of the small sketch (as TinyLFU): a 1-bit, 4-hash filter
//              (seeds 5000 + r) cleared every SECONDS of trace time. A flow's first packet since the last clear only
//              sets its bits; later packets go to the small sketch. A flow read from the small sketch is estimated as
//              1 + the small sketch (its first packet), whatever the doorkeeper holds at the end. Promotion when
//              1 + the small sketch reaches T. Packets lost to a clear (the first one after it) are not counted.
//              Diagnostic field "nosub": promotion marks the flow and adds its estimate to the CS but does not subtract
//              it from the small sketch (its packets stay there as noise for other flows).
//              BF = 0 (e.g. -C 131072,15,0,0): exact tracking instead of the Bloom filter (a perfect per-flow promoted
//              bit; simulation upper bound, not FPGA-feasible).
//   -1 MODE    singleton oracle (diagnostic upper bound): flows with exactly 1 packet in the whole trace never touch the
//              table or any sketch and are never checked by the rule. MODE 1: they are estimated as exactly 1;
//              MODE 2: they are still estimated from the sketch like any other flow (isolates the noise effect).
//   -Q F       floor for every Count Sketch estimate: the rule's estimate, an entry's starting value (and the amount
//              deleted with -Z) and the final estimates of flows outside the table [0, i.e. the CS's own floor]. -Q 1:
//              a queried flow has sent at least one packet.
//   -T K       top-K oracle instead of the rule (upper bound, not FPGA-feasible): flag exactly the K largest flows by
//              FINAL size (ties: first appearance), K = 0 means K = -M, at their first packet after the warm-up;
//              entries start at the true count, as with -O. Not with -O.
//   -S N       small-flow cutoff for _catare.csv: small < N packets, medium N .. below thr, heavy = HH [5]
//   -Z         delete an admitted flow's estimate from the CS (and write it back on eviction) [off]
//   -A W[,fp]  PQA instead of the exact table: -M / W queues (a power of two) of W ways. Entries match on the full
//              flow key [default; 13-byte key per entry, needed by the hardware for the write-back], or with ",fp" on
//              the fingerprint only (hash bits above the queue index; flows with the same queue and fingerprint share
//              an entry, "aliases"; the simulated write-back still uses the stored key).
//
// Outputs (same formats as onlineefdt; the summary keeps onlineefdt's column names minus its sketch/oracle baselines):
//   <prefix>_online_summary.csv  packets,flows,hh,map_cap,map_size,map_hh,map_non_hh,rejected_full,recall,precision,
//                                median_delay_s,median_frac_before_detect,pkts_in_map,pkts_in_sketch,are_hh,aae_hh,
//                                are_non_hh,aae_non_hh,policy,evictions,readmissions,hh_in_table_end,are_all,aae_all
//   <prefix>_catare.csv          category,flows,mean_are,mean_aae,contrib_are,contrib_aae
//                                (small < -S packets, medium -S .. below thr, heavy = HH)
//   <prefix>_online_hh.csv       one row per true HH: flow,true_pkts,first_ts,detect_ts,delay,pkts_before_detect,
//                                estimate,abs_err,rel_err
//   <prefix>_online_fp.csv       one row per non-HH flow in the table at the end:
//                                flow,true_pkts,first_ts,detect_ts,pkts_before_detect
// Metrics: estimate = table entry (estimate at admission + exact count) for flows in the table at the end (PQA: the
// entry the flow matches), otherwise the CS estimate. ARE = mean |est - f| / f, AAE = mean |est - f|.
// recall = true HH in the table at the end / all HH; precision = true HH in the table at the end / table occupancy.
#include <cstdint>
#include <cstdio>
#include <cmath>
#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <string>
#include <vector>
#include <set>
#include <unordered_map>
#include <algorithm>
#include <functional>
#include <unistd.h>
#include <random>
#include <memory>

#include "packet.hpp"
#include "flow_parse.hpp"
#include "murmurhash.hpp"
#include "cms-cu.hpp"
#include "feature_sketch.hpp"  // CountSketchFlex (the same Count Sketch class as onlineefdt -K)
#include "pq_array.hpp"        // PQA, exact-counting mode
#include "sieve_sketch.hpp"     // -V: standalone SieveSketch baseline
#include "elastic_paper.hpp"    // -E: standalone Elastic Sketch baseline
#include "ladder_filter.hpp"     // -L: standalone LadderFilter + CU baseline
#include "reliable_sketch.hpp"   // -R: standalone ReliableSketch baseline
#include "tailored_sketch.hpp"   // -U: standalone TailoredSketch baseline
#include "agc_sketch.hpp"        // -Y: standalone AGC Sketch baseline
#include "air_sketch.hpp"        // -J: standalone Air Sketch baseline
#include "swing_filter.hpp"       // -g: standalone Swing Filter + Count-Min baseline
#include "bitmatcher_wrap.h"      // -b: standalone BitMatcher baseline (authors' code, src/bitmatcher_wrap.cpp)
#include "loglog_filter.hpp"      // -N: standalone LogLog Filter + CU baseline
#include "heavysep_sketch.hpp"    // -H: standalone HeavySeparation (HS-CU / HS-CM) baseline
#include "xy_sketch.hpp"         // -I: standalone XY-Sketch baseline
#include "salsa_sketch.hpp"      // -G: standalone SALSA CUS baseline
#include "salsa_cs.hpp"          // -B salsacs@BYTES: SALSA Count Sketch as the big sketch

#include "pcapplusplus/PcapFileDevice.h"
#include "pcapplusplus/RawPacket.h"

int verbose = 0;  // required by pq_array.cpp (common.hpp declares it extern)

// Hash used by packet::hash(seed) (murmurhash over the packed 5-tuple), as in every other tool.
static std::function<uint32_t (uint32_t *, uint32_t, uint32_t)> h_func = murmurhash;

static uint16_t g_iplen = 0;  // IPv4 total length of the packet parse_packet accepted last (for -C ...,large:L)
static bool parse_packet(pcpp::RawPacket &raw, packet &out, double &t)
{
    timespec ts = raw.getPacketTimeStamp();
    t = (double) ts.tv_sec + (double) ts.tv_nsec * 1e-9;
    if (!parse_flow(raw, out, h_func, nullptr, &g_iplen)) return false;
    // KEY_SRCIP=1 (experiment): the flow key is the source IP only (ports, destination and protocol zeroed), for the
    // ground truth and every structure alike
    static const bool key_srcip = std::getenv("KEY_SRCIP") && std::atoi(std::getenv("KEY_SRCIP"));
    if (key_srcip) out = packet(0, 0, out.srcIp, 0, 0, h_func);
    return true;
}

// -C: cold Count-Min (4 rows x 4-bit counters) with a Bloom filter of promoted flows (see the header). Same hashing,
// update and deletion as onlineefdt's ColdCM in track + bf mode, so the two give the same results.
struct ColdFilter {
    bool on = false, csonly = false, exact = false;
    std::vector<char> prom;  // exact tracking (BF = 0): promoted bit per flow id
    std::vector<char> truly; // diagnostic: the flow itself was promoted (or admitted) at some point, any mode
    int ROWS = 4;                       // rows of the small sketch ("rows:N", 1 .. 32)
    static constexpr int S1ROWS = 4;    // rows of stage 1
    int bits = 4, MAXC = 15;  // counter width (bits:B) and its saturation value
    int cap = 0;              // cap:N: saturation value below 2^bits - 1 (diagnostic: width and cap separately)
    int64_t T = 15;
    size_t width = 0, bf_bits = 0;
    int bf_k = 0;
    std::vector<uint8_t> c;
    bool cs = false;            // "cs": Count Sketch instead of Count-Min
    bool nosub = false;         // "nosub" (diagnostic): promotion does not subtract the flow's estimate from the sketch
    bool cu = false;            // "cu": conservative update in the small Count-Min (each counter raised only to min + k)
    int large = 0;              // "large:L": a packet of IPv4 length >= L promotes its flow before the small sketch
    bool satpromo = false;      // "satpromo" (cs only): promote when this packet would saturate one of the flow's counters
    bool satsigned = false;     // "satsigned" (with satpromo): subtract the signed median, not max(median, 0)
    uint64_t sat_promos = 0;    //   flows promoted that way
    uint64_t large_promos = 0;  //   flows promoted that way
    // "s1:BYTES:T1": first stage (plain Count-Min capped at T1)
    bool s1on = false;
    bool dk = false;          // "dk": doorkeeper mode of stage 1 (T1 = 1, periodic clear, estimate always 1 + small sketch)
    double dk_period = 0;     // seconds between clears
    int64_t T1 = 0;
    int s1bits = 0;
    size_t s1w = 0;
    std::vector<uint8_t> s1c;
    std::vector<int8_t> sc;     // its signed counters
    std::vector<uint8_t> peak;  // diagnostic (cs): largest |value| each counter reached (before clamping), capped 255
    std::vector<uint64_t> bf;
    void set(const std::string &spec)  // "CM_BYTES,T,BF_BYTES,K[,csonly]"
    {
        std::stringstream ss(spec);
        std::string x;
        std::vector<size_t> v;
        while (std::getline(ss, x, ',')) {
            if (x == "csonly") { csonly = true; continue; }
            if (x.rfind("bits:", 0) == 0) { bits = std::stoi(x.substr(5)); continue; }
            if (x.rfind("cap:", 0) == 0) { cap = std::stoi(x.substr(4)); continue; }
            if (x == "cs") { cs = true; continue; }
            if (x == "nosub") { nosub = true; continue; }
            if (x == "cu") { cu = true; continue; }
            if (x == "satpromo") { satpromo = true; continue; }
            if (x == "satsigned") { satsigned = true; continue; }
            if (x.rfind("large:", 0) == 0) { large = std::stoi(x.substr(6)); continue; }
            if (x.rfind("rows:", 0) == 0) { ROWS = std::stoi(x.substr(5)); if (ROWS < 1 || ROWS > 32) throw std::invalid_argument("-C rows"); continue; }
            if (x.rfind("dk:", 0) == 0) {
                size_t c2 = x.find(':', 3);
                size_t b1 = std::stoul(x.substr(3, c2 - 3));
                dk_period = std::stod(x.substr(c2 + 1));
                if (!b1 || dk_period <= 0) throw std::invalid_argument("-C dk");
                T1 = 1; s1bits = 1;
                s1w = b1 * 8 / S1ROWS;
                s1c.assign(s1w * S1ROWS, 0);
                s1on = dk = true;
                continue;
            }
            if (x.rfind("s1:", 0) == 0) {
                size_t c2 = x.find(':', 3);
                size_t b1 = std::stoul(x.substr(3, c2 - 3));
                T1 = std::stoll(x.substr(c2 + 1));
                if (T1 < 1 || T1 > 255 || !b1) throw std::invalid_argument("-C s1");
                s1bits = 1;
                while (((int64_t) 1 << s1bits) - 1 < T1) s1bits++;
                s1w = b1 * 8 / (size_t) s1bits / S1ROWS;
                s1c.assign(s1w * S1ROWS, 0);
                s1on = true;
                continue;
            }
            v.push_back(std::stoul(x));
        }
        if (bits < 1 || bits > 8) throw std::invalid_argument("-C bits");
        MAXC = cs ? (1 << (bits - 1)) - 1 : (1 << bits) - 1;
        if (cap > 0) MAXC = std::min(MAXC, cap);  // cap:N: saturate below 2^bits - 1 (diagnostic)
        if (v.size() != 4 || v[1] < 1 || v[1] > (size_t) MAXC || !v[0] || (v[2] && !v[3])) throw std::invalid_argument("-C");
        on = true;
        exact = v[2] == 0;
        width = v[0] * 8 / bits / ROWS;
        T = (int64_t) v[1];
        bf_bits = v[2] * 8;
        bf_k = (int) v[3];
        if (cs) { sc.assign(width * ROWS, 0); peak.assign(width * ROWS, 0); } else c.assign(width * ROWS, 0);
        if (!exact) bf.assign((bf_bits + 63) / 64, 0);
    }
    size_t idx(packet &p, int r) const { return r * width + p.hash(3000 + r) % width; }
    int sgn(packet &p, int r) const { return (p.hash(3100 + r) & 1) ? 1 : -1; }
    // first stage
    size_t s1idx(packet &p, int r) const { return r * s1w + p.hash(5000 + r) % s1w; }
    int64_t s1query(packet &p) const
    {
        int64_t m = T1;
        for (int r = 0; r < S1ROWS; r++) m = std::min<int64_t>(m, s1c[s1idx(p, r)]);
        return m;
    }
    void s1add(packet &p)
    {
        for (int r = 0; r < S1ROWS; r++) { uint8_t &v = s1c[s1idx(p, r)]; if (v < T1) v++; }
    }
    int64_t off() const { return s1on ? T1 : 0; }  // packets held by stage 1 once a flow has passed it
    // satpromo: would adding one packet of p push any of its counters to the saturation value (+MAXC or -MAXC)?
    bool would_saturate(packet &p) const
    {
        for (int r = 0; r < ROWS; r++) {
            int64_t v = (int64_t) sc[idx(p, r)] + sgn(p, r);
            if (v >= MAXC || v <= -MAXC) return true;
        }
        return false;
    }
    // signed median of the flow's rows (Count Sketch estimate before the floor at 0)
    int64_t median_signed(packet &p) const
    {
        int64_t v[32];
        for (int r = 0; r < ROWS; r++) v[r] = (int64_t) sgn(p, r) * sc[idx(p, r)];
        std::sort(v, v + ROWS);
        return ROWS % 2 ? v[ROWS / 2] : (int64_t) std::llround((v[ROWS / 2 - 1] + v[ROWS / 2]) / 2.0);
    }
    int64_t query(packet &p) const
    {
        if (cs) {
            int64_t v[32];
            for (int r = 0; r < ROWS; r++) v[r] = (int64_t) sgn(p, r) * sc[idx(p, r)];
            std::sort(v, v + ROWS);
            int64_t med = ROWS % 2 ? v[ROWS / 2] : (int64_t) std::llround((v[ROWS / 2 - 1] + v[ROWS / 2]) / 2.0);
            return std::max<int64_t>(med, 0);
        }
        int64_t m = MAXC;
        for (int r = 0; r < ROWS; r++) m = std::min<int64_t>(m, c[idx(p, r)]);
        return m;
    }
    void add(packet &p, int64_t k)
    {
        if (cs) {
            for (int r = 0; r < ROWS; r++) {
                const size_t i = idx(p, r); int8_t &v = sc[i];
                const int64_t nv = v + sgn(p, r) * k;
                peak[i] = (uint8_t) std::max<int64_t>(peak[i], std::min<int64_t>(255, std::abs(nv)));
                v = (int8_t) std::clamp<int64_t>(nv, -MAXC, MAXC);
            }
            return;
        }
        if (cu) {  // conservative update: raise every counter to at least min(estimate + k, MAXC), never lower one
            int64_t t = std::min<int64_t>(MAXC, query(p) + k);
            for (int r = 0; r < ROWS; r++) { uint8_t &v = c[idx(p, r)]; if (v < t) v = (uint8_t) t; }
            return;
        }
        for (int r = 0; r < ROWS; r++) { uint8_t &v = c[idx(p, r)]; v = (uint8_t) std::min<int64_t>(MAXC, v + k); }
    }
    void sub(packet &p, int64_t k)
    {
        if (cs) { add(p, -k); return; }
        for (int r = 0; r < ROWS; r++) { uint8_t &v = c[idx(p, r)]; v = (uint8_t) std::max<int64_t>(0, v - k); }
    }
    bool bf_test(packet &p) const
    {
        for (int i = 0; i < bf_k; i++) {
            size_t b = p.hash(4000 + i) % bf_bits;
            if (!(bf[b >> 6] >> (b & 63) & 1)) return false;
        }
        return true;
    }
    // promoted as the data plane sees it: the Bloom filter, or (exact) the per-flow bit
    bool promoted(packet &p, uint32_t id) const { return exact ? (bool) prom[id] : bf_test(p); }
    void promote(packet &p, uint32_t id) { truly[id] = 1; if (exact) prom[id] = 1; else bf_set(p); }
    void bf_set(packet &p)
    {
        for (int i = 0; i < bf_k; i++) {
            size_t b = p.hash(4000 + i) % bf_bits;
            bf[b >> 6] |= 1ULL << (b & 63);
        }
    }
};

// Flow ID for the CSV outputs: srcIp(8) dstIp(8) srcPort(4) dstPort(4) proto(2) hex chars.
static std::string flow_hex(const packet &p)
{
    char buf[27];
    snprintf(buf, sizeof(buf), "%08x%08x%04x%04x%02x",
             ip_host(p.srcIp), ip_host(p.dstIp), port_host(p.srcPort), port_host(p.dstPort), p.protocol & 0xFF);
    return std::string(buf);
}

static void usage(const char *prog)
{
    std::cerr << "Usage: " << prog << " -f trace.pcap [-o prefix] [-t 0.00001] [-s S] [-K 4,16@1048576] [-M 16384]"
                 " [-P min|none] [-w 0] [-Z] [-A W[,fp]] [-S 5] [-Q 0] [-C CM,T,BF,K] [-O | -T K]\n";
}

int main(int argc, char *argv[])
{
    std::string filename, prefix = "threshold", policy = "min", cs_spec = "4,16@1048576";
    double hh_frac = 0.00001, share = -1.0, warmup = 0.0;
    size_t map_cap = 16384;
    uint64_t small_cut = 5;  // -S
    int64_t est_floor = 0;   // -Q
    bool report_floor = false;  // -q: option C, the -Q floor only on reported estimates (admission / deletion use the raw CS median)
    int single_mode = 0;     // -1
    std::string trace_spec;  // -X SIZE:N[:SEED]
    std::string tower_spec;  // -W BITS,...@BYTES
    std::string bigcu_spec;  // -B BITS,...@BYTES
    size_t sieve_bytes = 0;  // -V BYTES
    bool sieve_unit = false;  // -V BYTES:unit: per-unit sampling of evicted blocks (default: the authors' code's block rule)
    bool sieve_paper = false; // -V BYTES:old: the version before 2026-12-10 (8 flows, 32-bit warm part, nx > Tx, per unit)
    bool sieve_vs = false;   // -V BYTES:vs: charge a 4-byte Vs per hot-part entry (paper's (key, Vt, Vs, flag))
    size_t elastic_bytes = 0;  // -E BYTES
    size_t ladder_bytes = 0;   // -L BYTES: LadderFilter + CU (ladder_filter.hpp)
    size_t reliable_bytes = 0; // -R BYTES: ReliableSketch (reliable_sketch.hpp)
    size_t tailored_bytes = 0; // -U BYTES: TailoredSketch (tailored_sketch.hpp)
    size_t agc_bytes = 0;      // -Y BYTES: AGC Sketch (agc_sketch.hpp); AGC_LIGHT env = light-part share
    size_t swing_bytes = 0, bm_bytes = 0; int bm_mode = 0;  // -b BYTES[:wrapfix|:paper]: bm_mode 0 authors' code, 1 wrap-around fixed, 2 paper (ext/bitmatcher/variants)
     // -g BYTES: Swing Filter + CM (swing_filter.hpp); -b BYTES: BitMatcher (bitmatcher_wrap.h)
    size_t psml_bytes = 0;  // -D BYTES: PS-ML base sketch = plain Count-Min, 4 rows x 32-bit (PSML_DUMP / PSML_EST env)
    size_t llf_bytes = 0;  // -N BYTES: LogLog Filter + CU (loglog_filter.hpp); LLF_SHARE env = filter share (1/3), LLF_AUTHORS_SEED=1 = the authors' per-packet draw
    size_t hsep_bytes = 0; bool hsep_cm = false; bool hsep_cufirst = false;  // -H BYTES:cufirst: the authors' CU update (first minimum only)  // -H BYTES[:cm]: HeavySeparation HS-CU (HS-CM with :cm), heavysep_sketch.hpp; HSEP_RATIO env = filter share (0.6)
    size_t xy_bytes = 0;       // -I BYTES: XY-Sketch (xy_sketch.hpp) on the 104 key bits; XY_N1 env = training items (50,000)
    size_t air_bytes = 0;      // -J BYTES: Air Sketch (air_sketch.hpp); AIR_L1 / AIR_L2 env = L1 / L2 bytes (< 1: share)
    size_t salsa_bytes = 0;    // -G BYTES: SALSA CUS (salsa_sketch.hpp)
    bool elastic_paper_add = false;  // -E BYTES:paper: the paper's Case 4 (ousted flag-0 entries add vote+; default: the code's max)
    size_t cforig_bytes = 0;   // -F BYTES
    bool cforig_old = false;   // -F BYTES:old: d = 4, filter half of the bytes (setting until 2026-11-16)
    ColdFilter CF;           // -C
    bool feat_del = false;
    bool oracle = false;  // -O
    bool topk_on = false;  // -T
    size_t topk = 0;
    size_t pq_ways = 0;     // -A W: PQA with W ways per queue (0 = exact table)
    bool pq_key = true;     // -A W,fp: match on fingerprints instead of keys
    int c;
    while ((c = getopt(argc, argv, "f:o:t:s:K:M:P:w:ZA:S:OT:Q:qC:1:X:W:B:V:E:F:L:R:G:U:Y:J:I:H:N:D:g:b:")) != -1) {
        switch (c) {
            case 'f': filename = optarg; break;
            case 'o': prefix = optarg; break;
            case 't': hh_frac = std::stod(optarg); break;
            case 's': share = std::stod(optarg); break;
            case 'K': cs_spec = optarg; break;
            case 'M': map_cap = std::stoul(optarg); break;
            case 'P': policy = optarg; break;
            case 'w': warmup = std::stod(optarg); break;
            case 'Z': feat_del = true; break;
            case 'S': small_cut = std::stoull(optarg); break;
            case 'O': oracle = true; break;
            case 'Q': est_floor = std::stoll(optarg); break;
            case 'q': report_floor = true; break;
            case 'C': CF.set(optarg); break;
            case '1': single_mode = std::stoi(optarg); break;
            case 'X': trace_spec = optarg; break;
            case 'W': tower_spec = optarg; break;
            case 'B': bigcu_spec = optarg; break;
            case 'V': sieve_bytes = std::stoul(optarg); sieve_vs = std::string(optarg).find(":vs") != std::string::npos; sieve_unit = std::string(optarg).find(":unit") != std::string::npos; sieve_paper = std::string(optarg).find(":old") != std::string::npos; break;
            case 'L': ladder_bytes = std::stoul(optarg); break;
            case 'R': reliable_bytes = std::stoul(optarg); break;
            case 'G': salsa_bytes = std::stoul(optarg); break;
            case 'U': tailored_bytes = std::stoul(optarg); break;
            case 'Y': agc_bytes = std::stoul(optarg); break;
            case 'J': air_bytes = std::stoul(optarg); break;
            case 'I': xy_bytes = std::stoul(optarg); break;
            case 'g': swing_bytes = std::stoul(optarg); break;
            case 'b': bm_bytes = std::stoul(optarg); bm_mode = std::string(optarg).find(":paper") != std::string::npos ? 2 : std::string(optarg).find(":wrapfix") != std::string::npos ? 1 : 0; break;
            case 'D': psml_bytes = std::stoul(optarg); break;
            case 'N': llf_bytes = std::stoul(optarg); break;
            case 'H': hsep_bytes = std::stoul(optarg); hsep_cm = std::string(optarg).find(":cm") != std::string::npos; hsep_cufirst = std::string(optarg).find(":cufirst") != std::string::npos; break;
            case 'E': elastic_bytes = std::stoul(optarg); elastic_paper_add = std::string(optarg).find(":paper") != std::string::npos; break;
            case 'F': cforig_bytes = std::stoul(optarg); cforig_old = std::string(optarg).find(":old") != std::string::npos; break;
            case 'T': topk_on = true; topk = std::stoul(optarg); break;
            case 'A': {
                std::string a(optarg);
                pq_ways = std::stoul(a.substr(0, a.find(',')));
                if (a.find(',') != std::string::npos) {
                    if (a.substr(a.find(',') + 1) != "fp") { usage(argv[0]); return 1; }
                    pq_key = false;
                }
                break;
            }
            default: usage(argv[0]); return 1;  // unknown option: stop instead of ignoring it
        }
    }
    // -M 0: no table. Every packet goes to the sketches (small sketch / Bloom filter / big sketch as configured), no rule
    // runs, and the reported heavy hitters are the flows whose final estimate reaches the threshold (as with -W).
    if (filename.empty() || (map_cap == 0 && pq_ways > 0) || (oracle && topk_on)) { usage(argv[0]); return 1; }
    if (share < 0) share = hh_frac;
    FeatureSketchConfig K;  // only used to parse "d,bits@bytes"
    K.set_cs(cs_spec);

    // ---------------- Pass 1: ground truth ----------------
    // flow_id: 5-tuple -> dense index (order of first appearance); sizes: exact final size; M: parsed packets.
    std::unordered_map<packet, uint32_t> flow_id;
    std::vector<packet> flows;
    std::vector<uint64_t> sizes;
    uint64_t M = 0;
    {
        pcpp::PcapFileReaderDevice reader(filename.c_str());
        if (!reader.open()) { std::cerr << "Error opening the pcap file\n"; return 1; }
        pcpp::RawPacket raw;
        packet p;
        double t;
        while (reader.getNextPacket(raw)) {
            if (!parse_packet(raw, p, t)) continue;
            auto it = flow_id.find(p);
            if (it == flow_id.end()) {
                it = flow_id.emplace(p, (uint32_t) flows.size()).first;
                flows.push_back(p);
                sizes.push_back(0);
            }
            sizes[it->second]++;
            M++;
        }
        reader.close();
    }
    const size_t n = flows.size();
    const double thr = hh_frac * (double) M;
    std::vector<char> is_hh(n, 0);
    uint64_t n_hh = 0;
    for (size_t i = 0; i < n; i++)
        if ((double) sizes[i] >= thr) { is_hh[i] = 1; n_hh++; }
    // -T: the K largest flows by final size (ties by first appearance)
    std::vector<char> is_top(topk_on ? n : 0, 0);
    if (topk_on) {
        size_t K = std::min(n, topk ? topk : map_cap);
        std::vector<uint32_t> order(n);
        for (size_t i = 0; i < n; i++) order[i] = (uint32_t) i;
        std::partial_sort(order.begin(), order.begin() + K, order.end(),
                          [&](uint32_t a, uint32_t b) { return sizes[a] != sizes[b] ? sizes[a] > sizes[b] : a < b; });
        for (size_t i = 0; i < K; i++) is_top[order[i]] = 1;
        std::cerr << "Top-" << K << " oracle: smallest flagged flow " << (K ? sizes[order[K - 1]] : 0) << " packets\n";
    }
    const bool known = oracle || topk_on;  // a perfect oracle decides: the entry starts at the true count
    std::cerr << "Packets: " << M << ", flows: " << n << ", HH threshold: " << thr << " packets, heavy hitters: "
              << n_hh << (topk_on ? std::string("\nTop-K oracle (the largest flows flagged at their first packet)") : oracle ? std::string("\nPerfect oracle (true HH flagged at their first packet)") : "\nRule: estimate / packets so far >= " + std::to_string(share)) << ", Count Sketch " << cs_spec
              << ", table " << map_cap << (pq_ways ? " (PQA, " + std::to_string(pq_ways) + " ways, " + (pq_key ? "key" : "fingerprint") + " match)" : " (exact)") << ", policy " << policy
              << (feat_del ? ", delete on admission" : "") << ", warm-up " << warmup << " s\n";

    // ---------------- Data-plane state ----------------
    // -B BITS,...@BYTES: the big sketch is a Count-Min with conservative update (TowerCuFlex: one row per entry of
    // BITS, equal memory per row, saturated counters skipped) instead of the -K Count Sketch. Deletions are not
    // possible in it (negative inserts are ignored), so -B cannot be combined with -Z: a table entry's packets before
    // admission stay in the sketch and an eviction writes back only the packets counted since admission.
    // -B salsa@BYTES: the big sketch is SALSA CUS (salsa_sketch.hpp, 4 rows, 8-bit counters max-merging up to 64 bits,
    // 1 merge bit each), column of row r = murmurhash of the key with seed 9800 + r; no deletions (as above).
    struct BigSketch {
        std::unique_ptr<CountSketchFlex> c;
        std::unique_ptr<TowerCuFlex> t;
        std::unique_ptr<SalsaSketch> s;
        std::unique_ptr<SalsaCountSketch> scs;  // -B salsacs@BYTES: signed, sum-merge, supports deletions (-Z allowed)
        void cols(packet &p, size_t *col) const { for (size_t r = 0; r < s->d; r++) col[r] = p.hash(9800 + (uint32_t) r) % s->w; }
        void cols_cs(packet &p, size_t *col, int *sg) const {
            for (size_t r = 0; r < scs->d; r++) { col[r] = p.hash(9800 + (uint32_t) r) % scs->w; sg[r] = (p.hash(9850 + (uint32_t) r) & 1) ? 1 : -1; }
        }
        void InsertSketch(packet p) { InsertSketchN(p, 1); }
        void InsertSketchN(packet p, int64_t n) {
            if (scs) { size_t col[8]; int sg[8]; cols_cs(p, col, sg); scs->update(col, sg, n); return; }
            if (s) { if (n > 0) { size_t col[8]; cols(p, col); s->insert_idx(col, (uint64_t) n); } return; }
            if (t) t->InsertSketchN(p, n); else if (n == 1) c->InsertSketch(p); else c->InsertSketchN(p, n);
        }
        int64_t QuerySketch(packet p) const {
            if (scs) { size_t col[8]; int sg[8]; packet q = p; cols_cs(q, col, sg); return scs->query(col, sg); }
            if (s) { size_t col[8]; packet q = p; cols(q, col); return s->query_idx(col); }
            return t ? t->QuerySketch(p) : c->QuerySketch(p);
        }
        // Option C (-q): the plain Count Sketch's unclamped median; any other sketch: QuerySketch.
        int64_t QuerySigned(packet p) const { return (c && !t && !s && !scs) ? c->QuerySketchSigned(p) : QuerySketch(p); }
    } cs;
    if (!bigcu_spec.empty()) {
        const bool salsacs = bigcu_spec.rfind("salsacs@", 0) == 0;
        const bool plaincm = bigcu_spec.rfind("cm:", 0) == 0;  // plain Count-Min is linear: deletions allowed
        if (feat_del && !salsacs && !plaincm) { std::cerr << "-B (conservative update, no deletions) cannot be combined with -Z\n"; return 1; }
        if (salsacs) {
            const size_t sb = std::stoul(bigcu_spec.substr(8));
            cs.scs = std::make_unique<SalsaCountSketch>(sb);
            std::cerr << "Big sketch: SALSA Count Sketch, 4 rows x " << cs.scs->w << " x (8-bit sign-magnitude + 1 merge bit), sum-merge, "
                      << cs.scs->memory_bytes() << " of " << sb << " bytes" << (feat_del ? ", delete on admission" : "") << "\n";
        } else if (bigcu_spec.rfind("salsa@", 0) == 0) {
            const size_t sb = std::stoul(bigcu_spec.substr(6));
            cs.s = std::make_unique<SalsaSketch>(sb, [](uint32_t, int) -> uint32_t { return 0; });
            std::cerr << "Big sketch: SALSA CUS, 4 rows x " << cs.s->w << " x (8-bit + 1 merge bit), " << cs.s->memory_bytes()
                      << " of " << sb << " bytes, no deletions\n";
        } else {
        const bool plain_cm = bigcu_spec.rfind("cm:", 0) == 0;  // -B cm:BITS,...@BYTES: plain Count-Min (no CU)
        FeatureSketchConfig KB;
        KB.set_tower(plain_cm ? bigcu_spec.substr(3) : bigcu_spec);
        cs.t = std::make_unique<TowerCuFlex>(KB.tower_bits, KB.tower_bytes);
        cs.t->cu = !plain_cm;
        std::cerr << (plain_cm ? "Big sketch: Count-Min (plain, no conservative update), rows" : "Big sketch: Count-Min with conservative update, rows");
        for (int b : KB.tower_bits) std::cerr << ' ' << b;
        std::cerr << " bits, " << KB.tower_bytes << " bytes" << (plain_cm ? (feat_del ? ", delete on admission" : ", deletions off") : ", no deletions") << "\n";
        }
    } else cs.c = std::make_unique<CountSketchFlex>(K.cs_depth, K.cs_bits, K.cs_bytes);
    // -W BITS,...@BYTES (baseline): a standalone Tower Sketch with conservative update (TowerCuFlex, rows of the given
    // counter widths, equal memory per row) takes every packet; there is no table and no rule. Each flow's estimate is
    // the Tower query at the end of the window, and a flow is reported as a heavy hitter when that estimate reaches the
    // threshold (recall / precision in the summary use that set; the "table" columns hold it).
    const bool tower_on = !tower_spec.empty();
    FeatureSketchConfig KT;
    if (tower_on) KT.set_tower(tower_spec);
    TowerCuFlex tower(tower_on ? KT.tower_bits : std::vector<int>{32}, tower_on ? KT.tower_bytes : 4);
    // -V BYTES (baseline): a standalone SieveSketch (src/sieve_sketch.hpp, the paper's defaults: HP : CP : WP = 3:6:1)
    // takes every packet; no table, no rule. Estimates and reported heavy hitters as with -W (final query, keys known).
    // Its hash j of flow f is the flow key's murmurhash with seed 6000 + j.
    const bool sieve_on = sieve_bytes > 0;
    std::unique_ptr<SieveSketch> sieve;
    if (sieve_on) {
        sieve = std::make_unique<SieveSketch>(sieve_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f];
            return q.hash(6000 + (uint32_t) j);
        }, 0.3, 0.6, 0.7, 1, 0.6321, 8.0, 1, sieve_vs, !sieve_unit && !sieve_paper, !sieve_paper);
        std::cerr << "SieveSketch: " << sieve_bytes << " bytes (HP " << sieve->A << " arrays x " << sieve->WH << (sieve_vs ? " (21 B entries with Vs)" : "") << (sieve->blk ? " (authors' block L1 update)" : " (per-unit L1 update)") << ", L1 " << sieve->w1
                  << " x 4-bit, L2 " << sieve->w2 << " x 8-bit, WP " << sieve->dwp << " x " << sieve->wwp
                  << (sieve->code ? " x 16-bit; authors' code" : " x 32-bit; version before 2026-12-10") << "); no table, HH = final estimate >= threshold\n";
    }
    // -L BYTES / -R BYTES (baselines): LadderFilter + CU (ladder_filter.hpp, as in the SieveSketch authors' repository)
    // and ReliableSketch (reliable_sketch.hpp, paper defaults), standalone, every packet, no table; estimates and
    // reported heavy hitters as with -W. Hash j of flow f: the key's murmurhash with seed 9000 + j / 9500 + j.
    const bool ladder_on = ladder_bytes > 0, reliable_on = reliable_bytes > 0, salsa_on = salsa_bytes > 0, tailored_on = tailored_bytes > 0, agc_on = agc_bytes > 0, air_on = air_bytes > 0, xy_on = xy_bytes > 0, hsep_on = hsep_bytes > 0, llf_on = llf_bytes > 0, psml_on = psml_bytes > 0, swing_on = swing_bytes > 0, bm_on = bm_bytes > 0;
    std::unique_ptr<LadderFilterSketch> ladder;
    std::unique_ptr<ReliableSketch> reliable;
    if (ladder_on) {
        ladder = std::make_unique<LadderFilterSketch>(ladder_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f]; return q.hash(9000 + (uint32_t) j); }, std::getenv("LADDER_FILTER_PCT") ? std::atoi(std::getenv("LADDER_FILTER_PCT")) : 10);
        ladder->track = std::getenv("LADDER_DUMP") != nullptr;
        std::cerr << "LadderFilter + CU: " << ladder_bytes << " bytes (L1 " << ladder->b1 << " x 8 cells, L2 " << ladder->b2
                  << " x 8 (filter " << (std::getenv("LADDER_FILTER_PCT") ? std::getenv("LADDER_FILTER_PCT") : "10") << "%), thresholds 18 / 2, CU 3 x " << ladder->cu_w << " x 32-bit; " << ladder->bytes_used()
                  << " B used); no table, HH = final estimate >= threshold\n";
    }
    // -G BYTES: SALSA CUS (salsa_sketch.hpp: 4 rows of 8-bit counters + 1 merge bit, max-merge up to 64 bits), hash
    // j of flow f: the key's murmurhash with seed 9800 + j.
    std::unique_ptr<SalsaSketch> salsa;
    if (salsa_on) {
        salsa = std::make_unique<SalsaSketch>(salsa_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f]; return q.hash(9800 + (uint32_t) j); });
        std::cerr << "SALSA CUS: " << salsa_bytes << " bytes (4 rows x " << salsa->w << " x (8-bit + 1 merge bit); "
                  << salsa->memory_bytes() << " B used); no table, HH = final estimate >= threshold\n";
    }
    std::unique_ptr<AirSketch> air;
    if (air_on) {
        auto sz = [&](const char *name, double def) { const char *e = std::getenv(name); const double v = e ? std::atof(e) : def;
                                                       return (size_t) (v < 1 ? v * air_bytes : v); };
        const size_t l1 = sz("AIR_L1", 115 * 1024), l2 = sz("AIR_L2", 1024);
        air = std::make_unique<AirSketch>(air_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f]; return q.hash(9900 + (uint32_t) j); }, l1, l2);
        std::cerr << "Air Sketch: " << air_bytes << " bytes (CU 3 x " << air->w0 << " x 8-bit, L1 " << air->w1 << " x 17 B, L2 "
                  << air->w2 << " x 17 B, lambda 1.2; " << air->bytes_used() << " B used); no table, HH = final estimate >= threshold\n";
    }
    // -I BYTES: XY-Sketch (xy_sketch.hpp): key = the 104 bits srcIp 0-31, dstIp 32-63, srcPort 64-79, dstPort 80-95,
    // protocol 96-103 (raw field values as parsed; the bit order is re-sorted by entropy anyway). No hashing.
    std::unique_ptr<XYSketch> xy;
    std::unique_ptr<XYFieldOracle> xyf;  // XY_FIELDS=1: per-field groups 32/32/16/16/8 with exact counts (best case)
    std::vector<XYKey> xy_keys;
    if (xy_on) {
        const char *e = std::getenv("XY_N1");
        xy = std::make_unique<XYSketch>(xy_bytes, 104, e ? std::stoul(e) : 50000);
        if (std::getenv("XY_FIELDS") && std::atoi(std::getenv("XY_FIELDS"))) { xyf = std::make_unique<XYFieldOracle>(); std::cerr << "XY_FIELDS: per-field groups 32/32/16/16/8, exact counts (unbounded memory)\n"; }
        xy_keys.resize(n);
        for (size_t i = 0; i < n; i++) {
            const packet &q = flows[i];
            xy_keys[i].w[0] = (uint64_t) q.srcIp | ((uint64_t) q.dstIp << 32);
            xy_keys[i].w[1] = (uint64_t) (q.srcPort & 0xffff) | ((uint64_t) (q.dstPort & 0xffff) << 16) | ((uint64_t) (q.protocol & 0xff) << 32);
        }
        const auto g = XYSketch::get_size((int) xy_bytes, 104);
        std::cerr << "XY-Sketch: " << xy_bytes << " bytes, 104 key bits, groups";
        for (int i = 1; i <= g[0]; i++) std::cerr << " " << g[i];
        std::cerr << " (N1 " << xy->n1 << " training items); no table, HH = final estimate >= threshold\n";
    }
    // -D BYTES: PS-ML (github.com/aka334/PS-ML, cms.py): plain Count-Min, 4 rows x w 32-bit counters (w = BYTES / 16),
    // +1 on all rows per packet; hash j of flow f: the key's murmurhash with seed 9900 + j.
    // PSML_DUMP=FILE: per flow (id order) true size and the 4 counters (features for src/psml.py).
    // PSML_EST=FILE: one estimate per flow (id order, from src/psml.py) replaces the CM min as the final estimate.
    // CM_ROWS env: rows of the -D Count-Min (4)
    const int PSML_D = std::getenv("CM_ROWS") ? std::atoi(std::getenv("CM_ROWS")) : 4; size_t psml_w = 0; std::vector<uint32_t> psml_cm; std::vector<double> psml_est;
    auto psml_idx = [&](size_t i, int j) -> size_t { packet q = flows[i]; return (size_t) j * psml_w + q.hash(9900 + (uint32_t) j) % psml_w; };
    if (psml_on) {
        psml_w = psml_bytes / (4 * PSML_D); psml_cm.assign((size_t) PSML_D * psml_w, 0);
        std::cerr << "PS-ML base Count-Min: " << psml_bytes << " bytes (" << PSML_D << " x " << psml_w << " x 32-bit; "
                  << PSML_D * psml_w * 4 << " B used); estimates " << (std::getenv("PSML_EST") ? std::getenv("PSML_EST") : "CM min")
                  << "; no table, HH = final estimate >= threshold\n";
    }
    std::unique_ptr<SwingFilterSketch> swing;
    if (swing_on) {
        const char *e = std::getenv("SWING_SHARE");
        swing = std::make_unique<SwingFilterSketch>(swing_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f]; return q.hash(10100 + (uint32_t) j); }, e ? std::atof(e) : 0.33);
        std::cerr << "Swing Filter + CM: " << swing_bytes << " bytes (filter " << swing->n[0] << " x 4-bit + " << swing->n[1]
                  << " x 8-bit signed, 3 positions; CM 4 x " << swing->cm_w << " x 32-bit; " << swing->bytes_used()
                  << " B used); no table, HH = final estimate >= threshold\n";
    }
    if (swing_on) swing->track = std::getenv("SWING_DUMP") != nullptr;
    // -b: BitMatcher on the 13-byte 5-tuple key
    void *bm = nullptr; size_t bm_buckets = 0;
    auto bm_key = [&](size_t i, char *k) { const packet &q = flows[i]; const uint32_t a = q.srcIp, b = q.dstIp; const uint16_t sp = (uint16_t) q.srcPort, dp = (uint16_t) q.dstPort;
        memcpy(k, &a, 4); memcpy(k + 4, &b, 4); memcpy(k + 8, &sp, 2); memcpy(k + 10, &dp, 2); k[12] = (char) q.protocol; };
    if (bm_on) {
        bm = bm_create(bm_bytes, &bm_buckets, bm_mode);
        std::cerr << (bm_mode == 2 ? "BitMatcher (paper version): " : bm_mode == 1 ? "BitMatcher (authors' code, wrap-around fixed): " : "BitMatcher (authors' code): ") << bm_bytes << " bytes (2 x " << bm_buckets << " x 64-bit buckets; "
                  << 2 * bm_buckets * 8 << " B used); no table, HH = final estimate >= threshold\n";
    }
    std::unique_ptr<LogLogFilterSketch> llf;
    if (llf_on) {
        const char *e = std::getenv("LLF_SHARE");
        llf = std::make_unique<LogLogFilterSketch>(llf_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f]; return q.hash(9700 + (uint32_t) j); }, e ? std::atof(e) : 1.0 / 3,
            std::getenv("LLF_T") ? std::atoi(std::getenv("LLF_T")) : 10, std::getenv("LLF_D") ? std::atoi(std::getenv("LLF_D")) : 3);  // LLF_T: cold threshold (10, <= 15), LLF_D: registers per flow (3)
        llf->authors_seed = std::getenv("LLF_AUTHORS_SEED") && std::atoi(std::getenv("LLF_AUTHORS_SEED"));
        std::cerr << "LogLog Filter + CU: " << llf_bytes << " bytes (filter " << llf->w << " x 4-bit registers, " << llf->D << " per flow, threshold "
                  << llf->threshold << "; CU " << llf->cu_w << " x 32-bit, 3 hashes; " << llf->bytes_used() << " B used; draw "
                  << (llf->authors_seed ? "authors' (f & t)" : "per packet") << "); no table, HH = final estimate >= threshold\n";
    }
    std::unique_ptr<HeavySepSketch> hsep;
    if (hsep_on) {
        const char *e = std::getenv("HSEP_RATIO");
        hsep = std::make_unique<HeavySepSketch>(hsep_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f]; return q.hash(9600 + (uint32_t) j); }, hsep_cm, e ? std::atof(e) : 0.6, 0.4, 1, 8,
            std::getenv("HSEP_KEY_BYTES") ? (size_t) std::atoi(std::getenv("HSEP_KEY_BYTES")) : 13);  // HSEP_KEY_BYTES env: key bytes charged per slot (13; 4 for source-IP keys)
        hsep->cu_first = hsep_cufirst;
        std::cerr << "HeavySeparation " << (hsep_cm ? "HS-CM" : "HS-CU") << ": " << hsep_bytes << " bytes (filter " << hsep->hs_width
                  << " buckets x 8 slots of " << hsep->SLOT_BYTES << " B, " << (hsep_cm ? "CM" : hsep_cufirst ? "CU first-minimum (authors' code)" : "standard CU") << " sketch 3 x " << hsep->w << " x 10-bit; alpha 0.4, beta 1; " << hsep->bytes_used()
                  << " B used); no table, HH = final estimate >= threshold\n";
    }
    std::unique_ptr<AGCSketch> agc;
    if (agc_on) {
        const char *al = std::getenv("AGC_LIGHT");
        const double ratio = al ? std::atof(al) : 50.0 / 512.0;
        agc = std::make_unique<AGCSketch>(agc_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f]; return q.hash(9800 + (uint32_t) j); }, ratio);
        std::cerr << "AGC Sketch: " << agc_bytes << " bytes (light share " << ratio << ": " << agc->P << " positions; "
                  << agc->nb << " heavy buckets of 17 B; " << agc->bytes_used() << " B used); no table, HH = final estimate >= threshold\n";
    }
    std::unique_ptr<TailoredSketch> tailored;
    if (tailored_on) {
        tailored = std::make_unique<TailoredSketch>(tailored_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f]; return q.hash(9700 + (uint32_t) j); });
        std::cerr << "TailoredSketch: " << tailored_bytes << " bytes (3 x " << tailored->w0 << " 8-bit cells, p 1/4, 1/16, 1/32; "
                  << tailored->bytes_used() << " B used); no table, HH = final estimate >= threshold\n";
    }
    if (reliable_on) {
        const char *rs_l = std::getenv("RS_LAMBDA");  // RS_LAMBDA env: error threshold Lambda (default 25, the paper's)
        const int rs_lambda = rs_l ? std::atoi(rs_l) : 25;
        reliable = std::make_unique<ReliableSketch>(reliable_bytes, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f]; return q.hash(9500 + (uint32_t) j); }, rs_lambda);
        std::cerr << "ReliableSketch: " << reliable_bytes << " bytes (Lambda " << rs_lambda << ", MF 2 x " << reliable->mf_w << " x 2-bit, "
                  << reliable->levels << " layers, w0 " << reliable->w[0] << ", 19 B buckets; " << reliable->bytes_used()
                  << " B used); no table, HH = final estimate >= threshold\n";
    }
    // -E BYTES (baseline): a standalone Elastic Sketch (elastic_paper.hpp, as the authors' code: heavy part 1/4 of the
    // bytes, 7 flows + vote- per bucket, lambda 8 (strict), ousted flag-0 entries max-merged into the light part (:paper
    // adds them, the paper's Case 4), light part one row of 8-bit counters). Hash j of flow f: murmurhash of the key with
    // seed 7000 + j. Estimates and reported heavy hitters as with -W.
    const bool elastic_on = elastic_bytes > 0;
    std::unique_ptr<ElasticPaper> elastic;
    if (elastic_on) {
        elastic = std::make_unique<ElasticPaper>(elastic_bytes, 7, [&flows](uint32_t f, int j) -> uint32_t {
            packet q = flows[f];
            return q.hash(7000 + (uint32_t) j);
        }, [&]() { const char *e = std::getenv("ELASTIC_HEAVY");  // ELASTIC_HEAVY env: heavy part share (< 1) or bytes (>= 1); default 1/4
                   if (!e) return 0.25; const double v = std::atof(e); return v < 1 ? v : v / (double) elastic_bytes; }(), 1, 8.0, elastic_paper_add);
        std::cerr << "Elastic Sketch: " << elastic_bytes << " bytes (heavy " << elastic->buckets * (7 * 17 + 4) << " B: " << elastic->buckets << " buckets x 7 flows + vote-, lambda 8, light 1 x "
                  << elastic->light_w << " x 8-bit; ousted flag-0 entries " << (elastic_paper_add ? "added (paper)" : "max-merged (authors' code)")
                  << "); no table, HH = final estimate >= threshold\n";
    }
    // -F BYTES (baseline): the original Cold Filter (Zhou et al., SIGMOD 2018) with a hot sketch, standalone, with the
    // paper's settings (Sec. 6.1, Table 1; github.com/zhouyangpkuer/ColdFilter SC.h / SC_CUSketch.h, checked 2026-11-16):
    // 90% of the bytes for the filter, d1 = d2 = 3 hashes, conservative update; L1 = 65% of the filter in 64-bit words of
    // 16 x 4-bit counters (a flow's 3 counters in one word), L2 = the rest in 16-bit counters capped at T2 = 241. A packet
    // fills L1 up to 15, then L2 up to 241, then goes to the hot sketch: a Count-Min with conservative update, 3 rows of
    // 32-bit counters, with the other 10%. The aggregate-and-report buffer (a speed optimisation) is not modelled.
    // Estimate: L1 if < 15, else 15 + L2 if < 241, else 256 + hot. Estimates and reported heavy hitters as with -W.
    // -F BYTES:old: the earlier setting (until 2026-11-16): d = 4, half of the bytes for the filter.
    struct ColdFilterOrig {
        int D = 3;
        double ffrac = 0.9;  // filter share of the bytes
        const int64_t T2 = 241;
        size_t w1 = 0, w2 = 0;
        std::vector<uint64_t> L1;
        std::vector<uint16_t> L2;
        std::unique_ptr<TowerCuFlex> hot;
        void init(size_t bytes) {
            size_t fb = (size_t) (ffrac * (double) bytes), b1 = fb * 65 / 100;
            w1 = b1 / 8; w2 = (fb - b1) / 2;
            L1.assign(w1, 0); L2.assign(w2, 0);
            hot = std::make_unique<TowerCuFlex>(std::vector<int>{32, 32, 32}, bytes - fb);
        }
        size_t word(packet &p) const { return p.hash(8000) % w1; }
        int off(packet &p, int r) const { return ((p.hash(8001) >> (4 * r)) & 0xF) * 4; }
        size_t l2(packet &p, int r) const { return p.hash(8100 + r) % w2; }
        int64_t l1min(packet &p) const { int64_t m = 15; uint64_t w = L1[word(p)]; for (int r = 0; r < D; r++) m = std::min<int64_t>(m, (w >> off(p, r)) & 0xF); return m; }
        int64_t l2min(packet &p) const { int64_t m = T2; for (int r = 0; r < D; r++) m = std::min<int64_t>(m, L2[l2(p, r)]); return m; }
        void insert(packet &p) {
            int64_t v1 = l1min(p);
            if (v1 < 15) {  // CU in L1: raise the flow's counters to v1 + 1
                uint64_t &w = L1[word(p)];
                for (int r = 0; r < D; r++) { int o = off(p, r); if ((int64_t) ((w >> o) & 0xF) < v1 + 1) w = (w & ~(0xFULL << o)) | ((uint64_t) (v1 + 1) << o); }
                return;
            }
            int64_t v2 = l2min(p);
            if (v2 < T2) { for (int r = 0; r < D; r++) { uint16_t &v = L2[l2(p, r)]; if (v < v2 + 1) v = (uint16_t) (v2 + 1); } return; }
            hot->InsertSketchN(p, 1);
        }
        int64_t query(packet &p) const {
            int64_t v1 = l1min(p);
            if (v1 < 15) return v1;
            int64_t v2 = l2min(p);
            if (v2 < T2) return 15 + v2;
            return 15 + T2 + hot->QuerySketch(p);
        }
    } cforig;
    const bool cforig_on = cforig_bytes > 0;
    if (cforig_on) {
        if (cforig_old) { cforig.D = 4; cforig.ffrac = 0.5; }
        cforig.init(cforig_bytes);
        const size_t cf_fb = (size_t) (cforig.ffrac * (double) cforig_bytes);
        std::cerr << "Cold Filter (orig, CU, d " << cforig.D << ", filter " << cf_fb << " B): L1 " << cforig.w1
                  << " words x 16 x 4-bit, L2 " << cforig.w2 << " x 16-bit (T2 241), hot CU Count-Min 3 x 32-bit of "
                  << cforig_bytes - cf_fb << " bytes; no table, HH = final estimate >= threshold\n";
    }
    if (tower_on) {
        std::cerr << "Tower Sketch (CU): rows";
        for (int b : KT.tower_bits) std::cerr << ' ' << b;
        std::cerr << " bits, " << KT.tower_bytes << " bytes; no table, HH = final estimate >= threshold\n";
    }
    // A flow's sketch estimate (-C: the CS for a flow in the Bloom filter, else the cold Count-Min), floored at -Q.
    if (CF.exact) CF.prom.assign(n, 0);
    if (CF.on) CF.truly.assign(n, 0);
    auto est_sketch = [&](packet q, uint32_t qid) -> int64_t {
        int64_t e;
        if (!CF.on || CF.promoted(q, qid)) e = report_floor ? cs.QuerySigned(q) : cs.QuerySketch(q);
        else if (CF.dk) e = 1 + CF.query(q);
        else if (CF.s1on) { int64_t a = CF.s1query(q); e = a < CF.T1 ? a : CF.T1 + CF.query(q); }
        else e = CF.query(q);
        return report_floor ? e : std::max<int64_t>(e, est_floor);  // -q: floored only when reported (final_est)
    };
    // One packet of a flow outside the table: into the CS, or (-C) into the cold Count-Min until it reaches T, when
    // the flow is promoted (its Count-Min estimate moves to the CS) and set in the Bloom filter.
    // Hand-off diagnostic (<prefix>_handoff.csv, with -C): for every flow promoted by its own packets, the amount moved
    // to the big sketch at promotion and its true packet count at that moment (set by the main loop from last_moved).
    int64_t last_moved = -1;
    std::vector<int64_t> ho_moved, ho_seen;
    if (CF.on) { ho_moved.assign(n, -1); ho_seen.assign(n, 0); }
    auto sketch_packet = [&](packet &q, uint32_t qid) {
        if (!CF.on || CF.promoted(q, qid)) { cs.InsertSketch(q); return; }
        if (CF.large && g_iplen >= CF.large) {
            // -C ...,large:L: a large packet promotes the flow at once, as a promotion at T would: whatever the small
            // sketch holds for it moves to the CS (subtracted from the small sketch unless nosub), plus this packet.
            int64_t cq = CF.query(q);
            CF.promote(q, qid);
            CF.large_promos++;
            if (!CF.nosub && cq > 0) CF.sub(q, cq);
            cs.InsertSketchN(q, CF.off() + cq + 1);
            last_moved = CF.off() + cq + 1;
            return;
        }
        if (CF.satpromo) {
            // -C ...,cs,satpromo: promotion when this packet would saturate one of the flow's counters (+MAXC or -MAXC),
            // instead of when the estimate reaches T. The packet is not added to the small sketch; the flow's current
            // estimate (median, >= 0) is subtracted from its counters (unless nosub) and moved to the CS with this packet.
            if (CF.would_saturate(q)) {
                int64_t cq = CF.query(q);
                int64_t ms = CF.satsigned ? CF.median_signed(q) : cq;  // satsigned: subtract the signed median
                CF.promote(q, qid);
                CF.sat_promos++;
                if (!CF.nosub && ms != 0) CF.sub(q, ms);
                cs.InsertSketchN(q, cq + 1);
                last_moved = cq + 1;
            } else CF.add(q, 1);
            return;
        }
        if (CF.s1on && CF.s1query(q) < CF.T1) { CF.s1add(q); return; }  // still in stage 1
        CF.add(q, 1);
        int64_t cq = CF.query(q);
        if (CF.off() + cq >= CF.T) {
            CF.promote(q, qid);
            if (!CF.nosub) CF.sub(q, cq);
            cs.InsertSketchN(q, CF.off() + cq);
            last_moved = CF.off() + cq;
        }
    };
    // -X SIZE:N[:SEED] (diagnostic): follow N random flows of exactly SIZE packets (requires -C ...,cs). Every packet
    // of theirs is logged in <prefix>_trace.csv with the small sketch's signed row values (sign x counter) after the
    // packet, their median, the big CS estimate and the reported estimate; <prefix>_trace_rows.csv explains each
    // final row value by the flows that share the counter.
    std::unordered_map<uint32_t, int> traced;
    std::ofstream trace_out;
    auto row_vals = [&](packet &q) {
        std::string r;
        for (int k = 0; k < CF.ROWS; k++) r += (k ? ";" : "") + std::to_string(CF.sgn(q, k) * CF.sc[CF.idx(q, k)]);
        return r;
    };
    if (!trace_spec.empty()) {
        if (!CF.on || !CF.cs) throw std::invalid_argument("-X needs -C ...,cs");
        std::stringstream ts_(trace_spec);
        std::string x;
        std::vector<uint64_t> v;
        while (std::getline(ts_, x, ':')) v.push_back(std::stoull(x));
        if (v.size() < 2) throw std::invalid_argument("-X SIZE:N[:SEED]");
        std::vector<uint32_t> cand;
        for (size_t i = 0; i < n; i++) if (sizes[i] == v[0]) cand.push_back((uint32_t) i);
        std::mt19937_64 rng(v.size() > 2 ? v[2] : 1);
        std::shuffle(cand.begin(), cand.end(), rng);
        for (size_t i = 0; i < std::min<size_t>(v[1], cand.size()); i++) traced[cand[i]] = (int) i;
        trace_out.open(prefix + "_trace.csv");
        trace_out << "flow,pkt,ts,global_pkt,path,rows,median,big_cs,estimate\n";
    }
    if (CF.on)
        std::cerr << (CF.cs ? "Cold Count Sketch: " : "Cold Count-Min: ") << CF.ROWS << " x " << CF.width << " " << CF.bits << "-bit counters, T " << CF.T << (CF.exact ? std::string(", exact tracking") : ", Bloom filter "
                  + std::to_string(CF.bf_bits) + " bits, " + std::to_string(CF.bf_k) + " hashes") << (CF.csonly ? ", only flows in the CS qualify" : "")
                  << (CF.s1on ? ", stage 1: 4 x " + std::to_string(CF.s1w) + " " + std::to_string(CF.s1bits) + "-bit counters capped at " + std::to_string(CF.T1) : std::string()) << "\n";
    // Per-flow simulation bookkeeping (indexed by flow id):
    //   in_map: flow currently in the table; sketch_at_detect: estimate at admission (with -Z also the amount deleted
    //   from the CS, since the whole estimate is in the CS); map_count: exact count since; the rest is for the outputs.
    //   direct: -O / -T flow admitted straight to the table, never counted in the sketch (its whole entry is exact).
    std::vector<char> in_map(n, 0), was_evicted(n, 0), direct(n, 0);
    std::vector<int64_t> sketch_at_detect(n, 0);
    std::vector<uint32_t> map_count(n, 0);
    std::vector<double> first_ts(n, -1.0), detect_ts(n, -1.0);
    std::vector<uint64_t> seen(n, 0), before_detect(n, 0);
    // table: (current size = sketch_at_detect + map_count, flow id) of the table flows, smallest first ("min" policy).
    std::set<std::pair<int64_t, uint32_t>> table;
    size_t map_size = 0, map_tp = 0, map_fp = 0, rejected_full = 0;
    uint64_t count = 0, pkts_map = 0, pkts_sketch = 0, evictions = 0, readmissions = 0, alias_pkts = 0;
    // Timeline (<prefix>_timeline.csv): packets, admissions, evictions, readmissions, rejections per 0.1 s bin.
    const size_t TL_BINS = 1200;  // 120 s
    std::vector<uint64_t> tl_pk(TL_BINS, 0), tl_ad(TL_BINS, 0), tl_ev(TL_BINS, 0), tl_re(TL_BINS, 0), tl_rj(TL_BINS, 0);
    size_t tl_b = 0;

    // PQA (-A): queues = map_cap / W, a power of two (pq_array indexes queues with the low hash bits).
    const bool PQ = pq_ways > 0;
    size_t pq_bits = 0;
    if (PQ) {
        size_t queues = pq_ways ? map_cap / pq_ways : 0;
        while (((size_t) 1 << pq_bits) < queues) pq_bits++;
        if (map_cap % pq_ways || ((size_t) 1 << pq_bits) != queues) {
            std::cerr << "-A W: W must divide -M and -M / W must be a power of two\n";
            return 1;
        }
    }
    pq_array pqa(PQ ? (uint) pq_ways : 1, (uint) pq_bits, 32, 2000);
    pqa.match_key = pq_key;

    // Exact table: count one more packet in flow o's entry (keeps the ordered set keyed by the current size).
    auto count_in_entry = [&](uint32_t o) {
        int64_t size = sketch_at_detect[o] + map_count[o];
        table.erase({size, o});
        map_count[o]++;
        table.insert({size + 1, o});
        pkts_map++;
    };
    // Bookkeeping when flow ev leaves the table (it is counted in the CS again and checked by the rule).
    auto mark_evicted = [&](uint32_t ev) {
        in_map[ev] = 0;
        map_count[ev] = 0;
        sketch_at_detect[ev] = 0;
        was_evicted[ev] = 1;
        direct[ev] = 0;
        map_size--;
        if (is_hh[ev]) map_tp--; else map_fp--;
        evictions++;
        tl_ev[tl_b]++;
    };
    // Exact table: evict flow ev, writing its exact count back to the CS (+ the deleted estimate with -Z).
    auto evict = [&](uint32_t ev) {
        table.erase({sketch_at_detect[ev] + map_count[ev], ev});
        int64_t k = map_count[ev] + ((feat_del || direct[ev]) ? sketch_at_detect[ev] : 0);  // -Z / direct: the whole entry
        if (k != 0) cs.InsertSketchN(flows[ev], k);
        mark_evicted(ev);
    };

    // ---------------- Pass 2: online simulation ----------------
    pcpp::PcapFileReaderDevice reader(filename.c_str());
    if (!reader.open()) { std::cerr << "Error opening the pcap file\n"; return 1; }
    pcpp::RawPacket raw;
    packet p;
    double t, t0 = 0.0, last_ts = 0.0;
    double dk_next = 0.0;   // -C dk: time of the next doorkeeper clear (the first one happens at the first packet)
    uint64_t dk_clears = 0;
    bool first_packet = true;
    while (reader.getNextPacket(raw)) {
        if (!parse_packet(raw, p, t)) continue;
        if (first_packet) { t0 = t; first_packet = false; }
        double ts = std::max(t - t0, last_ts);  // seconds since the first packet, made monotonic
        if (CF.dk && ts >= dk_next) {  // -C dk: clear the doorkeeper every dk_period seconds
            std::fill(CF.s1c.begin(), CF.s1c.end(), 0);
            dk_next = (std::floor(ts / CF.dk_period) + 1) * CF.dk_period;
            dk_clears++;
        }
        last_ts = ts;
        tl_b = std::min(TL_BINS - 1, (size_t) (ts * 10.0));
        tl_pk[tl_b]++;
        uint32_t id = flow_id.at(p);
        {   // STREAM_DUMP=FILE: the trace as one flow id per line (diagnostics; static unique_ptr flushes at exit)
            static std::unique_ptr<std::ofstream> so = std::getenv("STREAM_DUMP") ? std::make_unique<std::ofstream>(std::getenv("STREAM_DUMP")) : nullptr;
            if (so) *so << id << '\n';
        }
        count++;
        seen[id]++;
        if (first_ts[id] < 0) first_ts[id] = ts;
        if (single_mode && sizes[id] == 1) continue;  // -1: singletons never reach the data plane
        if (tower_on) { tower.InsertSketchN(p, 1); pkts_sketch++; continue; }  // -W: Tower only
        if (sieve_on) { sieve->insert(id); pkts_sketch++; continue; }          // -V: SieveSketch only
        if (ladder_on) { ladder->insert(id); pkts_sketch++; continue; }        // -L: LadderFilter + CU only
        if (reliable_on) { reliable->insert(id); pkts_sketch++; continue; }    // -R: ReliableSketch only
        if (swing_on) { swing->insert(id); pkts_sketch++; continue; }  // -g: Swing Filter + CM only
        if (bm_on) { char k[13]; bm_key(id, k); bm_insert(bm, k); pkts_sketch++; continue; }  // -b: BitMatcher only
        if (psml_on) { for (int j = 0; j < PSML_D; j++) psml_cm[psml_idx(id, j)]++; pkts_sketch++; continue; }  // -D: PS-ML CM only
        if (llf_on) { llf->insert(id); pkts_sketch++; continue; }       // -N: LogLog Filter + CU only
        if (hsep_on) { hsep->insert(id); pkts_sketch++; continue; }     // -H: HeavySeparation only
        if (xy_on && xyf) { xyf->insert(xy_keys[id]); pkts_sketch++; continue; }
        if (xy_on) { xy->insert(xy_keys[id]); pkts_sketch++; continue; }       // -I: XY-Sketch only
        if (air_on) { air->insert(id); pkts_sketch++; continue; }            // -J: Air Sketch only
        if (agc_on) { agc->insert(id); pkts_sketch++; continue; }            // -Y: AGC Sketch only
        if (tailored_on) { tailored->insert(id); pkts_sketch++; continue; }  // -U: TailoredSketch only
        if (salsa_on) { salsa->insert(id); pkts_sketch++; continue; }          // -G: SALSA CUS only
        if (elastic_on) { elastic->insert(id); pkts_sketch++; continue; }      // -E: Elastic Sketch only
        if (cforig_on) { cforig.insert(p); pkts_sketch++; continue; }          // -F: Cold Filter only

        // Table lookup first. PQA: any entry of the flow's queue that matches (key, or fingerprint with ",fp", where
        // a flow outside the table can be counted in another flow's entry: an alias) takes the packet.
        if (PQ) {
            if (pqa.count_packet(p)) { pkts_map++; alias_pkts += !in_map[id]; continue; }
        } else if (in_map[id]) {
            if (!traced.empty() && traced.count(id)) trace_out << traced[id] << ',' << seen[id] << ',' << ts << ',' << count << ",table,,,,\n";
            count_in_entry(id);
            continue;
        }

        // -O / -T: a flow the oracle flags (after the warm-up) goes straight to the table and never touches the sketch.
        // Only at the flow's first packet (nothing of it in the sketch yet); later admissions (after a rejection, an
        // eviction or the warm-up) take the usual path: count in the sketch, then admit at the true count (-Z deletes it).
        const bool to_table = known && map_cap > 0 && ts >= warmup && seen[id] == 1 && (topk_on ? is_top[id] : is_hh[id]);
        // Any other flow: count the packet in the CS, then check the rule (after the warm-up).
        bool was_prom_trace = !traced.empty() && traced.count(id) && CF.promoted(p, id);
        if (!to_table) {
            sketch_packet(p, id);
            pkts_sketch++;
        } else pkts_map++;
        if (last_moved >= 0) { if (ho_moved[id] < 0) { ho_moved[id] = last_moved; ho_seen[id] = (int64_t) seen[id]; } last_moved = -1; }
        if (!to_table && !traced.empty() && traced.count(id)) {
            const char *path = was_prom_trace ? "big_cs" : CF.promoted(p, id) ? "promoted_now" : "small";
            trace_out << traced[id] << ',' << seen[id] << ',' << ts << ',' << count << ',' << path << ',' << row_vals(p) << ','
                      << CF.query(p) << ',' << cs.QuerySketch(p) << ',' << est_sketch(p, id) << '\n';
        }
        if (map_cap == 0) continue;  // -M 0: no table, no rule
        if (ts < warmup) continue;
        if (!to_table && CF.on && CF.csonly && !CF.promoted(p, id)) continue;  // -C ...,csonly: still in the Count-Min, cannot qualify
        int64_t mi = to_table ? 0 : est_sketch(p, id);  // includes this packet; -C, -Q floor
        if (topk_on ? !is_top[id] : oracle ? !is_hh[id] : (double) mi / (double) count < share) continue;

        // Flagged: find room. Exact table: anywhere; when full (policy "min") evict the smallest entry of the whole
        // table if the newcomer is strictly larger. PQA: a free way of the flow's queue, else the smallest entry of
        // that queue if the newcomer is strictly larger; the evicted count goes back into the CS.
        // Starting value of the entry: the CS estimate; the oracle knows the flow is a heavy hitter from its first
        // packet, so it starts the entry at the flow's true count so far (1 at the first packet) instead.
        int64_t est_now = known ? (int64_t) seen[id] : mi;
        bool admit = map_size < map_cap;
        if (PQ) {
            pq_array::Evicted ev;
            admit = pqa.admit(p, est_now, policy == "min", ev);
            if (ev.any) {
                // write-back: the whole entry with -Z (its estimate was deleted from the CS at admission), else
                // only the packets counted since admission
                const uint32_t eid = flow_id.at(ev.c_id);
                int64_t k = (feat_del || direct[eid]) ? ev.count : ev.count - ev.base;
                if (k != 0) cs.InsertSketchN(ev.c_id, k);
                mark_evicted(eid);
            }
        } else if (!admit && policy == "min" && est_now > table.begin()->first) {
            evict(table.begin()->second);
            admit = true;
        }
        if (!admit) {
            rejected_full++;
            tl_rj[tl_b]++;
            if (to_table) { sketch_packet(p, id); pkts_sketch++; pkts_map--; }  // not admitted: the packet goes to the sketch
            continue;
        }
        direct[id] = to_table;

        // Admission: the entry starts at the CS estimate; this packet is already in it, so map_count starts at 0.
        in_map[id] = 1;
        map_size++;
        if (is_hh[id]) map_tp++; else map_fp++;
        if (detect_ts[id] < 0) { detect_ts[id] = ts; before_detect[id] = seen[id]; }
        if (was_evicted[id]) { readmissions++; tl_re[tl_b]++; }
        tl_ad[tl_b]++;
        sketch_at_detect[id] = est_now;
        if (!PQ) table.insert({est_now, id});
        // -Z: delete the flow's estimate from the sketch it came from. -C: a flow not yet in the Bloom filter has its
        // estimate in the Count-Min (deleted there); either way it is set in the Bloom filter, so its later reads and
        // its eviction write-back use the CS.
        int64_t cs_part = to_table ? 0 : est_now;  // direct: nothing of the flow is in any sketch
        if (CF.on && to_table) CF.promote(p, id);
        else if (CF.on) {
            bool pr = CF.promoted(p, id);
            cs_part = pr ? est_now : 0;
            if (!pr && feat_del && (!CF.s1on || CF.s1query(p) >= CF.T1))  // stage 1 is never subtracted
                CF.sub(p, std::max<int64_t>(0, est_now - CF.off()));
            CF.promote(p, id);
        }
        if (feat_del && cs_part != 0) cs.InsertSketchN(p, -cs_part);
    }
    reader.close();
    if (CF.on) {  // promotions: flows promoted themselves, by true size, and flows read through a Bloom false positive
        uint64_t np = 0, np_small = 0, fp = 0;
        for (size_t i = 0; i < n; i++) {
            if (CF.truly[i]) { np++; np_small += sizes[i] < (uint64_t) CF.T; }
            else if (!in_map[i] && CF.promoted(flows[i], (uint32_t) i)) fp++;
        }
        if (CF.cs) {  // peak |value| per small-CS counter: what a SALSA-style 2 -> 4 -> 8-bit signed layout would need
            size_t h[4] = {0, 0, 0, 0}, pair4 = 0, quad8 = 0, npair = 0, nquad = 0;
            for (size_t r = 0; r < (size_t) CF.ROWS; r++)
                for (size_t j = 0; j + 3 < CF.width; j += 4) {
                    uint8_t q[4]; for (int u = 0; u < 4; u++) { q[u] = CF.peak[r * CF.width + j + u]; h[q[u] <= 1 ? 0 : q[u] <= 7 ? 1 : q[u] < (uint8_t) CF.MAXC ? 2 : 3]++; }
                    for (int u = 0; u < 4; u += 2) { npair++; pair4 += std::max(q[u], q[u + 1]) > 1; }
                    nquad++; quad8 += *std::max_element(q, q + 4) > 7;
                }
            const double tot = (double) (h[0] + h[1] + h[2] + h[3]);
            std::cerr << "Small CS peak |value|: <= 1 " << h[0] / tot << ", 2-7 " << h[1] / tot << ", 8-" << CF.MAXC - 1 << " " << h[2] / tot
                      << ", >= " << CF.MAXC << " (clamped) " << h[3] / tot << "; aligned pairs with a peak > 1 " << (double) pair4 / npair
                      << ", aligned quads with a peak > 7 " << (double) quad8 / nquad << "\n";
            // |value| per small-CS counter at the end of the trace
            size_t e[5] = {0, 0, 0, 0, 0}, pos = 0, neg = 0;
            for (size_t i = 0; i < (size_t) CF.ROWS * CF.width; i++) {
                const int v = CF.sc[i], a = std::abs(v);
                e[a == 0 ? 0 : a <= 7 ? 1 : a <= 15 ? 2 : a < CF.MAXC ? 3 : 4]++;
                pos += v >= CF.MAXC; neg += v <= -CF.MAXC;
            }
            const double et = (double) CF.ROWS * CF.width;
            std::cerr << "Small CS |value| at the end: 0 " << e[0] / et << ", 1-7 " << e[1] / et << ", 8-15 " << e[2] / et << ", 16-"
                      << CF.MAXC - 1 << " " << e[3] / et << ", " << CF.MAXC << " (clamped) " << e[4] / et << " (+" << CF.MAXC << ": " << pos
                      << ", -" << CF.MAXC << ": " << neg << " of " << (size_t) et << " counters)\n";
        }
        std::cerr << "Promoted: " << np << " flows (" << np_small << " with fewer than T packets in total";
        if (CF.large) std::cerr << "; " << CF.large_promos << " by a packet of >= " << CF.large << " bytes";
        if (CF.satpromo) std::cerr << "; promotion on counter saturation";
        std::cerr << "); read from the big CS by a Bloom false positive: " << fp << "\n";
    }
    if (CF.dk) std::cerr << "Doorkeeper: 4 x " << CF.s1w << " bits, cleared " << dk_clears << " times\n";

    // ---------------- Evaluation ----------------
    // Final estimate: the table entry (own, or with -A the one the fingerprint matches), else the CS.
    auto final_est = [&](size_t i) -> double {
        if (single_mode == 1 && sizes[i] == 1) return 1.0;
        if (tower_on) return (double) std::max<int64_t>(tower.QuerySketch(flows[i]), est_floor);
        if (sieve_on) return (double) std::max<int64_t>(sieve->query((uint32_t) i), est_floor);
        if (ladder_on) return (double) std::max<int64_t>(ladder->query((uint32_t) i), est_floor);
        if (reliable_on) return (double) std::max<int64_t>(reliable->query((uint32_t) i), est_floor);
        if (swing_on) return (double) std::max<int64_t>(swing->query((uint32_t) i), est_floor);
        if (bm_on) { char k[13]; bm_key(i, k); return std::max(bm_query(bm, k), (double) est_floor); }
        if (psml_on) {
            if (!psml_est.empty()) return std::max(psml_est[i], (double) est_floor);
            uint32_t m = UINT32_MAX; for (int j = 0; j < PSML_D; j++) m = std::min(m, psml_cm[psml_idx(i, j)]); return std::max((double) m, (double) est_floor);
        }
        if (llf_on) return std::max(llf->query((uint32_t) i), (double) est_floor);
        if (hsep_on) return (double) std::max<int64_t>(hsep->query((uint32_t) i), est_floor);
        if (xy_on && xyf) return (double) std::max<int64_t>(xyf->query(xy_keys[i]), est_floor);
        if (xy_on) return (double) std::max<int64_t>(xy->query(xy_keys[i]), est_floor);
        if (air_on) return (double) std::max<int64_t>(air->query((uint32_t) i), est_floor);
        if (agc_on) return (double) std::max<int64_t>(agc->query((uint32_t) i), est_floor);
        if (tailored_on) return (double) std::max<int64_t>(tailored->query((uint32_t) i), est_floor);
        if (salsa_on) return (double) std::max<int64_t>(salsa->query((uint32_t) i), est_floor);
        if (elastic_on) return (double) std::max<int64_t>(elastic->query((uint32_t) i), est_floor);
        if (cforig_on) { packet q = flows[i]; return (double) std::max<int64_t>(cforig.query(q), est_floor); }
        double v;
        if (PQ) {
            pq_count_t e = pqa.query(flows[i]);
            v = e >= 0 ? (double) e : (double) est_sketch(flows[i], (uint32_t) i);
        } else v = in_map[i] ? (double) (sketch_at_detect[i] + map_count[i]) : (double) est_sketch(flows[i], (uint32_t) i);
        return report_floor ? std::max(v, (double) est_floor) : v;  // -q: the floor applies to every reported estimate
    };
    if (psml_on && std::getenv("PSML_DUMP")) {
        std::ofstream o(std::getenv("PSML_DUMP")); o << "true,c1,c2,c3,c4\n";
        for (size_t i = 0; i < sizes.size(); i++) { o << sizes[i]; for (int j = 0; j < PSML_D; j++) o << ',' << psml_cm[psml_idx(i, j)]; o << '\n'; }
    }
    // PSML_DUMP_CM=FILE: the whole Count-Min (uint32 w, then 4 rows of w uint32 counters), for synthetic large flows
    if (psml_on && std::getenv("PSML_DUMP_CM")) {
        std::ofstream o(std::getenv("PSML_DUMP_CM"), std::ios::binary); const uint32_t w32 = (uint32_t) psml_w;
        o.write((const char *) &w32, 4); o.write((const char *) psml_cm.data(), psml_cm.size() * 4);
    }
    if (psml_on && std::getenv("PSML_EST")) {
        std::ifstream in(std::getenv("PSML_EST")); double v; while (in >> v) psml_est.push_back(v);
        if (psml_est.size() != sizes.size()) { std::cerr << "PSML_EST: " << psml_est.size() << " estimates for " << sizes.size() << " flows\n"; return 1; }
    }
    // SWING_DUMP=MIN (with -g): <prefix>_swing_flows.csv, flows >= MIN packets: true size, s1, s2, CM (-1 if not read),
    // final estimate, packets recorded in layer 2 and in the CM
    if (swing_on && std::getenv("SWING_DUMP")) {
        const uint64_t mn = std::stoull(std::getenv("SWING_DUMP"));
        std::ofstream so(prefix + "_swing_flows.csv"); so << "true_pkts,s1,s2,cm,estimate,pkts_l2,pkts_cm\n";
        for (size_t i = 0; i < sizes.size(); i++) if ((uint64_t) sizes[i] >= mn) { int64_t p3[3]; swing->parts((uint32_t) i, p3);
            so << sizes[i] << ',' << p3[0] << ',' << p3[1] << ',' << p3[2] << ',' << swing->query((uint32_t) i) << ',' << swing->got(swing->n_l2, (uint32_t) i) << ',' << swing->got(swing->n_cm, (uint32_t) i) << '\n'; }
    }
    // EST_DUMP=MIN (any method): <prefix>_est_flows.csv, every flow of >= MIN packets: true size, final estimate
    if (std::getenv("EST_DUMP")) {
        const uint64_t mn = std::stoull(std::getenv("EST_DUMP"));
        std::ofstream eo(prefix + "_est_flows.csv"); eo << "true_pkts,estimate\n";
        for (size_t i = 0; i < sizes.size(); i++) if ((uint64_t) sizes[i] >= mn) eo << sizes[i] << ',' << final_est(i) << '\n';
    }
    // LADDER_DUMP=MIN (with -L): <prefix>_ladder_flows.csv, every flow of >= MIN packets: true size, the count it
    // forwarded to the CU, the CU estimate, the final estimate (diagnostics)
    if (ladder_on && std::getenv("LADDER_DUMP")) {
        const uint64_t mn = std::stoull(std::getenv("LADDER_DUMP"));
        std::ofstream lo(prefix + "_ladder_flows.csv"); lo << "true_pkts,forwarded,estimate\n";
        for (size_t i = 0; i < sizes.size(); i++) if ((uint64_t) sizes[i] >= mn)
            lo << sizes[i] << ',' << ladder->forwarded((uint32_t) i) << ',' << final_est(i) << '\n';
    }
    std::ofstream hh_out(prefix + "_online_hh.csv"), fp_out(prefix + "_online_fp.csv");
    hh_out << std::setprecision(10) << "flow,true_pkts,first_ts,detect_ts,delay,pkts_before_detect,estimate,abs_err,rel_err\n";
    fp_out << std::setprecision(10) << "flow,true_pkts,first_ts,detect_ts,pkts_before_detect\n";
    double sum_re[2] = {}, sum_ae[2] = {};  // [0 = HH, 1 = non-HH]
    double cat_n[3] = {}, cat_re[3] = {}, cat_ae[3] = {};  // small (< -S) / medium / heavy (HH)
    // <prefix>_sizeerr.csv: every flow of size 1..32 by true size, wherever its estimate comes from
    // (source: 0 table, 1 big CS (promoted / Bloom positive), 2 small sketch; without -C: 0 table, 1 CS)
    const int SZMAX = 32;
    std::vector<double> se_n(SZMAX + 1), se_err(SZMAX + 1), se_ae(SZMAX + 1), se_re(SZMAX + 1), se_src[3];
    std::vector<double> se_exact(SZMAX + 1), se_w2(SZMAX + 1), se_w25(SZMAX + 1);  // within 0, +-2 packets, +-25%
    for (auto &v : se_src) v.assign(SZMAX + 1, 0);
    std::vector<std::vector<float>> se_abs(SZMAX + 1);
    // <prefix>_sizebins.csv: flows outside the table at the end, by true size (1..32 one per bin, then geometric bins
    // up to the HH threshold, then HH): the estimate against reporting 1 for every such flow
    std::vector<uint64_t> sb_lo;
    for (uint64_t z = 1; z <= 32; z++) sb_lo.push_back(z);
    for (double z = 40; z < 1e9; z *= 1.25) sb_lo.push_back((uint64_t) z);
    const size_t SB = sb_lo.size();
    std::vector<double> sb_n(SB), sb_ae(SB), sb_re(SB), sb_ae1(SB), sb_re1(SB), sb_win(SB), sb_tie(SB), sb_w25(SB);
    // <prefix>_confusion.csv: every flow of true size 1..60 against its final estimate (rounded, 0..119, 120 = 120 or more)
    std::vector<std::vector<uint64_t>> conf(61, std::vector<uint64_t>(121, 0));
    // <prefix>_disthist.csv: flow-size distribution, true against estimated (final estimate rounded; estimates above
    // twice the largest flow are put at that value), every size with a flow
    const size_t DH = 2 * (size_t) *std::max_element(sizes.begin(), sizes.end()) + 2;
    std::vector<uint64_t> dh_true(DH, 0), dh_est(DH, 0);
    auto sb_bin = [&](uint64_t z) { return (size_t) (std::upper_bound(sb_lo.begin(), sb_lo.end(), z) - sb_lo.begin() - 1); };
    // -C diagnostic (<prefix>_smallsrc.csv): small flows outside the table at the end, by where their estimate comes
    // from: 0 small sketch (not promoted), 1 big CS by a Bloom false positive (never promoted itself), 2 big CS, promoted
    double ss_n[4] = {}, ss_re[4] = {}, ss_ae[4] = {}, ss_over[4] = {};
    // <prefix>_srcclass.csv: every flow by where its final estimate comes from (0 table, 1 small sketch, 2 big CS after
    // its own promotion, 3 big CS by a Bloom false positive; without -C: 0 table, 2 big CS) and by class (small /
    // medium / heavy): flows, sum of relative and absolute errors
    double sc_n[4][3] = {}, sc_re[4][3] = {}, sc_ae[4][3] = {};
    // and for flows in the small sketch, by true size 1..15: count, mean signed error, mean |error|, share read as 1
    double sz_n[16] = {}, sz_err[16] = {}, sz_ae[16] = {}, sz_one[16] = {};
    std::vector<std::vector<float>> sz_abs(16);  // |error| per flow, for the median and 90th percentile
    // (without -C the same per-size statistics are kept for small flows outside the table, read from the CS)
    std::vector<double> delays, before_frac;
    for (size_t i = 0; i < n; i++) {
        double est = final_est(i);
        double ae = std::fabs(est - (double) sizes[i]), re = ae / (double) sizes[i];
        int cat = is_hh[i] ? 2 : sizes[i] < small_cut ? 0 : 1;
        cat_n[cat]++; cat_re[cat] += re; cat_ae[cat] += ae;
        {
            const bool tab0 = PQ ? pqa.query(flows[i]) >= 0 : (bool) in_map[i];
            const int sc = tab0 ? 0 : !CF.on ? 2 : !CF.promoted(flows[i], (uint32_t) i) ? 1 : CF.truly[i] ? 2 : 3;
            sc_n[sc][cat]++; sc_re[sc][cat] += re; sc_ae[sc][cat] += ae;
        }
        dh_true[std::min<uint64_t>(sizes[i], DH - 1)]++;
        dh_est[(size_t) std::clamp<int64_t>(std::llround(est), 0, DH - 1)]++;
        if (sizes[i] <= 60) conf[sizes[i]][(size_t) std::clamp<int64_t>(std::llround(est), 0, 120)]++;
        if (!(PQ ? pqa.query(flows[i]) >= 0 : (bool) in_map[i])) {
            size_t k = sb_bin(sizes[i]);
            double ae1 = (double) sizes[i] - 1.0;
            sb_n[k]++; sb_ae[k] += ae; sb_re[k] += re; sb_ae1[k] += ae1; sb_re1[k] += ae1 / (double) sizes[i];
            sb_win[k] += ae < ae1 - 0.5; sb_tie[k] += std::fabs(ae - ae1) < 0.5; sb_w25[k] += ae <= 0.25 * (double) sizes[i];
        }
        if (sizes[i] <= (uint64_t) SZMAX) {
            int z = (int) sizes[i];
            bool tab = PQ ? pqa.query(flows[i]) >= 0 : (bool) in_map[i];
            packet q = flows[i];
            int src = tab ? 0 : (!CF.on || CF.promoted(q, (uint32_t) i)) ? 1 : 2;
            se_n[z]++; se_err[z] += est - (double) sizes[i]; se_ae[z] += ae; se_re[z] += re; se_src[src][z]++;
            se_exact[z] += ae < 0.5; se_w2[z] += ae <= 2.0; se_w25[z] += ae <= 0.25 * (double) sizes[i];
            se_abs[z].push_back((float) ae);
        }
        if (CF.on && cat == 0 && !in_map[i] && final_est(i) >= 0) {
            packet q = flows[i];
            int src = !CF.promoted(q, (uint32_t) i) ? (CF.s1on && !CF.dk && CF.s1query(q) < CF.T1 ? 3 : 0) : CF.truly[i] ? 2 : 1;
            ss_n[src]++; ss_re[src] += re; ss_ae[src] += ae; ss_over[src] += est > (double) sizes[i];
            if ((src == 0 || src == 3) && sizes[i] < 16) {
                int z = (int) sizes[i];
                sz_n[z]++; sz_err[z] += est - (double) sizes[i]; sz_ae[z] += ae; sz_one[z] += est == 1.0;
                sz_abs[z].push_back((float) ae);
            }
        } else if (!CF.on && cat == 0 && !in_map[i] && sizes[i] < 16) {
            int z = (int) sizes[i];
            sz_n[z]++; sz_err[z] += est - (double) sizes[i]; sz_ae[z] += ae; sz_one[z] += est == 1.0;
            sz_abs[z].push_back((float) ae);
        }
        sum_re[is_hh[i] ? 0 : 1] += re;
        sum_ae[is_hh[i] ? 0 : 1] += ae;
        if (is_hh[i]) {
            // A HH evicted before the end counts as undetected: delay -1, pkts_before_detect = final size.
            double delay = in_map[i] ? detect_ts[i] - first_ts[i] : -1.0;
            if (in_map[i]) {
                delays.push_back(delay);
                before_frac.push_back((double) before_detect[i] / (double) sizes[i]);
            }
            hh_out << flow_hex(flows[i]) << ',' << sizes[i] << ',' << first_ts[i] << ',' << detect_ts[i] << ','
                   << delay << ',' << (in_map[i] ? before_detect[i] : sizes[i]) << ',' << est << ',' << ae << ','
                   << re << '\n';
        } else if (in_map[i]) {
            fp_out << flow_hex(flows[i]) << ',' << sizes[i] << ',' << first_ts[i] << ',' << detect_ts[i] << ','
                   << before_detect[i] << '\n';
        }
    }
    auto median = [](std::vector<double> v) {  // upper middle value for an even count; -1 if empty
        if (v.empty()) return -1.0;
        std::sort(v.begin(), v.end());
        return v[v.size() / 2];
    };
    if (tower_on || sieve_on || elastic_on || cforig_on || ladder_on || reliable_on || salsa_on || tailored_on || agc_on || air_on || xy_on || hsep_on || llf_on || psml_on || swing_on || bm_on || map_cap == 0) {  // -W / -M 0: the reported heavy hitters are the flows whose final estimate reaches the threshold
        map_size = map_tp = map_fp = 0;
        for (size_t i = 0; i < n; i++)
            if (final_est(i) >= thr) { map_size++; if (is_hh[i]) map_tp++; else map_fp++; }
    }
    else if (std::getenv("REPORT_THR") && std::atoi(std::getenv("REPORT_THR"))) {  // REPORT_THR=1: report only the table
        map_size = map_tp = map_fp = 0;                                                // entries whose final estimate reaches
        for (size_t i = 0; i < n; i++)                                                  // the threshold (as the baselines do)
            if (in_map[i] && final_est(i) >= thr) { map_size++; if (is_hh[i]) map_tp++; else map_fp++; }
    }
    const uint64_t n_nhh = n - n_hh;
    const double recall = n_hh ? (double) map_tp / (double) n_hh : 0.0;
    const double precision = map_size ? (double) map_tp / (double) map_size : 0.0;
    const double are_all = (sum_re[0] + sum_re[1]) / n, aae_all = (sum_ae[0] + sum_ae[1]) / n;

    {
        std::ofstream tl(prefix + "_timeline.csv");
        tl << "t,packets,admissions,evictions,readmissions,rejected\n";
        for (size_t b = 0; b < TL_BINS; b++)
            if (tl_pk[b]) tl << b / 10.0 << ',' << tl_pk[b] << ',' << tl_ad[b] << ',' << tl_ev[b] << ',' << tl_re[b] << ',' << tl_rj[b] << '\n';
    }
    std::ofstream summary(prefix + "_online_summary.csv");
    summary << std::setprecision(10)
            << "packets,flows,hh,map_cap,map_size,map_hh,map_non_hh,rejected_full,recall,precision,"
               "median_delay_s,median_frac_before_detect,pkts_in_map,pkts_in_sketch,"
               "are_hh,aae_hh,are_non_hh,aae_non_hh,policy,evictions,readmissions,hh_in_table_end,are_all,aae_all\n"
            << M << ',' << n << ',' << n_hh << ',' << map_cap << ',' << map_size << ',' << map_tp << ',' << map_fp << ','
            << rejected_full << ',' << recall << ',' << precision << ',' << median(delays) << ',' << median(before_frac)
            << ',' << pkts_map << ',' << pkts_sketch << ',' << (n_hh ? sum_re[0] / n_hh : 0) << ','
            << (n_hh ? sum_ae[0] / n_hh : 0) << ',' << (n_nhh ? sum_re[1] / n_nhh : 0) << ','
            << (n_nhh ? sum_ae[1] / n_nhh : 0) << ',' << policy << ',' << evictions << ',' << readmissions << ','
            << map_tp << ',' << are_all << ',' << aae_all << '\n';

    {
        std::ofstream sc(prefix + "_srcclass.csv");
        sc << "source,class,flows,mean_are,mean_aae,sum_re,sum_ae\n";
        const char *srcn[4] = {"table", "small_sketch", "big_sketch_promoted", "big_sketch_bloom_fp"};
        const char *cln[3] = {"small", "medium", "heavy"};
        for (int a = 0; a < 4; a++)
            for (int c = 0; c < 3; c++)
                sc << srcn[a] << ',' << cln[c] << ',' << sc_n[a][c] << ',' << (sc_n[a][c] ? sc_re[a][c] / sc_n[a][c] : 0) << ','
                   << (sc_n[a][c] ? sc_ae[a][c] / sc_n[a][c] : 0) << ',' << sc_re[a][c] << ',' << sc_ae[a][c] << '\n';
    }
    if (CF.on) {
        std::ofstream ss(prefix + "_smallsrc.csv");
        ss << "source,flows,mean_are,mean_aae,share_over,contrib_are\n";
        const char *sn[4] = {"small_sketch", "bloom_false_positive", "promoted", "stage1"};
        for (int k = 0; k < (CF.s1on ? 4 : 3); k++)
            ss << sn[k] << ',' << ss_n[k] << ',' << (ss_n[k] ? ss_re[k] / ss_n[k] : 0) << ',' << (ss_n[k] ? ss_ae[k] / ss_n[k] : 0)
               << ',' << (ss_n[k] ? ss_over[k] / ss_n[k] : 0) << ',' << ss_re[k] / n << '\n';
    }
    {
        // <prefix>_smallsize.csv: small flows outside the table by true size (with -C: those in the small sketch / stage 1)
        std::ofstream sz(prefix + "_smallsize.csv");
        sz << "size,flows,mean_err,mean_aae,share_read_1,median_aae,p90_aae\n";
        for (int z = 1; z < 16; z++)
            if (sz_n[z]) {
                std::vector<float> &v = sz_abs[z];
                std::sort(v.begin(), v.end());
                sz << z << ',' << sz_n[z] << ',' << sz_err[z] / sz_n[z] << ',' << sz_ae[z] / sz_n[z] << ',' << sz_one[z] / sz_n[z] << ','
                   << v[v.size() / 2] << ',' << v[(size_t) (0.9 * (v.size() - 1))] << '\n';
            }
    }
    {
        std::ofstream se(prefix + "_sizeerr.csv");
        se << "size,flows,mean_err,mean_aae,mean_are,median_aae,share_table,share_big_cs,share_small_sketch,share_exact,share_within_2,share_within_25pct\n";
        for (int z = 1; z <= SZMAX; z++)
            if (se_n[z]) {
                std::sort(se_abs[z].begin(), se_abs[z].end());
                se << z << ',' << se_n[z] << ',' << se_err[z] / se_n[z] << ',' << se_ae[z] / se_n[z] << ',' << se_re[z] / se_n[z] << ','
                   << se_abs[z][se_abs[z].size() / 2] << ',' << se_src[0][z] / se_n[z] << ',' << se_src[1][z] / se_n[z] << ','
                   << se_src[2][z] / se_n[z] << ',' << se_exact[z] / se_n[z] << ',' << se_w2[z] / se_n[z] << ',' << se_w25[z] / se_n[z] << '\n';
            }
    }
    {
        std::ofstream dh(prefix + "_disthist.csv");
        dh << "size,true_flows,est_flows\n";
        for (size_t z = 0; z < DH; z++) if (dh_true[z] || dh_est[z]) dh << z << ',' << dh_true[z] << ',' << dh_est[z] << '\n';
        std::ofstream cfm(prefix + "_confusion.csv");
        cfm << "true_size";
        for (int e = 0; e <= 120; e++) cfm << ",est_" << e;
        cfm << '\n';
        for (int z = 1; z <= 60; z++) {
            cfm << z;
            for (int e = 0; e <= 120; e++) cfm << ',' << conf[z][e];
            cfm << '\n';
        }
        std::ofstream sb(prefix + "_sizebins.csv");
        sb << "lo,hi,flows,mean_aae,mean_are,report1_aae,report1_are,share_better,share_tie,share_within_25pct\n";
        for (size_t k = 0; k < SB; k++)
            if (sb_n[k])
                sb << sb_lo[k] << ',' << (k + 1 < SB ? sb_lo[k + 1] - 1 : sb_lo[k]) << ',' << sb_n[k] << ',' << sb_ae[k] / sb_n[k] << ','
                   << sb_re[k] / sb_n[k] << ',' << sb_ae1[k] / sb_n[k] << ',' << sb_re1[k] / sb_n[k] << ',' << sb_win[k] / sb_n[k]
                   << ',' << sb_tie[k] / sb_n[k] << ',' << sb_w25[k] / sb_n[k] << '\n';
    }
    if (!traced.empty()) {
        // End of window: one line per traced flow (final state), and per row: the counter's final signed value as this
        // flow reads it, and the flows sharing that counter split into those never promoted (their whole count went
        // into the small sketch) and those promoted (most of their count was subtracted and moved to the big CS).
        for (auto &[id, k] : traced) {
            packet q = flows[id];
            trace_out << k << ",end,,," << (in_map[id] ? "table" : CF.promoted(q, id) ? (CF.truly[id] ? "big_cs" : "big_cs_bloom_fp") : "small")
                      << ',' << row_vals(q) << ',' << CF.query(q) << ',' << cs.QuerySketch(q) << ',' << final_est(id) << '\n';
        }
        std::ofstream tr(prefix + "_trace_rows.csv");
        tr << "flow,row,final_value,colliders,coll_unpromoted,coll_unpromoted_pkts,coll_unpromoted_signed,coll_promoted,coll_promoted_pkts,biggest_unpromoted,biggest_unpromoted_signed\n";
        struct RowStat { int64_t n = 0, nu = 0, pu = 0, su = 0, np = 0, pp = 0, big = 0, bigs = 0; };
        std::unordered_map<size_t, std::vector<std::pair<int, int>>> cell_of;  // counter index -> (traced flow, row)
        for (auto &[id, k] : traced) { packet q = flows[id]; for (int r = 0; r < CF.ROWS; r++) cell_of[CF.idx(q, r)].push_back({k, r}); }
        std::vector<std::vector<RowStat>> st(traced.size(), std::vector<RowStat>(CF.ROWS));
        std::vector<int> sg(traced.size() * CF.ROWS);
        for (auto &[id, k] : traced) { packet q = flows[id]; for (int r = 0; r < CF.ROWS; r++) sg[k * CF.ROWS + r] = CF.sgn(q, r); }
        for (size_t j = 0; j < n; j++) {
            packet q = flows[j];
            for (int r = 0; r < CF.ROWS; r++) {
                auto it = cell_of.find(CF.idx(q, r));
                if (it == cell_of.end()) continue;
                for (auto [k, rr] : it->second) {
                    if (rr != r) continue;
                    if (traced.count((uint32_t) j) && traced[(uint32_t) j] == k) continue;
                    RowStat &s2 = st[k][r];
                    int64_t sz = (int64_t) sizes[j];
                    s2.n++;
                    if (CF.truly[j] || in_map[j]) { s2.np++; s2.pp += sz; }
                    else {
                        int64_t signed_c = (int64_t) (CF.sgn(q, r) * sg[k * CF.ROWS + r]) * sz;
                        s2.nu++; s2.pu += sz; s2.su += signed_c;
                        if (sz > s2.big) { s2.big = sz; s2.bigs = signed_c; }
                    }
                }
            }
        }
        for (auto &[id, k] : traced) {
            packet q = flows[id];
            for (int r = 0; r < CF.ROWS; r++) {
                RowStat &s2 = st[k][r];
                tr << k << ',' << r << ',' << CF.sgn(q, r) * CF.sc[CF.idx(q, r)] << ',' << s2.n << ',' << s2.nu << ',' << s2.pu << ','
                   << s2.su << ',' << s2.np << ',' << s2.pp << ',' << s2.big << ',' << s2.bigs << '\n';
            }
        }
    }
    if (CF.on) {
        // <prefix>_handoff.csv: one line per flow promoted by its own packets (first promotion only):
        //   size     true final size;  seen  true packets at promotion (this packet included);  moved  amount put in the
        //   big sketch at promotion;  est  final estimate;  in_table  1 if it ends in the table (estimate from the table)
        //   handoff_err = moved - seen;  big_err = est - (moved + size - seen) (what the big sketch adds afterwards);
        //   est - size = handoff_err + big_err for flows read from the big sketch.
        std::ofstream ho(prefix + "_handoff.csv");
        ho << "size,seen,moved,est,in_table\n";
        for (size_t i = 0; i < n; i++)
            if (ho_moved[i] >= 0)
                ho << sizes[i] << ',' << ho_seen[i] << ',' << ho_moved[i] << ',' << final_est(i) << ',' << (int) in_map[i] << '\n';
    }
    std::ofstream cf(prefix + "_catare.csv");
    cf << "category,flows,mean_are,mean_aae,contrib_are,contrib_aae\n";
    const char *names[3] = {"small", "medium", "heavy"};
    for (int k = 0; k < 3; k++)
        cf << names[k] << ',' << cat_n[k] << ',' << (cat_n[k] ? cat_re[k] / cat_n[k] : 0) << ','
           << (cat_n[k] ? cat_ae[k] / cat_n[k] : 0) << ',' << cat_re[k] / n << ',' << cat_ae[k] / n << '\n';
    if (cs.scs) { double sh[4]; cs.scs->level_shares(sh); std::cerr << "SALSA CS counters at 8 / 16 / 32 / 64 bits: " << sh[0] << " " << sh[1] << " " << sh[2] << " " << sh[3] << "\n"; }
    if (agc_on) std::cerr << "AGC Sketch: " << agc->swaps << " swaps\n";
    if (llf_on) {
        size_t hot = 0; for (size_t i = 0; i < sizes.size(); i++) hot += llf->hot((uint32_t) i);
        const auto h = llf->register_hist();
        std::cerr << "LogLog Filter: " << llf->F << " packets absorbed by the filter, " << llf->cu_pkts << " to the CU; " << hot
                  << " flows hot (min register = " << llf->threshold << "); registers by value:";
        for (size_t v = 0; v < h.size(); v++) std::cerr << " " << v << ":" << h[v];
        std::cerr << "\n";
    }
    if (hsep_on) std::cerr << "HeavySeparation: " << hsep->evictions << " evictions (" << hsep->evicted_pkts << " counted packets discarded), " << hsep->locks << " locks, " << hsep->overflow_pkts << " sketch increments dropped (10-bit cap)\n";
    if (xy_on && !xyf) { xy->finish(); std::cerr << "XY-Sketch: d " << xy->d << ", last-group strata " << xy->num << ", " << xy->bytes_used() << " B of counters; bit order";
                 for (int j : xy->order) std::cerr << " " << j; std::cerr << "\n"; }
    if (air_on) std::cerr << "Air Sketch: " << air->replacements << " replacements, " << air->l2_full << " flows lost (L2 full)\n";
    if (reliable_on) std::cerr << "ReliableSketch: " << reliable->out_of_control << " packets out of control (passed every layer, dropped)\n";

    std::cerr << std::setprecision(4) << "Table: " << map_size << " flows (" << map_tp << " HH, " << map_fp
              << " non-HH), " << rejected_full << " flags rejected (table full)\n"
              << "Recall " << recall << ", precision " << precision << ", " << evictions << " evictions, "
              << readmissions << " readmissions" << (PQ ? ", " + std::to_string(alias_pkts) + " aliased packets" : "")
              << "\nARE " << are_all << ", AAE " << aae_all << " (HH: ARE " << (n_hh ? sum_re[0] / n_hh : 0)
              << ", AAE " << (n_hh ? sum_ae[0] / n_hh : 0) << ")\n";
    return 0;
}
