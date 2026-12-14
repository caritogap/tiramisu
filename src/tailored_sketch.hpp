// TailoredSketch (Rong et al., "TailoredSketch: A Fast and Adaptive Sketch for Efficient Per-Flow Size Measurement",
// IEEE TNSE 2024), ported from the authors' code (github.com/QZRong/TailoredSketch, src/Sketch/Tailored.h, the variant
// main.cpp runs: case 51) for flows given as dense ids.
//
// Three single-row arrays of 8-bit cells, a third of the bytes each. One uniform draw u per packet (nested sampling):
//   layer 0 (u <= 1/4):  plain 8-bit counter, saturating at 255;
//   layer 1 (u <= 1/16): 5-bit basic counter (bits 0-4), spliced flag 0x20; on overflow the basic part resets and a
//                        binary carry ripples along up to h1 = 5 chain cells (bit 6 = the carry bit, bit 7 = "chain
//                        continues"), chain cell k weighs 32 * 2^(k-1);
//   layer 2 (u <= 1/32): 4-bit basic counter (bits 0-3), spliced flag 0x10; base-4 carry in bits 5-6 of up to
//                        h2 = 10 chain cells, chain cell k weighs 16 * 4^(k-1).
// Chain: loc = location | 1, then loc = (loc | (lowbit << 1)) ^ lowbit (walks up an implicit binary tree).
// Query: min over the layers that are not saturated of count / p (layer 0 if < 255, layer 1 if < 255, layer 2 if
// < 2^24 - 1), truncated; 0 is reported as 1.
//
// Departures from the authors' code: (1) cells are read as unsigned (the code reads layer 0 into a signed char, so a
// count of 128..254 gives a negative estimate; unsigned is clearly the intent); (2) chain indices wrap modulo the layer
// width (the code reads and writes past the array end near its top); (3) our hashes (hash(f, j), j = 0, 1, 2) and a
// splitmix64 stream for the per-packet draw instead of MurmurHash(key, seed + packet count); (4) if every layer is
// saturated the query returns the largest layer-2 value instead of UINT32_MAX cast to int (-1).
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <functional>
#include <cmath>

#ifndef TAILORED_SKETCH_H
#define TAILORED_SKETCH_H

class TailoredSketch {
public:
    size_t w0, w1, w2;
    int h1 = 5, h2 = 10;
    double p0 = 1.0 / 4, p1 = 1.0 / 16, p2 = 1.0 / 32;

    TailoredSketch(size_t bytes, std::function<uint32_t (uint32_t, int)> hash, uint64_t seed = 0x7a11043dULL)
        : w0(bytes / 3), w1(bytes / 3), w2(bytes / 3), hash(std::move(hash)), rng(seed) {
        c0.assign(w0, 0); c1.assign(w1, 0); c2.assign(w2, 0);
    }
    size_t bytes_used() const { return w0 + w1 + w2; }

    void insert(uint32_t f) {
        const double u = (double) (next() >> 11) * (1.0 / 9007199254740992.0);
        if (u <= p0) { uint8_t &c = c0[hash(f, 0) % w0]; if (c < 0xff) c++; }
        if (u <= p1) {
            const size_t l = hash(f, 1) % w1; uint8_t *c = c1.data();
            if ((c[l] & 0x1f) < 0x1f) c[l]++;
            else {
                size_t loc = l | 1; int cnt = 1; bool ok = false;
                while (cnt <= h1) {
                    const size_t x = loc % w1;
                    if ((c[x] & 0x40) < 0x40) { c[x] += 0x40; ok = true; break; }
                    loc = up(loc); cnt++;
                }
                if (ok) {
                    c[l] -= 0x1f; c[l] |= 0x20;
                    loc = l | 1;
                    for (int i = 1; i < cnt; i++) { const size_t x = loc % w1; c[x] += 0x40; c[x] |= 0x80; loc = up(loc); }
                }
            }
        }
        if (u <= p2) {
            const size_t l = hash(f, 2) % w2; uint8_t *c = c2.data();
            if ((c[l] & 0x0f) < 0x0f) c[l]++;
            else {
                size_t loc = l | 1; int cnt = 1; bool ok = false;
                while (cnt <= h2) {
                    const size_t x = loc % w2;
                    if ((c[x] & 0x60) < 0x60) { c[x] += 0x20; ok = true; break; }
                    loc = up(loc); cnt++;
                }
                if (ok) {
                    c[l] -= 0x0f; c[l] |= 0x10;
                    loc = l | 1;
                    for (int i = 1; i < cnt; i++) { const size_t x = loc % w2; c[x] += 0x20; c[x] |= 0x80; loc = up(loc); }
                }
            }
        }
    }

    int64_t query(uint32_t f) const {
        double q = INFINITY;
        const uint8_t v0 = c0[hash(f, 0) % w0];
        if (v0 < 0xff) q = std::min(q, v0 / p0);
        {
            const size_t l = hash(f, 1) % w1;
            int64_t v = c1[l] & 0x1f;
            if (c1[l] & 0x20) {
                size_t loc = l | 1;
                for (int cnt = 1; cnt <= h1; cnt++) {
                    const uint8_t t = c1[loc % w1];
                    v += (int64_t) ((t & 0x40) >> 6) * 32 * (1LL << (cnt - 1));
                    loc = up(loc);
                    if ((t & 0x80) != 0x80) break;
                }
                if (v < 255) q = std::min(q, v / p1);
            } else q = std::min(q, v / p1);
        }
        double v2d;
        {
            const size_t l = hash(f, 2) % w2;
            int64_t v = c2[l] & 0x0f;
            if (c2[l] & 0x10) {
                size_t loc = l | 1;
                for (int cnt = 1; cnt <= h2; cnt++) {
                    const uint8_t t = c2[loc % w2];
                    v += (int64_t) ((t & 0x60) >> 5) * 16 * (1LL << (2 * (cnt - 1)));
                    loc = up(loc);
                    if ((t & 0x80) != 0x80) break;
                }
            }
            v2d = v / p2;
            if (v < (1LL << 24) - 1) q = std::min(q, v2d);
        }
        if (std::isinf(q)) q = v2d;
        const int64_t r = (int64_t) q;
        return r == 0 ? 1 : r;
    }

private:
    std::function<uint32_t (uint32_t, int)> hash;
    std::vector<uint8_t> c0, c1, c2;
    uint64_t rng;
    static size_t up(size_t loc) { const size_t t = loc & (~loc + 1); return (loc | (t << 1)) ^ t; }
    uint64_t next() { uint64_t z = (rng += 0x9e3779b97f4a7c15ULL); z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
                      z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL; return z ^ (z >> 31); }
};

#endif
