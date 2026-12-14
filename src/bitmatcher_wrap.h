// Wrapper around the authors' BitMatcher (Shi, Jia, Li et al., "BitMatcher: Bit-level Counter Adjustment for
// Sketches", ICDE 2024; github.com/wenjunpaper/BitMatcher, BitMatcher_ICDE_V1.1/CPU/Frequency Estimation/BitMatcher.h,
// clone ext/bitmatcher/icde), used unmodified and compiled in its own translation unit (src/bitmatcher_wrap.cpp) since
// its headers define global macros (N, mix, KEY_LEN). Keys are the 13-byte 5-tuple (srcIP, dstIP, srcPort, dstPort,
// proto), as the authors' driver reads them. Memory: 2 tables x bucket_num 64-bit buckets, bucket_num = bytes / 16
// (authors' main.cpp: memory_MB * 1000 * 1024 / 8 / 2); fingerprints only, no keys stored.
// Two fixes, in a copy of the header (ext/bitmatcher/patched/BitMatcher.h, diff against the original):
//   1. `#define ENABLE_CM_SKETCH 0` is tested with `#ifdef` (true), compiling a CM_query on hash functions that are never
//      created into the overflow path: null dereference (crash once the table is loaded). Its result is unused, so
//      `#if` instead of `#ifdef` changes no estimate.
//   2. Types 4-10, failed kick: `set_bucket_count(b, finger_idx, 0, out_count)` passes the count as the bucket type
//      (out-of-bounds read); the comment says the value is kept: `set_bucket_count(b, finger_idx, out_count, type_id)`.
#pragma once
#include <cstddef>
#include <cstdint>
// mode: 0 the authors' code, 1 with only the "Directly -1" wrap-around fixed, 2 consistent with the paper
// (ext/bitmatcher/variants/BitMatcher.h; mode 0 is the authors' code with the 2 fixes below, unchanged).
void *bm_create(size_t bytes, size_t *bucket_num, int mode = 0);
void bm_insert(void *bm, const char *key13);
double bm_query(void *bm, const char *key13);
double bm_ratio(void *bm);
