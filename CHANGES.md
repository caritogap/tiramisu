# Baseline implementations: sources, differences and changes

For every baseline in the paper's comparison, this file lists the sources we followed, where the authors' paper and
released code disagree, which version we use, and every change or bug fix we made. All baselines receive the whole
memory budget, process every packet and keep no flow table: a flow is reported as a heavy hitter when its final
estimate reaches the threshold (phi x packets). Estimates are floored at 1 for every method.

Each implementation was checked against the authors' code (or reference implementation) on synthetic streams before
use; the tests are described per method.

---

## Classical sketches: CM, CU and CS

Our own implementations, 3 rows of 32-bit counters each, columns from MurmurHash3 of the 5-tuple with one seed per row.

- **Count-Min (CM)** (`-D BYTES`, `CM_ROWS=3`): every packet increments one counter per row; the estimate is the minimum.
- **CU** (`-M 0 -B 32,32,32@BYTES`): conservative update, raising only the counters below min + 1 to min + 1 (all
  minimum counters, the standard rule of Estan and Varghese).
- **Count Sketch (CS)** (`-M 0 -K 3,32@BYTES`): signed updates; the estimate is the median of the signed counters.

No changes: these follow the textbook definitions.

---

## ElasticSketch

**Sources:** Yang et al., *Elastic Sketch: Adaptive and Fast Network-wide Measurements*, SIGCOMM 2018 (and its technical
report); authors' CPU code, https://github.com/BlockLiu/ElasticSketchCode. **File:** `src/elastic_paper.hpp` (`-E BYTES`).

Configuration: heavy part one quarter of the memory (the paper's 150 of 600 KB), lambda = 8, light part one row of
8-bit counters (the paper's software setup and the code).

| Point | Paper | Authors' code | Ours |
|---|---|---|---|
| Flows per heavy bucket | 7 flows and a vote- (Sec. 7) | 7 flows + vote- (`COUNTER_PER_BUCKET` 8, 8th cell = vote-) | 7 + vote- |
| Eviction test | vote- / vote+ >= lambda | strict guard (> min << 3) | code |
| Ousted entry with flag 0 | adds its vote+ to the light part (Case 4, Lemma A.2) | max(counter, vote+) (`LightPart::swap_insert`) | **code** (the paper's rule: `-E BYTES:paper`) |
| Key storage | 32-bit fingerprints, flow IDs stored elsewhere | n/a | 13-byte key + 4-byte vote+ per entry, 4-byte vote- per bucket, charged to the memory |

**Change:** an earlier version of our port used 8 flows per bucket; corrected to 7, as in the paper and code.

---

## HeavySeparation (HS-CU)

**Sources:** Lu, Chen and Zhang, *HeavySeparation*, Computer Communications 223, 2024; authors' code,
https://github.com/luwangli/HeavySep_ano (Apache 2.0). **File:** `src/heavysep_sketch.hpp` (`-H BYTES`).

Configuration (authors' defaults): filter 60% of the memory (buckets of 8 slots of 17 B), alpha = 0.4, beta = 1,
CU sketch of 3 rows of 10-bit counters. Where the paper is ambiguous we follow the code: a winning packet takes the
slot at once, packets that are not stored go to the sketch, and a slot is locked at nvote > 100. Counts of evicted
flows are discarded (paper Case 3, Theorem 1).

| Point | Paper | Authors' code | Ours |
|---|---|---|---|
| CU update | "only increments the smallest counter(s)" (standard CU) | increments only the first minimum counter | **paper** (the code's rule: `-H BYTES:cufirst`) |

Test: side by side with the authors' HS-CU on a Zipf stream (alpha 1.0, 500 KiB): small-flow ARE 0.906 vs 0.905,
medium 0.143 vs 0.148 (first-minimum rule).

---

## Swing Filter (+ Count-Min)

**Sources:** Wang et al., *Swing Filter: A Low-Overhead Filter with Larger Filtering Range for Network Traffic
Measurement*, IEEE INFOCOM 2025; authors' code (C++, Python, FPGA HLS, P4), https://github.com/wangzhaojie82/SwingFilter.
**File:** `src/swing_filter.hpp` (`-g BYTES`).

Configuration (paper and code): filter 33% of the memory, two layers of signed counters (4-bit and 8-bit, 50 : 50 of
the filter's bits), 3 positions per layer, Count-Min of 4 rows of 32-bit counters with the rest. A query reads layer 2
only when the layer-1 sum is at least 3 x 7, and the Count-Min only when the layer-2 sum is at least 3 x 127 (Alg. 2).

| Point | Paper | Authors' code | Ours |
|---|---|---|---|
| Sign in the query | +1 / -1 (Alg. 2) | C++: multiplies by the 0/1 sign bit, so only +1 counters are read (**bug**: contradicts Alg. 2 and the authors' own Python and FPGA code) | paper |
| Sign per layer | independent per layer (Sec. III-C) | one sign function shared by both layers | paper |

We implement the paper's Sec. III-C version. Tests: against the authors' Python reference on the same streams, ARE
1.926-1.947 vs 1.941 (100 KiB, Zipf 1.0); against the authors' C++ with the sign bug fixed, 2.084-2.087 vs 2.091 on a
real trace at 3 MiB. The original C++ under-counts large flows by about 4,300 packets on our streams.

FPGA HLS code (not used, noted for completeness): sign-magnitude counters, the stage-2 sum is not reset (stage-1 sum
counted twice), and the sketch is read with the wrong index.

---

## SieveSketch

**Sources:** Zhang, Xu et al., *SieveSketch*, SIGMOD 2025; authors' code, https://github.com/aGGCat/SeiveSketch
(`src/Ours.hpp`). **File:** `src/sieve_sketch.hpp` (`-V BYTES`).

| # | Point | Paper | Authors' code | Ours |
|---|---|---|---|---|
| 1 | Flows per hot array | 8 (citing Elastic) | 7 + vote- | **code** |
| 2 | L1 : L2 memory | 7 : 3 | 0.65 | **paper** |
| 3 | T2 | 2^8 - 1 = 255 | 241 | **paper** |
| 4 | Warm part | 1-row Count-Min, width not stated | 1 row of 16-bit counters capped at 65,535 | **code** |
| 5 | Evicted entries when p < 1 | Alg. 4, per unit | block rule (`ColdPart_insert_withR`) | **code** (the paper's rule: `-V BYTES:unit`) |
| 6 | Halving condition | n_x > T_x | n_x >= T_x | **code** |
| 7 | A packet that evicts nothing | Alg. 1 as printed drops it | goes to the cold part | code |
| 8 | Warm-part read | Alg. 2's condition is always true | read when V2 >= T2 | code |

Items 1, 4-8 follow the code because it is what the authors evaluated; items 2-3 follow the paper, where the code
looked like a tuning artefact. The earlier version of our port (8 flows per hot array, per-unit sampling, 32-bit warm
part) is available as `-V BYTES:old`.

---

## TowerSketch

**Source:** *TowerSketch* [add reference], as configured in its evaluation: d = 5 arrays with 2^i-bit counters
(2, 4, 8, 16, 32 bits). **File:** `src/feature_sketch.hpp` (`TowerCuFlex`; `-W 2,4,8,16,32@BYTES`).

Our own implementation: each array gets an equal share of the memory; conservative update; a counter that reaches its
maximum (2^bits - 1) is saturated and excluded from later updates and queries; the estimate is the minimum over the
non-saturated counters. No changes.

---

## BitMatcher

**Sources:** Shi, Jia, Li et al., *BitMatcher: Bit-level Counter Adjustment for Sketches*, ICDE 2024; authors' code,
https://github.com/wenjunpaper/BitMatcher (ICDE release, `CPU/Frequency Estimation/BitMatcher.h`, commit `8e5a28b`).
**Files:** `third_party/bitmatcher/` (fetched and patched), `src/bitmatcher_wrap.{h,cpp}` (`-b BYTES`).

We run the **authors' code** on the 13-byte 5-tuple, with two fixes for crashes. Neither changes an estimate in runs
where the original code did not crash:

1. `#ifdef ENABLE_CM_SKETCH` compiled a call to never-created hash functions even with the macro defined as 0, which
   crashed on our traces. Changed to `#if ENABLE_CM_SKETCH` (5 places).
2. When a kick fails for bucket types 4-10, the code called `set_bucket_count(b, idx, 0, out_count)`, passing the count
   as the bucket type (out-of-bounds access). Changed to `set_bucket_count(b, idx, out_count, type_id)`, as the
   surrounding comment describes.

Differences between the code and the paper that we **kept** (the comparison uses the authors' code):

- The second bucket index is h1 XOR fp, not h1 XOR hash(fp) (harmless here: both table sizes are multiples of 256).
- "Directly -1" decrements slot 0 of a table chosen by fp & 1. At count 1 the entry is replaced only on a coin flip;
  when the flip fails the count becomes 0 with the fingerprint kept, and the next decrement wraps the count to all
  ones (2^len - 1). **Wrap-around bug, kept as the authors' behaviour.**
- A saturated counter that cannot be resolved drops all later increments (no retry).
- Bucket types 1-2 delete the entry when the large counter cannot grow and the kick fails; types 4-10 keep it.
- Kickout uses only an empty capable slot of the other bucket; the paper (Alg. 2) replaces its smallest capable entry.
  This difference causes most of BitMatcher's heavy-hitter error at small memory.

Two optional variants are included for reference (not used in the paper): `-b BYTES:wrapfix` (only the wrap-around bug
fixed) and `-b BYTES:paper` (consistent with the paper).

---

## Other baselines in `src/` (not in the paper)

LadderFilter, ReliableSketch, TailoredSketch, AGC Sketch, Air Sketch, LogLog Filter, XY-Sketch and SALSA are also
implemented (several ported from the authors' code; see the comments at the top of each file). They were used in
earlier experiments but were not reviewed against their papers to the same standard as the methods above.
