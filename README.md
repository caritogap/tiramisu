# Per-flow size estimation: our design and nine baselines

Simulator and scripts for the comparison in [paper reference]. One program, `thresholdhh`, implements our design and
every baseline. It reads a pcap trace, processes every packet, and writes per-flow error statistics.

## Contents

| Path | What it is |
|---|---|
| `src/thresholdhh.cpp` | The simulator: packet parsing, our design (small-flow sketch, Bloom filter, main sketch, PQA), the baselines' drivers and the metrics |
| `src/*.hpp`, `src/pq_array.cpp` | Our design's structures and our implementations of the baselines |
| `src/bitmatcher_wrap.{h,cpp}` | Wrapper around the BitMatcher authors' code |
| `third_party/bitmatcher/` | Script that downloads the BitMatcher authors' code and applies our patch (their repository has no licence, so it is not redistributed here) |
| `scripts/run_comparison.sh` | Runs every method in every setting of the paper's comparison figure |
| `analysis/summarize.py`, `analysis/plot_heatmap.py` | Summary tables and the comparison heatmap |
| `CHANGES.md` | How each baseline was implemented, where the authors' code and paper differ, and every change or bug fix we made |

`src/` also contains other baselines that are not part of the paper (LadderFilter, ReliableSketch, TailoredSketch,
AGC Sketch, Air Sketch, LogLog Filter, XY-Sketch, SALSA). They compile with the simulator but were not reviewed to the
same standard; see `CHANGES.md`.

## Build

Requirements: a C++17 compiler, [PcapPlusPlus](https://pcapplusplus.github.io/) and libpcap.

```sh
third_party/bitmatcher/fetch_bitmatcher.sh     # once: downloads the authors' BitMatcher code and applies bitmatcher.patch
make                                           # -> build/thresholdhh   (PCAPPP=/path/to/pcapplusplus/prefix if not /usr/local)
```

## Running one method

```sh
build/thresholdhh -f TRACE.pcap -t 0.00001 -s 0.00001 -Q 1 -S 15 [METHOD OPTIONS] -o OUT/PREFIX > /dev/null 2> OUT/PREFIX.log
```

Common options: `-t` / `-s` the heavy-hitter threshold as a fraction of the packets (phi = 1e-5), `-Q 1` floors every
estimate at 1, `-S 15` the small / medium cut (small flows: 1-14 packets). Method options (BYTES = total memory):

| Method | Options |
|---|---|
| Our design | see below |
| Count-Min (CM), 3 x 32-bit | `-D BYTES` with the environment variable `CM_ROWS=3` |
| CM with conservative update (CU), 3 x 32-bit | `-M 0 -B 32,32,32@BYTES` |
| Count Sketch (CS), 3 x 32-bit | `-M 0 -K 3,32@BYTES` |
| ElasticSketch | `-E BYTES` |
| HeavySeparation (HS-CU) | `-H BYTES` |
| Swing Filter (+ Count-Min) | `-g BYTES` |
| SieveSketch | `-V BYTES` |
| TowerSketch, 2/4/8/16/32-bit arrays, CU | `-W 2,4,8,16,32@BYTES` |
| BitMatcher (authors' code) | `-b BYTES` |

Our design (with `REPORT_THR=1` in the environment, so that only table entries whose estimate reaches the threshold
are reported as heavy hitters):

```sh
REPORT_THR=1 build/thresholdhh -f TRACE.pcap -t 0.00001 -s 0.00001 -q -K 3,16@MAIN -Z \
    -C SMALL,TS,BLOOM,HASHES,csonly,cs,bits:6,rows:9 -Q 1 -M 16384 -A 8 -P min -w 0 -S 15 -o OUT/PREFIX
```

- `-K 3,16@MAIN`: main Count Sketch, 3 rows of 16-bit counters, MAIN bytes.
- `-C SMALL,TS,BLOOM,HASHES,...`: small-flow Count Sketch of SMALL bytes (9 rows of signed 6-bit counters); promotion
  threshold TS packets; Bloom filter of BLOOM bytes with HASHES hash functions marking promoted flows.
- `-M 16384 -A 8`: PQA of 16,384 entries in queues of 8 (2,048 queues, 278,528 B); `-P min` evicts the smallest entry.
- `-q -Z`: a flow admitted to the PQA takes its main-sketch estimate, which is subtracted from the main sketch.
- `-w 0`: no warm-up period for the admission rule.

Layouts used in the paper (T_s = 17; Bloom filter for a 5% false-positive rate on the trace with the most flows of at
least T_s packets in each direction):

| Setting | MAIN | SMALL | BLOOM | HASHES |
|---|---|---|---|---|
| dirA, 3 MiB | 1,363,968 | 1,410,145 | 93,087 | 4 |
| dirB, 3 MiB | 1,363,968 | 976,949 | 526,283 | 4 |
| dirA, 1 MiB | 394,452 | 282,509 | 93,087 | 4 |
| dirB, 1 MiB | 366,318 | 262,386 | 141,344 | 1 |

At dirB 1 MiB a 5% filter does not fit, so all memory except the PQA is divided in the proportions of the dirB 3 MiB
layout.

## Reproducing the comparison figure

The CAIDA traces are not redistributable; they are available to researchers from CAIDA (equinix-nyc, 2018: the
one-minute traces of 2018-04-19, 06-21, 07-19, 09-21, 11-15 and 12-20, both directions).

```sh
scripts/run_comparison.sh traces.txt runs 16          # traces.txt: the 12 pcap paths; 16 parallel jobs; 240 runs
python3 analysis/summarize.py runs results            # -> results/summary.csv
python3 analysis/plot_heatmap.py --abs --grid         # -> results/compare_heatmap_abs_grid.pdf
```

## Outputs of a run

For `-o OUT/PREFIX`: `PREFIX.log` (configuration and summary), `PREFIX_online_summary.csv` (packets, flows, heavy
hitters, recall, precision, ARE / AAE), `PREFIX_catare.csv` (ARE / AAE of small, medium and heavy flows),
`PREFIX_disthist.csv` (true and estimated flow-size histograms, used for WMRE), and others.

Packets are parsed strictly: IPv4 TCP and UDP only; every IP fragment is dropped, and TCP packets whose header (with
options) is not fully captured are dropped. Flows are 5-tuples.

## Licence

[choose a licence for our code]. The BitMatcher code is the authors' (https://github.com/wenjunpaper/BitMatcher) and is
downloaded by `third_party/bitmatcher/fetch_bitmatcher.sh`. Our implementations of the other baselines are
reimplementations of the published algorithms; several follow the authors' released code (see `CHANGES.md`).
