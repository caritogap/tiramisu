#!/bin/bash
# Reproduces every run of the comparison figure: our design and the 9 baselines, phi = 1e-5, on the CAIDA equinix-nyc
# 2018 traces (6 dirA, 6 dirB; one minute each), at 3 MiB (all 12 traces) and 1 MiB (dirA and dirB separately).
# Usage: scripts/run_comparison.sh TRACES.txt OUT_DIR [PARALLEL_JOBS]
#   TRACES.txt: one pcap path per line; file names must contain "dirA" or "dirB" (as the CAIDA names do).
#   Output: OUT_DIR/<budget>/<method>/<trace>{.log,_online_summary.csv,_catare.csv,_disthist.csv,...}
#   with <budget> in 3mib, 1mib_dirA, 1mib_dirB. Then: python3 analysis/summarize.py OUT_DIR results
set -e
cd "$(dirname "$0")/.."
TRACES=${1:?usage: run_comparison.sh TRACES.txt OUT_DIR [JOBS]}; OUT=${2:?}; JOBS=${3:-8}
BIN=$PWD/build/thresholdhh; [ -x "$BIN" ] || { echo "build first: make"; exit 1; }
R="-t 0.00001 -s 0.00001 -Q 1 -S 15"   # heavy-hitter threshold phi = 1e-5; estimates floored at 1; small/medium cut 15

# Our design: T_s = 17; PQA 2,048 queues x 8 entries (16,384, 278,528 B); Bloom filter for 5% false positives on the
# trace with the most flows of >= T_s packets in each direction (dirA 93,087 B, dirB 526,283 B; 4 hashes); main Count
# Sketch 3 x 16-bit; small-flow Count Sketch 9 x 6-bit. Layout per setting (main sketch B, small sketch B, Bloom B, hashes):
ours() {  # $1 main, $2 small, $3 bloom, $4 hashes
  echo "REPORT_THR=1 $BIN %PCAP% -t 0.00001 -s 0.00001 -q -K 3,16@$1 -Z -C $2,17,$3,$4,csonly,cs,bits:6,rows:9 -Q 1 -M 16384 -A 8 -P min -w 0 -S 15"
}
declare -A OURS=(
  [3mib_dirA]="$(ours 1363968 1410145 93087 4)"
  [3mib_dirB]="$(ours 1363968 976949 526283 4)"
  [1mib_dirA]="$(ours 394452 282509 93087 4)"
  [1mib_dirB]="$(ours 366318 262386 141344 1)"     # a 5% filter does not fit: non-PQA memory split as at 3 MiB dirB
)
baselines() {  # $1 bytes; "name|arguments|environment"
  local B=$1
  printf '%s\n' "elastic|$R -E $B|" "hs_cu|$R -H $B|" "swing|$R -g $B|" "sieve|$R -V $B|" "tower5|$R -W 2,4,8,16,32@$B|" \
    "bitm|$R -b $B|" "cm_plain|$R -D $B|CM_ROWS=3" "cu_plain|$R -M 0 -B 32,32,32@$B|" "cs_plain|$R -M 0 -K 3,32@$B|"
}
{
while read -r P; do
  [ -z "$P" ] && continue
  T=$(basename "$P" .pcap); case "$T" in *dirA*) D=dirA;; *dirB*) D=dirB;; *) echo "skip $P (no dirA/dirB in name)" >&2; continue;; esac
  for BUD in 3mib 1mib; do
    case $BUD in 3mib) B=3145728; DIR=$OUT/3mib;; 1mib) B=1048576; DIR=$OUT/1mib_$D;; esac
    mkdir -p "$DIR/ours"
    C=${OURS[${BUD}_$D]}; echo "${C/\%PCAP\%/-f $P} -o $DIR/ours/$T > /dev/null 2> $DIR/ours/$T.log"
    while IFS='|' read -r NAME ARG ENV; do
      mkdir -p "$DIR/$NAME"; echo "$ENV $BIN -f $P $ARG -o $DIR/$NAME/$T > /dev/null 2> $DIR/$NAME/$T.log"
    done < <(baselines $B)
  done
done < "$TRACES"
} > "$OUT.cmds.txt"
echo "$(wc -l < "$OUT.cmds.txt") runs; commands in $OUT.cmds.txt"
xargs -P "$JOBS" -I{} sh -c "{}" < "$OUT.cmds.txt"
echo done
