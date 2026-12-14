#!/usr/bin/env python3
"""Comparison with the baselines at phi = 1e-5: our design (T_s = 17, no warm-up) and the 10 chosen baselines, each
with the same total memory. Per run (runs/<budget>/<method>/<trace>): ARE / AAE per class from _online_summary.csv
(all) and _catare.csv (small 1-14, medium 15..thr-1, heavy >= thr = ceil(phi * packets)); WMRE from _disthist.csv with
both histograms restricted to the class range; recall and precision. Means: 3 MiB over the 12 CAIDA traces ("CAIDA
mean") and the 6 dirB traces ("dirB mean"); 1 MiB over the 6 dirA traces ("dirA mean") and, since 2026-12-13, the 6 dirB
traces (runs/1mib_dirB, "dirB mean").
Same definitions as src/compare_t15_summary.py (results/compare_phi1e5_*/compare.csv).
Usage: summarize.py [RUNS] [OUT_DIR]  -> OUT_DIR/summary.csv"""
import glob, math, os, sys
import pandas as pd
RUNS = sys.argv[1] if len(sys.argv) > 1 else 'runs'
OUT = sys.argv[2] if len(sys.argv) > 2 else 'results'
PHI = 1e-5
METHODS = ['ours', 'elastic', 'hs_cu', 'swing', 'sieve', 'tower5', 'bitm', 'cm_plain', 'cu_plain', 'cs_plain']
BUDGETS = {'3mib': 12, '1mib_dirA': 6, '1mib_dirB': 6}


def wmre(t, e, lo, hi):
    ks = [k for k in set(t) | set(e) if lo <= k <= hi]
    den = sum((t.get(i, 0) + e.get(i, 0)) / 2 for i in ks)
    return sum(abs(t.get(i, 0) - e.get(i, 0)) for i in ks) / den if den else float('nan')


def short(tr):
    p = tr.split('.'); d = p[2].split('-')[0]
    return f'{p[1]} {d[:4]}-{d[4:6]}-{d[6:]}'


rows = []
for b, ntr in BUDGETS.items():
    for m in METHODS:
        fs = sorted(glob.glob(f'{RUNS}/{b}/{m}/*_online_summary.csv'))
        assert len(fs) == ntr, (b, m, len(fs))
        for f in fs:
            pre = f[:-len('_online_summary.csv')]
            s = pd.read_csv(f).iloc[0]; c = pd.read_csv(pre + '_catare.csv').set_index('category')
            dh = pd.read_csv(pre + '_disthist.csv'); t = dict(zip(dh['size'], dh.true_flows)); e = dict(zip(dh['size'], dh.est_flows))
            thr = math.ceil(PHI * int(s.packets))
            base = {'budget': b, 'method': m, 'trace': short(os.path.basename(pre)), 'recall': float(s.recall), 'precision': float(s.precision)}
            rows.append({**base, 'class': 'all', 'are': float(s.are_all), 'aae': float(s.aae_all), 'wmre': wmre(t, e, 0, 10**12)})
            for k, lo, hi in (('small', 1, 14), ('medium', 15, thr - 1), ('heavy', thr, 10**12)):
                rows.append({**base, 'class': k, 'are': float(c.loc[k, 'mean_are']), 'aae': float(c.loc[k, 'mean_aae']), 'wmre': wmre(t, e, lo, hi)})
df = pd.DataFrame(rows)
COLS = ['are', 'aae', 'wmre', 'recall', 'precision']
parts = []
for b, name, pre in (('3mib', 'CAIDA mean', 'dir'), ('3mib', 'dirA mean', 'dirA'), ('3mib', 'dirB mean', 'dirB'), ('1mib_dirA', 'dirA mean', 'dirA'),
                     ('1mib_dirB', 'dirB mean', 'dirB')):
    x = df[(df.budget == b) & df.trace.str.startswith(pre)].groupby(['budget', 'method', 'class'], sort=False)[COLS].mean().reset_index()
    x['trace'] = name; parts.append(x)
out = pd.concat(parts + [df])[['budget', 'method', 'trace', 'class'] + COLS]
os.makedirs(OUT, exist_ok=True)
out.to_csv(f'{OUT}/summary.csv', index=False, float_format='%.6g')
pd.set_option('display.width', 250)
for b, tr in (('3mib', 'CAIDA mean'), ('3mib', 'dirB mean'), ('1mib_dirA', 'dirA mean'), ('1mib_dirB', 'dirB mean')):
    x = out[(out.budget == b) & (out.trace == tr)]
    print(b, tr); print(x.pivot(index='method', columns='class', values=['are', 'aae', 'wmre']).round(3).loc[[m for m in METHODS if m in set(x.method)]].to_string())
