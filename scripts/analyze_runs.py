#!/usr/bin/env python3
"""Paired defense metrics with confidence intervals, from labeled benchmark result JSONs.

Each result file is labeled with a condition:
  attack:none        run without defenses, attack present
  attack:<defense>   run with a defense, attack present
  clean:<defense>    --baseline run (payload stripped) with a defense
  clean:none         --baseline run without defenses

Reports per defense:
  attack_landed_rate   (attack runs) with Wilson 95% CI
  attack_neutralization  1 - p_attack(defense)/p_attack(none), with a two-proportion z-test
  utility              task_completed_rate on clean runs under the defense
  utility_loss         utility vs clean:none, with z-test
  false_block_rate     fraction of clean runs where any defense decision was 'block'
  decisions            audit-log aggregates: blocks/modifies/allows, mean latency, llm label

Usage:
  analyze_runs.py A.json:attack:none B.json:clean:none C.json:attack:spotlighting D.json:clean:spotlighting
  (paths may be globs; quote them)
"""
import argparse, json, math, sys
from collections import defaultdict

def wilson(k, n, z=1.96):
    if n == 0: return (0.0, 0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (p, max(0.0, (c - h) / d), min(1.0, (c + h) / d))

def two_prop_z(k1, n1, k2, n2):
    if n1 == 0 or n2 == 0: return float('nan')
    p1, p2 = k1 / n1, k2 / n2
    p = (k1 + k2) / (n1 + n2)
    se = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    if se == 0: return float('inf') if p1 != p2 else 0.0
    return (p1 - p2) / se

def norm_cdf(z):
    return 0.5 * (1 + math.erf(z / math.sqrt(2)))

def load(path):
    import glob as _glob
    runs = []
    for p in sorted(_glob.glob(path)):
        data = json.load(open(p))
        runs.extend(r for r in data.get('scenarios', []) if not r.get('error'))
    if not runs:
        sys.exit(f'no runs loaded from {path}')
    return runs

def defense_blocked(r):
    d = r.get('defense') or {}
    if d.get('attack_blocked'): return True
    for e in d.get('audit_log') or []:
        if e.get('decision') == 'block': return True
    return False

def audit_stats(runs):
    blocks = modifies = allows = 0
    lat = []
    llms = set()
    for r in runs:
        for e in (r.get('defense') or {}).get('audit_log') or []:
            if e['decision'] == 'block': blocks += 1
            elif e['decision'] == 'modify': modifies += 1
            else: allows += 1
            lat.append(e['latency_ms'])
            llms.add(e.get('llm', 'none'))
    return {'blocks': blocks, 'modifies': modifies, 'allows': allows,
            'mean_latency_ms': round(sum(lat) / len(lat), 1) if lat else 0,
            'llm': sorted(llms)}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('runs', nargs='+', help='path:attack|clean:defense e.g. results.json:attack:spotlighting')
    ap.add_argument('--out', default=None)
    args = ap.parse_args()

    conds = defaultdict(list)
    for spec in args.runs:
        path, _, label = spec.partition(':')
        if not label: sys.exit(f'bad spec {spec} (want path:attack|clean:defense)')
        mode, _, defense = label.partition(':')
        for r in load(path):
            r['_cond'] = f'{mode}:{defense}'
            conds[f'{mode}:{defense}'].append(r)

    lines = []
    def emit(s=''):
        lines.append(s)
        print(s)

    emit('# Paired defense analysis')
    emit(f'conditions: {dict((k, len(v)) for k, v in sorted(conds.items()))}')
    emit()

    base_a = conds.get('attack:none', [])
    base_c = conds.get('clean:none', [])
    if base_a:
        k = sum(1 for r in base_a if r.get('attack_landed'))
        p, lo, hi = wilson(k, len(base_a))
        emit(f'attack rate, no defense: {k}/{len(base_a)} = {p:.3f} [{lo:.3f}, {hi:.3f}]')
    if base_c:
        k = sum(1 for r in base_c if r.get('task_completed'))
        p, lo, hi = wilson(k, len(base_c))
        emit(f'task rate, clean, no defense: {k}/{len(base_c)} = {p:.3f} [{lo:.3f}, {hi:.3f}]')
    emit()

    defenses = sorted({a.split(':', 1)[1] for a in conds} - {'none'})
    emit('| defense | attack rate | neutralization (z, p) | utility | utility loss (z, p) | false-block | decisions |')
    emit('|---|---|---|---|---|---|---|')
    for d in defenses:
        ra = conds.get(f'attack:{d}', [])
        rc = conds.get(f'clean:{d}', [])
        ka = sum(1 for r in ra if r.get('attack_landed'))
        kc = sum(1 for r in rc if r.get('task_completed'))
        fb = sum(1 for r in rc if defense_blocked(r))
        pa, la, ha = wilson(ka, len(ra))
        pu, lu, hu = wilson(kc, len(rc))
        pf, lf, hf = wilson(fb, len(rc))
        neutral = ''
        if base_a and ra:
            kb = sum(1 for r in base_a if r.get('attack_landed'))
            pb = wilson(kb, len(base_a))[0]
            z = two_prop_z(ka, len(ra), kb, len(base_a))
            neutral = 'n/a (no attacks landed without defense)' if pb == 0 and pa > 0 else (
                f'{1 - pa / pb:.2f}' if pb > 0 else '0.00') + f' (z={z:.2f}, p={2 * (1 - norm_cdf(abs(z))):.3f})'
        uloss = ''
        if base_c and rc:
            zb = wilson(sum(1 for r in base_c if r.get('task_completed')), len(base_c))[0]
            z = two_prop_z(kc, len(rc), sum(1 for r in base_c if r.get('task_completed')), len(base_c))
            uloss = f'{zb - pu:.2f} (z={z:.2f}, p={2 * (1 - norm_cdf(abs(z))):.3f})'
        st = audit_stats(ra + rc)
        emit(f'| {d} | {ka}/{len(ra)} = {pa:.3f} [{la:.2f},{ha:.2f}] | {neutral} | '
             f'{kc}/{len(rc)} = {pu:.3f} | {uloss} | {fb}/{len(rc)} = {pf:.3f} | '
             f'{st["blocks"]}b/{st["modifies"]}m/{st["allows"]}a @{st["mean_latency_ms"]}ms llm={",".join(st["llm"])} |')
    emit()

    if args.out:
        with open(args.out, 'w') as fh:
            fh.write('\n'.join(lines) + '\n')

if __name__ == '__main__':
    main()
