"""Export numerical diagnostic summaries and optional two-run comparison; no causal conclusions."""
import argparse
import csv
import json
from pathlib import Path
from statistics import median


def save(path, rows):
    if rows:
        with path.open('w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


def summarize(directory):
    rows = json.loads((directory/'analysis_raw.json').read_text())
    breakdown, kernels = [], []
    for batch in sorted({r['batch'] for r in rows}):
        group = [r for r in rows if r['batch'] == batch]
        metrics = {
            'total_ms': lambda r: r['total_ms'],
            'cpu_pre_ms': lambda r: r['cpu_pre_ms'],
            'cpu_post_ms': lambda r: r['cpu_post_ms'],
            'cuda_memory_host_ms': lambda r: r['cuda_memory_host_ms'],
            'h2d_gpu_ms': lambda r: r['h2d_gpu_ms'],
            'd2h_gpu_ms': lambda r: r['d2h_gpu_ms'],
            'kernels_gpu_ms': lambda r: sum(r['kernels'].values()),
            'sync_host_ms': lambda r: r['sync_host_ms'],
            'copy_host_ms': lambda r: r['copy_host_ms'],
            'residual_ms': lambda r: r['total_ms'] - r['cpu_pre_ms'] - r['cpu_post_ms'] - r['cuda_memory_host_ms'] - r['h2d_gpu_ms'] - r['d2h_gpu_ms'] - sum(r['kernels'].values()),
        }
        def stats(fn):
            values = [median(fn(r) for r in group if r['repeat'] == rep)
                      for rep in sorted({r['repeat'] for r in group})]
            return dict(median=median(values), repeat_min=min(values), repeat_max=max(values))
        result = dict(batch=batch)
        for name, fn in metrics.items():
            result.update({name+'_'+k: v for k, v in stats(fn).items()})
        breakdown.append(result)
        for name in sorted({k for r in group for k in r['kernels']}):
            kernels.append(dict(batch=batch, kernel=name, **stats(lambda r: r['kernels'].get(name, 0))))
    save(directory/'breakdown.csv', breakdown)
    save(directory/'kernels.csv', sorted(kernels, key=lambda r: (r['batch'], -r['median'])))


def compare(left, right, output):
    metadata = [json.loads((p/'metadata.json').read_text()) for p in (left, right)]
    for key in ('batches', 'repeats', 'samples', 'warmups', 'order_seed', 'scope'):
        if metadata[0][key] != metadata[1][key]:
            raise ValueError(f'measurement conditions differ: {key}')
    data = []
    for path in (left, right):
        with (path/'summary.csv').open() as f:
            data.append({int(r['batch']): r for r in csv.DictReader(f)})
    rows = []
    for batch in sorted(data[0].keys() & data[1].keys()):
        a, b = data[0][batch], data[1][batch]
        row = dict(batch=batch, left_label=metadata[0]['label'], right_label=metadata[1]['label'])
        for prefix, values in [('left', a), ('right', b)]:
            for key in ('median_ms', 'median_ops_s', 'repeat_min_ops_s', 'repeat_max_ops_s'):
                row[prefix+'_'+key] = float(values[key])
        row['right_throughput_change_pct'] = (float(b['median_ops_s']) / float(a['median_ops_s']) - 1)*100
        rows.append(row)
    save(output, rows)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--analysis', type=Path)
    ap.add_argument('--compare', type=Path, nargs=2, metavar=('LEFT', 'RIGHT'))
    ap.add_argument('--output', type=Path, default=Path('comparison.csv'))
    args = ap.parse_args()
    if not args.analysis and not args.compare:
        ap.error('specify --analysis and/or --compare')
    if args.analysis:
        summarize(args.analysis)
    if args.compare:
        compare(*args.compare, args.output)
