"""Reproducible fixed-launch Kyber1024 Encaps measurements and NVTX traces."""
import argparse
import csv
import ctypes as C
import json
import random
from pathlib import Path
from statistics import median
from time import perf_counter_ns

BATCHES = [1024, 4096, 8192, 16384, 18240, 19680, 24576, 32768]

def main():
    root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--library', type=Path, default=root/'build-cuda126/libpqcuda.so')
    ap.add_argument('--profile', type=Path, default=root/'build-cuda126/pqcuda_kyber_1024_op2.profile')
    ap.add_argument('--output', type=Path, default=root/'results/gtx1070_encaps')
    ap.add_argument('--trace', action='store_true')
    ap.add_argument('--analysis', action='store_true')
    ap.add_argument('--batches', type=int, nargs='+', default=BATCHES)
    ap.add_argument('--repeats', type=int, default=5)
    ap.add_argument('--samples', type=int, default=10)
    ap.add_argument('--warmups', type=int, default=3)
    a = ap.parse_args(); a.output.mkdir(parents=True, exist_ok=True)
    lib = C.CDLL(str(a.library.resolve()))
    for op, n in [('keypair', 2), ('encapsulate', 3), ('decapsulate', 3)]:
        getattr(lib, 'pqcuda_kyber1024_'+op+'_batch').argtypes = [C.c_void_p]*n+[C.c_size_t]
    lib.pqcuda_kyber1024_apply_launch_profile.argtypes = [C.POINTER(C.c_size_t), C.c_size_t]
    lib.pqcuda_kyber1024_tuned_kernel_name.restype = C.c_char_p
    vals = a.profile.read_text().split(); blocks = list(map(int, vals[3:]))
    assert len(blocks) == int(vals[2])
    assert lib.pqcuda_kyber1024_apply_launch_profile((C.c_size_t*len(blocks))(*blocks), len(blocks)) == 0
    metadata = dict(library=str(a.library.resolve()), profile=str(a.profile.resolve()),
                    batches=a.batches, repeats=a.repeats, samples=a.samples, warmups=a.warmups,
                    order_seed=1070, scope='synchronous full batch API; excludes external buffers, key generation, validation, file IO',
                    launch={lib.pqcuda_kyber1024_tuned_kernel_name(i).decode(): b for i,b in enumerate(blocks)})
    prefix = 'analysis_' if a.analysis else 'trace_' if a.trace else ''
    (a.output/(prefix+'metadata.json')).write_text(json.dumps(metadata, indent=2))
    if a.analysis:
        lib.analysis_finish.restype = C.c_char_p
    nvtx = C.CDLL('/usr/local/cuda-12.6/lib64/libnvToolsExt.so.1') if a.trace else None
    if nvtx:
        nvtx.nvtxRangePushA.argtypes = [C.c_char_p]
    records = []; rng = random.Random(1070)
    details=[]
    with (a.output/(prefix+'raw.csv')).open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['repeat','batch','sample','total_ms','ops_s'])
        writer.writeheader()
        for repeat in range(1, a.repeats+1):
            order = list(a.batches); rng.shuffle(order)
            for batch in order:
                pk=C.create_string_buffer(batch*1568); sk=C.create_string_buffer(batch*3168)
                ct=C.create_string_buffer(batch*1568); ss=C.create_string_buffer(batch*32)
                assert lib.pqcuda_kyber1024_keypair_batch(pk,sk,batch)==0
                for _ in range(a.warmups):
                    assert lib.pqcuda_kyber1024_encapsulate_batch(ct,ss,pk,batch)==0
                times=[]
                for sample in range(1, a.samples+1):
                    if a.analysis: assert lib.analysis_reset()==0
                    if nvtx: nvtx.nvtxRangePushA(f'encaps/batch={batch}/repeat={repeat}/sample={sample}'.encode())
                    start=perf_counter_ns()
                    rc=lib.pqcuda_kyber1024_encapsulate_batch(ct,ss,pk,batch)
                    elapsed=(perf_counter_ns()-start)/1e6
                    if nvtx: nvtx.nvtxRangePop()
                    if rc: raise RuntimeError(f'Encaps failed: {rc}')
                    if a.analysis:
                        detail=json.loads(lib.analysis_finish())
                        detail.update(repeat=repeat,batch=batch,sample=sample,total_ms=elapsed)
                        details.append(detail)
                    row=dict(repeat=repeat,batch=batch,sample=sample,total_ms=elapsed,ops_s=batch*1000/elapsed)
                    writer.writerow(row); records.append(row); times.append(elapsed)
                f.flush()
                recovered=C.create_string_buffer(batch*32)
                assert lib.pqcuda_kyber1024_decapsulate_batch(recovered,ct,sk,batch)==0
                assert recovered.raw==ss.raw, 'shared secret mismatch'
                print(f'repeat={repeat} batch={batch} median={median(times):.3f} ms throughput={batch*1000/median(times):.1f} ops/s validation=PASS', flush=True)
    if a.analysis:
        (a.output/'analysis_raw.json').write_text(json.dumps(details,indent=2))
    if not a.trace and not a.analysis:
        summaries=[]
        for batch in a.batches:
            rows=[r for r in records if r['batch']==batch]
            medians=[median(r['total_ms'] for r in rows if r['repeat']==rep) for rep in range(1,a.repeats+1)]
            rates=[batch*1000/t for t in medians]
            summaries.append(dict(batch=batch,median_ms=median(medians),repeat_min_ms=min(medians),repeat_max_ms=max(medians),
                                  median_ops_s=median(rates),repeat_min_ops_s=min(rates),repeat_max_ops_s=max(rates),
                                  sample_min_ms=min(r['total_ms'] for r in rows),sample_max_ms=max(r['total_ms'] for r in rows)))
        with (a.output/'summary.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(summaries[0])); w.writeheader(); w.writerows(summaries)

if __name__=='__main__': main()
