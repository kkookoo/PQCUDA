"""Reproducible Kyber1024 Encaps measurements and separate diagnostic runs."""
import argparse
import csv
import ctypes as C
import json
import random
import hashlib
import platform
import subprocess
import threading
import time
import ctypes.util
from contextlib import contextmanager
from pathlib import Path
from statistics import median
from time import perf_counter_ns

BATCHES = [1024, 4096, 8192, 16384, 18240, 19680, 24576, 32768]

def check(rc):
    if rc != 0:
        raise RuntimeError(f'PQCUDA call failed: {rc}')

def snapshot(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        return dict(command=command, returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return dict(command=command, error=str(exc))

@contextmanager
def telemetry(output):
    stop = threading.Event()
    fields = 'timestamp,index,pci.bus_id,pcie.link.gen.current,pcie.link.width.current,clocks.sm,clocks.mem,temperature.gpu,power.draw,power.limit,utilization.gpu,pstate'
    def poll():
        with (output/'telemetry.jsonl').open('w') as f:
            while not stop.is_set():
                row = snapshot(['nvidia-smi', '--query-gpu='+fields, '--format=csv'])
                row['host_unix_ns'] = time.time_ns()
                f.write(json.dumps(row)+'\n'); f.flush()
                stop.wait(1)
    thread = threading.Thread(target=poll, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set(); thread.join(timeout=20)


def main():
    root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--library', type=Path, default=root/'build-cuda126/libpqcuda.so')
    ap.add_argument('--profile', type=Path, help='Optional fixed launch profile; otherwise tune per batch')
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--label', required=True, help='For example rtx3090 or rtx4080')
    ap.add_argument('--settings', type=Path, help='Reuse settings.json from an unprofiled run')
    ap.add_argument('--tune', action='store_true', help='Tune each batch once before all measurements')
    ap.add_argument('--trace', action='store_true')
    ap.add_argument('--analysis', action='store_true')
    ap.add_argument('--batches', type=int, nargs='+', default=BATCHES)
    ap.add_argument('--repeats', type=int, default=5)
    ap.add_argument('--samples', type=int, default=10)
    ap.add_argument('--warmups', type=int, default=3)
    a = ap.parse_args()
    if min(a.repeats, a.samples, a.warmups) < 1 or not a.batches or min(a.batches) < 1:
        ap.error('counts and batches must be positive')
    if sum([bool(a.profile), bool(a.settings), a.tune]) > 1:
        ap.error('choose only one of --profile, --settings, --tune')
    if a.analysis and a.trace:
        ap.error('analysis and trace must run separately')
    if not a.profile and not a.settings:
        a.tune = True
    a.output.mkdir(parents=True, exist_ok=False)
    lib = C.CDLL(str(a.library.resolve()))
    for op, n in [('keypair', 2), ('encapsulate', 3), ('decapsulate', 3)]:
        getattr(lib, 'pqcuda_kyber1024_'+op+'_batch').argtypes = [C.c_void_p]*n+[C.c_size_t]
    lib.pqcuda_kyber1024_apply_launch_profile.argtypes = [C.POINTER(C.c_size_t), C.c_size_t]
    lib.pqcuda_kyber1024_tuned_kernel_name.restype = C.c_char_p
    lib.pqcuda_kyber1024_tuned_kernel_count.restype = C.c_size_t
    lib.pqcuda_kyber1024_tuned_kernel_threads.argtypes = [C.c_size_t]
    lib.pqcuda_kyber1024_tuned_kernel_threads.restype = C.c_size_t
    lib.pqcuda_kyber1024_tuned_kernel_name.argtypes = [C.c_size_t]
    lib.pqcuda_kyber1024_tune_launch_profile.argtypes = [C.c_size_t]
    lib.pqcuda_kyber1024_max_batch_size.restype = C.c_size_t
    if max(a.batches) > lib.pqcuda_kyber1024_max_batch_size():
        raise ValueError('batch exceeds library maximum')
    count = lib.pqcuda_kyber1024_tuned_kernel_count()
    def apply(blocks):
        if len(blocks) != count:
            raise ValueError('profile kernel count mismatch')
        check(lib.pqcuda_kyber1024_apply_launch_profile((C.c_size_t*count)(*blocks), count))
    if a.profile:
        vals = a.profile.read_text().split()
        if vals[0] != 'PQCUDA_PROFILE_V1' or len(vals[3:]) != int(vals[2]):
            raise ValueError('invalid profile')
        apply(list(map(int, vals[3:])))
    settings = json.loads(a.settings.read_text()) if a.settings else {}
    for batch in a.batches:
        if a.settings and settings[str(batch)]['kernels'] != [lib.pqcuda_kyber1024_tuned_kernel_name(i).decode() for i in range(count)]:
            raise ValueError('settings kernel names/order do not match library')
        if a.settings:
            apply(settings[str(batch)]['blocks'])
        elif a.tune:
            check(lib.pqcuda_kyber1024_tune_launch_profile(batch))
        settings[str(batch)] = dict(blocks=[lib.pqcuda_kyber1024_tuned_kernel_threads(i) for i in range(count)],
            kernels=[lib.pqcuda_kyber1024_tuned_kernel_name(i).decode() for i in range(count)])
    (a.output/'settings.json').write_text(json.dumps(settings, indent=2))
    metadata = dict(label=a.label, library=str(a.library.resolve()),
        library_sha256=hashlib.sha256(a.library.read_bytes()).hexdigest(),
        profile=str(a.profile.resolve()) if a.profile else None,
        launch_policy='saved' if a.settings else 'per-batch tuned' if a.tune else 'fixed profile' if a.profile else 'library defaults',
        batches=a.batches, repeats=a.repeats, samples=a.samples, warmups=a.warmups,
        order_seed=1070, platform=platform.platform(), cpu=platform.processor(),
        variant=None, scope='synchronous full batch API; excludes external buffers, key generation, validation, file IO',
        environment=[snapshot(cmd) for cmd in [['nvidia-smi','-q'], ['lscpu'], ['nvcc','--version'], ['git','rev-parse','HEAD'], ['git','status','--short']]])
    cache = a.library.resolve().parent/'CMakeCache.txt'
    if cache.exists():
        (a.output/'CMakeCache.txt').write_text(cache.read_text())
    prefix = 'analysis_' if a.analysis else 'trace_' if a.trace else ''
    (a.output/(prefix+'metadata.json')).write_text(json.dumps(metadata, indent=2))
    if a.analysis:
        lib.analysis_finish.restype = C.c_char_p
    nvtx = C.CDLL(ctypes.util.find_library('nvToolsExt') or 'libnvToolsExt.so.1') if a.trace else None
    if nvtx:
        nvtx.nvtxRangePushA.argtypes = [C.c_char_p]
    records = []; rng = random.Random(1070)
    details=[]
    with telemetry(a.output), (a.output/(prefix+'raw.csv')).open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['host_unix_ns','repeat','batch','sample','total_ms','ops_s'])
        writer.writeheader()
        for repeat in range(1, a.repeats+1):
            order = list(a.batches); rng.shuffle(order)
            for batch in order:
                apply(settings[str(batch)]['blocks'])
                pk=C.create_string_buffer(batch*1568); sk=C.create_string_buffer(batch*3168)
                ct=C.create_string_buffer(batch*1568); ss=C.create_string_buffer(batch*32)
                check(lib.pqcuda_kyber1024_keypair_batch(pk,sk,batch))
                for _ in range(a.warmups):
                    check(lib.pqcuda_kyber1024_encapsulate_batch(ct,ss,pk,batch))
                times=[]
                for sample in range(1, a.samples+1):
                    if a.analysis: check(lib.analysis_reset())
                    if nvtx: nvtx.nvtxRangePushA(f'encaps/batch={batch}/repeat={repeat}/sample={sample}'.encode())
                    start=perf_counter_ns()
                    rc=lib.pqcuda_kyber1024_encapsulate_batch(ct,ss,pk,batch)
                    elapsed=(perf_counter_ns()-start)/1e6
                    if nvtx: nvtx.nvtxRangePop()
                    if rc: raise RuntimeError(f'Encaps failed: {rc}')
                    if a.analysis:
                        payload=lib.analysis_finish()
                        if not payload: raise RuntimeError('CUDA event collection failed')
                        detail=json.loads(payload)
                        detail.update(repeat=repeat,batch=batch,sample=sample,total_ms=elapsed)
                        details.append(detail)
                    row=dict(host_unix_ns=time.time_ns(),repeat=repeat,batch=batch,sample=sample,total_ms=elapsed,ops_s=batch*1000/elapsed)
                    writer.writerow(row); records.append(row); times.append(elapsed)
                f.flush()
                recovered=C.create_string_buffer(batch*32)
                check(lib.pqcuda_kyber1024_decapsulate_batch(recovered,ct,sk,batch))
                if recovered.raw != ss.raw: raise RuntimeError('shared secret mismatch')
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
        best=max(summaries, key=lambda row: row['median_ops_s'])
        (a.output/'best_measured.json').write_text(json.dumps(dict(**best, settings=settings[str(best['batch'])], note='Best among tested batches and selected launch settings; not a global optimum'), indent=2))

    (a.output/'COMPLETE').write_text('success\n')

if __name__=='__main__': main()
