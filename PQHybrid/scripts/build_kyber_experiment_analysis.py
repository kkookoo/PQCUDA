"""Build a separate event/host-clock analysis library; never replace production artifacts."""
from pathlib import Path
import shlex
import argparse
import shutil
import json
import hashlib
import subprocess

root=Path(__file__).resolve().parents[2]
ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('--build', type=Path, required=True, help='Unix Makefiles CMake build directory')
ap.add_argument('--output', type=Path, required=True)
ap.add_argument('--arch', choices=['61','86','89'], required=True, help='3090: 86; 4080: 89')
args=ap.parse_args()
out=args.output.resolve()
build=args.build.resolve()
cache=dict(line.split('=',1) for line in (build/'CMakeCache.txt').read_text().splitlines() if '=' in line and not line.startswith('//'))
nvcc=next((v for k,v in cache.items() if k.startswith('CMAKE_CUDA_COMPILER:')), None) or shutil.which('nvcc')
if not nvcc: raise RuntimeError('nvcc not found')
configured_arch=next((v for k,v in cache.items() if k.startswith('CMAKE_CUDA_ARCHITECTURES:')), '')
if configured_arch != args.arch:
    raise ValueError(f'Use a build configured with a single CMAKE_CUDA_ARCHITECTURES={args.arch}; found {configured_arch!r}')
if cache.get('CMAKE_GENERATOR:INTERNAL') != 'Unix Makefiles':
    raise ValueError('This analysis builder requires the Unix Makefiles CMake generator')
if out.exists(): raise FileExistsError(out)

out.mkdir(parents=True, exist_ok=True)
header=r'''
#include <cuda_runtime.h>
#include <chrono>
#include <sstream>
#include <string>
#include <map>
namespace analysis {
using Clock=std::chrono::steady_clock;
inline bool enabled=false;
inline cudaEvent_t events[256];
inline int used=0, ids[128];
inline double cpu_pre=0,cpu_post=0,memory=0,sync=0,copy_host=0;
inline Clock::time_point tick;
inline double ms(Clock::time_point start) { return std::chrono::duration<double,std::milli>(Clock::now()-start).count(); }
template<class F> auto host(double &sum,F f) { auto t=Clock::now(); auto rc=f(); if(enabled) sum+=ms(t); return rc; }
inline void begin(int id,cudaStream_t stream) {
    if(!enabled) return;
    if(used+2>256) std::abort();
    ids[used/2]=id; cudaEventRecord(events[used++],stream);
}
inline void end(cudaStream_t stream) { if(enabled) cudaEventRecord(events[used++],stream); }
inline cudaError_t copy(void *d,const void *s,size_t n,cudaMemcpyKind k,cudaStream_t stream) {
    begin(k==cudaMemcpyHostToDevice ? -1:-2,stream);
    auto rc=host(copy_host,[&]{return cudaMemcpyAsync(d,s,n,k,stream);});
    end(stream); return rc;
}
}
'''
(out/'analysis.h').write_text(header)
src=(root/'PQHybrid/src/kyber_wrapper.cu').read_text()
prefix='''#include "analysis.h"
#define cudaMalloc(p,n) analysis::host(analysis::memory,[&]{return cudaMalloc(p,n);})
#define cudaFree(p) analysis::host(analysis::memory,[&]{return cudaFree(p);})
#define cudaStreamCreate(p) analysis::host(analysis::memory,[&]{return cudaStreamCreate(p);})
#define cudaStreamDestroy(p) analysis::host(analysis::memory,[&]{return cudaStreamDestroy(p);})
#define cudaMemcpyAsync(d,s,n,k,st) analysis::copy(d,s,n,k,st)
#define cudaStreamSynchronize(st) analysis::host(analysis::sync,[&]{return cudaStreamSynchronize(st);})
'''
# Macros must follow the original includes so CUDA declarations are untouched.
pos=src.index('int SELECTED_GPU')
src=src[:pos]+prefix+src[pos:]
start=src.index('extern "C" int pqcuda_kyber1024_encapsulate_batch(')
a,b=src[:start],src[start:]
b=b.replace('    std::vector<uint8_t> messages','    analysis::tick=analysis::Clock::now();\n    std::vector<uint8_t> messages',1)
b=b.replace('    if (cpa_encrypt_batch','    if(analysis::enabled) analysis::cpu_pre=analysis::ms(analysis::tick);\n    if (cpa_encrypt_batch',1)
b=b.replace('    for (size_t i = 0; i < batch; ++i) {\n        std::array<uint8_t, 64> kr{};', '    analysis::tick=analysis::Clock::now();\n    for (size_t i = 0; i < batch; ++i) {\n        std::array<uint8_t, 64> kr{};',1)
b=b.replace('    return 0;\n}', '    if(analysis::enabled) analysis::cpu_post=analysis::ms(analysis::tick);\n    return 0;\n}',1)
src=a+b+r'''
extern "C" int analysis_reset() {
    static bool initialized=false;
    if(!initialized) { for(auto &event:analysis::events) if(cudaEventCreate(&event)!=cudaSuccess) return -1; initialized=true; }
    analysis::used=0;
    analysis::cpu_pre=analysis::cpu_post=analysis::memory=analysis::sync=analysis::copy_host=0;
    analysis::enabled=true; return 0;
}
extern "C" const char *analysis_finish() {
    analysis::enabled=false;
    std::map<int,double> times;
    for(int i=0;i<analysis::used;i+=2) {
        float t=0; if(cudaEventElapsedTime(&t,analysis::events[i],analysis::events[i+1])!=cudaSuccess) return nullptr;
        times[analysis::ids[i/2]]+=t;
    }
    std::ostringstream o;
    o<<"{\"cpu_pre_ms\":"<<analysis::cpu_pre<<",\"cpu_post_ms\":"<<analysis::cpu_post
     <<",\"cuda_memory_host_ms\":"<<analysis::memory<<",\"sync_host_ms\":"<<analysis::sync
     <<",\"copy_host_ms\":"<<analysis::copy_host<<",\"h2d_gpu_ms\":"<<times[-1]<<",\"d2h_gpu_ms\":"<<times[-2]<<",\"kernels\":{";
    bool first=true;
    for(auto [id,t]:times) if(id>=0) {if(!first)o<<",";first=false; o<<"\""<<indcpa_get_kernel_name(id)<<"\":"<<t;}
    o<<"}}"; static std::string result; result=o.str(); return result.c_str();
}
'''
src=src.replace('#include "pqcuda.h"', '#include "'+str(root/'PQHybrid/include/pqcuda.h')+'"')
(out/'kyber_analysis.cu').write_text(src)
src=(root/'ML-KEM/Kyber1024/Kyber_GPU_Batched/indcpa.cu').read_text()
src='#include "analysis.h"\n'+src
src=src.replace('void tuning_start(int kernel_id, cudaStream_t stream) {','void tuning_start(int kernel_id, cudaStream_t stream) {\n    analysis::begin(kernel_id,stream);')
src=src.replace('void tuning_stop(int kernel_id, cudaStream_t stream) {','void tuning_stop(int kernel_id, cudaStream_t stream) {\n    analysis::end(stream);')
(out/'indcpa_analysis.cu').write_text(src)
common=[nvcc,'-O3','-DNDEBUG','-std=c++17',f'--generate-code=arch=compute_{args.arch},code=[compute_{args.arch},sm_{args.arch}]','-Xcompiler=-fPIC','-I'+str(root/'PQHybrid/src'),'-I'+str(out),'-I'+str(root/'ML-KEM/Kyber1024/Kyber_GPU_Batched'),'--options-file','CMakeFiles/pqcuda.dir/includes_CUDA.rsp']
for source in ['kyber_analysis','indcpa_analysis']:
    subprocess.run(common+['-dc',str(out/(source+'.cu')),'-o',str(out/(source+'.o'))],cwd=build,check=True)
subprocess.run(['cp',str(build/'libkyber_gpu.a'),str(out/'libkyber_analysis.a')],check=True)
# Remove the original indcpa object to avoid duplicate definitions.
members=subprocess.check_output(['ar','t',str(out/'libkyber_analysis.a')],text=True).splitlines()
for member in members:
    if 'indcpa' in member: subprocess.run(['ar','d',str(out/'libkyber_analysis.a'),member],check=True)
objects=(build/'CMakeFiles/pqcuda.dir/deviceObjects1.rsp').read_text().replace('CMakeFiles/pqcuda.dir/src/kyber_wrapper.cu.o',str(out/'kyber_analysis.o'))+' '+str(out/'indcpa_analysis.o')
(out/'analysis_objects.rsp').write_text(objects)
libs=(build/'CMakeFiles/pqcuda.dir/deviceLinkLibs.rsp').read_text().replace('libkyber_gpu.a',str(out/'libkyber_analysis.a'))
(out/'analysis_libs.rsp').write_text(libs)
cmd=shlex.split((build/'CMakeFiles/pqcuda.dir/dlink.txt').read_text())
cmd=[str(out/'analysis_objects.rsp') if x=='CMakeFiles/pqcuda.dir/deviceObjects1.rsp' else str(out/'analysis_libs.rsp') if x=='CMakeFiles/pqcuda.dir/deviceLinkLibs.rsp' else x for x in cmd]
cmd[cmd.index('-o')+1]=str(out/'analysis_device_link.o'); subprocess.run(cmd,cwd=build,check=True)
cmd=shlex.split((build/'CMakeFiles/pqcuda.dir/link.txt').read_text())
mapping={'CMakeFiles/pqcuda.dir/src/kyber_wrapper.cu.o':str(out/'kyber_analysis.o'),'CMakeFiles/pqcuda.dir/cmake_device_link.o':str(out/'analysis_device_link.o'),'libkyber_gpu.a':str(out/'libkyber_analysis.a')}
cmd=[mapping.get(x,x) for x in cmd]; cmd[cmd.index('-o')+1]=str(out/'libpqcuda_analysis.so'); cmd.append(str(out/'indcpa_analysis.o'))
subprocess.run(cmd,cwd=build,check=True)
(out/'CMakeCache.txt').write_text((build/'CMakeCache.txt').read_text())
(out/'build_manifest.json').write_text(json.dumps(dict(build=str(build), arch=args.arch, nvcc=nvcc,
    source_sha256={str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest() for path in
        [root/'PQHybrid/src/kyber_wrapper.cu', root/'ML-KEM/Kyber1024/Kyber_GPU_Batched/indcpa.cu']}), indent=2))
print(out/'libpqcuda_analysis.so')
