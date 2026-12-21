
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
