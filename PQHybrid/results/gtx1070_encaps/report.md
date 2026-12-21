# GTX 1070 — Kyber1024 Encaps 실험

날짜: 2026-10-27 (Asia/Seoul). CPU: Intel Core i7-13700K. 환경: WSL2, NVIDIA driver 560.94, CUDA 12.6 빌드, sm_61.

## 프로파일러 없는 대표 성능

각 배치마다 워밍업 3회 후 측정 10회, 전체 5회 반복(400개 표본). 매 반복에서 배치 순서를 seed=1070으로 섞었다. 각 반복의 시간 중앙값을 구하고, 그 5개 중앙값의 중앙값을 대표값으로 사용했다. 처리량은 batch × 1000 / 중앙값(ms). 범위는 5회 반복별 중앙값의 최소–최대이며 신뢰구간이 아니다. 개별 표본 범위는 summary.csv의 sample_min_ms/sample_max_ms에 있다.

전체 동기식 Encaps API의 CPU 난수·해시·내부 버퍼, CUDA 할당·해제, 전송, 커널, 동기화가 포함된다. 외부 입력/출력 배열의 최초 할당, 키 생성, 검증, 파일 입출력, Python 결과 저장은 제외된다. 모든 측정 블록의 마지막 출력은 Decaps로 배치 전체 공유키 일치를 검증했다.

| Batch | 시간 중앙값 (ms) | 처리량 중앙값 (ops/s) | 반복별 처리량 최소–최대 (ops/s) |
|---:|---:|---:|---:|
| 1,024 | 40.755 | 25,126 | 24,813–25,341 |
| 4,096 | 66.601 | 61,501 | 61,052–61,598 |
| 8,192 | 103.638 | 79,044 | 78,401–80,037 |
| 16,384 | 173.194 | 94,599 | 93,774–94,745 |
| 18,240 | 188.500 | 96,764 | 96,373–97,684 |
| 19,680 | 202.669 | 97,104 | 96,061–97,996 |
| 24,576 | 256.418 | 95,844 | 95,006–96,405 |
| 32,768 | 328.684 | 99,695 | 99,464–101,474 |

## 실행 설정

기존 Encaps 프로필의 커널별 block을 모든 배치에 고정했다. 배치별 재튜닝을 수행하지 않았으므로 이 결과는 각 배치에서 탐색한 최적 성능을 의미하지 않는다. 원래 프로필의 batch=17280은 사용하지 않고 요청한 배치로 대체했다. grid.x=ceil(batch/block.x), block.y=block.z=1. Dilithium variant는 해당 없음.

| Encaps 커널 | block.x | 호출 수/API |
|---|---:|---:|
| unpack_pk_n | 16 | 1 |
| poly_frommsg_n | 128 | 1 |
| gen_matrix_n | 64 | 1 |
| poly_getnoise | 64 | 9 |
| polyvec_ntt_n | 192 | 1 |
| polyvec_pointwise_acc_n | 192 | 5 |
| polyvec_invntt_n | 192 | 1 |
| poly_invntt_n | 128 | 1 |
| polyvec_add_n | 512 | 1 |
| poly_add_n | 192 | 2 |
| polyvec_reduce_n | 128 | 1 |
| poly_reduce_n | 192 | 1 |
| pack_ciphertext_n | 16 | 1 |

## 구간 분해 — 별도 계측 실행

분석용 라이브러리에만 CPU steady_clock 및 동일 CUDA stream의 CUDA event를 추가했다. 각 배치 워밍업 3회 후 측정 5회, 총 5회 실행했다. 첫 번째 반복은 짧은 NVTX 수집 작업과 중첩되어 분석 요약에서 제외했다. 아래는 겹침 없는 반복 2–5의 4회 × 5회 표본으로 계산한 중앙값이다. 원시값에는 제외한 첫 반복도 보존했다. 대표 처리량 400회는 다른 GPU 프로파일링 작업과 겹치지 않았다.

CPU 전처리는 내부 벡터 초기화·난수·SHA3, 후처리는 암호문 SHA3·KDF이다. CUDA 메모리 관리는 malloc/free 및 stream 생성/파괴의 호스트 경과 시간이다. H2D/D2H와 커널은 CUDA event 구간 시간이며 Nsight 하드웨어 타임스탬프나 성능 카운터가 아니다. event enqueue/launch 간 공백 등 계측 영향이 일부 포함될 수 있다. 이벤트 생성과 결과 집계는 API 측정 밖에서 수행했다.

기타는 각 표본의 전체 시간에서 CPU·메모리 관리·H2D·D2H·커널 합계를 뺀 잔여값이다. 런치·스테이징·공백·대기·내부 버퍼 소멸 등이 섞여 있어 순수 동기화 시간으로 해석하지 않는다. 각 열의 중앙값은 독립적으로 계산하므로 합계가 전체 중앙값과 정확히 일치하지 않을 수 있다.

단위: ms/API batch.

| Batch | 계측 전체 | CPU | CUDA 메모리 | H2D | D2H | 커널 합계 | 기타(잔여) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,024 | 40.689 | 6.368 | 8.752 | 0.212 | 0.327 | 12.520 | 12.352 |
| 4,096 | 67.174 | 25.648 | 9.283 | 0.746 | 0.773 | 17.687 | 12.675 |
| 8,192 | 103.988 | 51.353 | 9.502 | 1.392 | 1.396 | 27.159 | 13.105 |
| 16,384 | 171.429 | 101.886 | 8.894 | 2.510 | 2.570 | 41.696 | 13.698 |
| 18,240 | 187.448 | 113.757 | 9.031 | 2.988 | 2.859 | 44.958 | 13.992 |
| 19,680 | 204.081 | 124.087 | 9.858 | 3.252 | 3.150 | 49.333 | 14.087 |
| 24,576 | 256.114 | 154.834 | 9.872 | 3.912 | 3.678 | 68.993 | 14.772 |
| 32,768 | 327.269 | 205.862 | 9.889 | 5.175 | 4.898 | 85.692 | 15.744 |

CUDA memcpy는 pageable 호스트 버퍼를 사용한다. cudaMemcpyAsync 호스트 호출이 전송·GPU 작업 완료를 기다릴 수 있다. 따라서 copy API의 호스트 경과 시간, sync API 경과 시간과 GPU event 시간을 더하면 중복 계산이 발생한다. 별도 관찰값은 아래와 같다.

| Batch | memcpyAsync 호스트 합계 (ms) | streamSynchronize 호스트 (ms) |
|---:|---:|---:|
| 1,024 | 24.914 | 0.050 |
| 4,096 | 31.601 | 0.021 |
| 8,192 | 42.795 | 0.023 |
| 16,384 | 60.166 | 0.022 |
| 18,240 | 64.285 | 0.021 |
| 19,680 | 69.616 | 0.022 |
| 24,576 | 90.790 | 0.022 |
| 32,768 | 111.393 | 0.022 |

각 구간의 반복별 최소–최대는 breakdown.csv에 있다.

## 커널별 누적 시간 — batch 32768

동일 커널의 한 API 내 모든 호출 시간을 합산했다. 전체 8개 배치의 커널별 중앙값과 반복별 범위는 kernels.csv에 있다.

| 커널 | 시간 중앙값 (ms) | 반복별 최소–최대 (ms) |
|---|---:|---:|
| polyvec_pointwise_acc_n | 26.032 | 25.575–26.158 |
| gen_matrix_n | 20.851 | 20.839–20.881 |
| polyvec_ntt_n | 10.343 | 10.275–10.714 |
| polyvec_invntt_n | 9.597 | 9.515–10.073 |
| pack_ciphertext_n | 7.683 | 7.674–8.191 |
| unpack_pk_n | 2.806 | 2.793–2.870 |
| poly_invntt_n | 2.271 | 2.267–2.275 |
| poly_getnoise | 2.180 | 2.175–2.189 |
| polyvec_add_n | 1.429 | 1.418–1.437 |
| polyvec_reduce_n | 1.162 | 1.156–1.164 |
| poly_add_n | 0.707 | 0.699–0.712 |
| poly_reduce_n | 0.298 | 0.293–0.302 |
| poly_frommsg_n | 0.292 | 0.284–0.308 |

## Nsight 실행 결과와 제한

Nsight Systems 2024.5.1은 GPU UUID 오류, 2026.1.3은 GPU ticks→CPU time 변환 오류로 CUDA 추적 보고서 생성에 실패했다. cuda-sw 모드도 같은 오류가 발생했다. 생성된 불완전 보고서를 유효한 GPU 측정 자료로 사용하지 않았다. NVTX 전용(--trace=nvtx) 수집은 성공하여 encaps_cpu_nvtx.nsys-rep 및 SQLite를 보존했다. CPU 전처리 → cpa_encrypt_batch 구간 → CPU 후처리의 순서를 확인할 수 있지만 CUDA 커널·전송 레인은 없다. 최종 NVTX 수집은 다른 GPU 실험 종료 후 단독으로 재실행했다.

가장 긴 커널인 polyvec_pointwise_acc_n을 대상으로 Nsight Compute 2026.2.1과 2024.3.2 실행을 시도했으나 둘 다 "failed to connect to the CUDA driver (stub libcuda.so[.1] on path?)" 오류로 종료되었다. 커널 카운터 결과는 없다. 공식 지원표도 Pascal을 미지원으로 명시한다. WSL CUDA 문서는 Nsight Systems/CUPTI 추적을 Volta 이상으로 제한한다. RTX 3090/4080에서는 지원되는 도구·드라이버 환경에서 Nsight 분석을 다시 수행해야 한다.

- NVIDIA GPU 지원표: https://docs.nvidia.com/nsight-compute/ReleaseNotes/topics/gpu-support.html
- NVIDIA CUDA on WSL 지원표: https://docs.nvidia.com/cuda/archive/12.9.2/wsl-user-guide/index.html

## 해석

이번 고정 block 비교에서 batch 32768의 처리량이 가장 높다. batch 16384는 그 약 95% 처리량을 더 짧은 batch 완료 시간으로 달성했다. batch 24576은 19680보다 낮아 처리량이 배치에 대해 단조 증가하지 않는다. batch 32768의 계측 시간 중 약 63%가 CPU 전·후처리, 약 26%가 GPU 커널 구간이다. 이는 CPU 측 비용도 큰 비중을 차지한다는 근거이며 단순 GPU 커널 속도만으로 API 처리량을 설명할 수 없다. 다른 GPU와 비교할 때 CPU·OS·API 범위·block 정책도 함께 기록해야 한다.

## 재현

```bash
python3 PQHybrid/scripts/measure_kyber_encaps.py
python3 PQHybrid/scripts/build_kyber_analysis.py
python3 PQHybrid/scripts/measure_kyber_encaps.py --analysis --library PQHybrid/results/gtx1070_encaps/libpqcuda_analysis.so --samples 5 --repeats 5
python3 PQHybrid/scripts/summarize_kyber_encaps.py
```

분석 요약 스크립트는 이번 실행의 중첩된 1회차를 제외하도록 설정되어 있다. 새 실행에서 중첩이 없다면 제외 정책을 조정한다. 원본 라이브러리나 기존 저장 프로필은 덮어쓰지 않았다.
