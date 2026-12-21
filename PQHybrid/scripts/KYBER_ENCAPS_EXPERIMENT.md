# Kyber1024 Encapsulation: RTX 3090 / RTX 4080 개별 실험

Linux/WSL2에서 Python 3 표준 라이브러리와 기존 PQCUDA 공유 라이브러리를 사용한다. GPU 선택·탐지 기능은 추가하지 않는다. 같은 PC에서 GPU를 교체하고 동일한 명령을 실행하되 결과 경로와 label만 바꾼다. 결과 디렉터리는 매번 새 경로여야 한다. `COMPLETE`가 없는 실행은 실패·중단된 결과다.

## 1. 프로파일러 없는 대표 성능

프로젝트 루트에서 실행한다. `--library`는 실제 빌드 경로로 변경한다.

```bash
python3 PQHybrid/scripts/run_kyber_encaps_experiment.py \
  --library PQHybrid/build-cuda126/libpqcuda.so \
  --label rtx3090 --output PQHybrid/results/rtx3090/performance --tune
```

RTX 4080으로 교체한 후:

```bash
python3 PQHybrid/scripts/run_kyber_encaps_experiment.py \
  --library PQHybrid/build-cuda126/libpqcuda.so \
  --label rtx4080 --output PQHybrid/results/rtx4080/performance --tune
```

기본 배치: **1024 / 4096 / 8192 / 16384 / 18240 / 19680 / 24576 / 32768**.
각 배치 워밍업 3회 → 측정 10회, 전체 5회 반복한다. 배치 순서는 동일 seed로 반복마다 섞는다. 배치별 튜닝은 측정 전에 한 번 수행하고 그 설정을 5회 모두 재사용한다. 튜닝 자체의 변동은 이 반복 범위에 포함되지 않는다. 각 측정 블록의 마지막 출력은 Decapsulation으로 배치 전체 공유키 일치를 검사한다.

`--tune`은 기존 라이브러리의 튜너를 호출하므로 두 GPU의 block이 달라질 수 있다. block까지 동일한 비교가 필요하면 두 실행에서 `--tune` 대신 같은 `--profile path/to/profile`을 지정해 별도 결과 경로에 저장한다. 설정 옵션 없이 실행해도 배치별 튜닝을 수행한다. `--settings previous/settings.json`으로 배치별 설정을 재현할 수도 있다. 세 옵션은 함께 사용하지 않는다.

출력:

- `raw.csv`: 전체 400개 표본, API 시간(ms), 처리량(ops/s), 호스트 Unix timestamp(ns).
- `summary.csv`: 배치별 반복 중앙값 5개의 중앙값·최소·최대 및 개별 표본 범위.
- `best_measured.json`: 측정한 배치 중 최대 중앙 처리량과 해당 block. 전체 설정 공간의 최적값을 보장하지 않는다.
- `settings.json`: 배치별 커널 이름과 block.x. grid.x = ceil(batch/block.x), y=z=1. Dilithium variant는 해당 없음.
- `metadata.json`: 측정 조건, 라이브러리 SHA256, CPU/OS, git revision/status, CUDA 버전, `nvidia-smi -q` 원문. 라이브러리 옆에 있으면 CMakeCache도 복사한다.
- `telemetry.jsonl`: 실행 중 약 1초마다 PCIe 현재 세대·폭, SM/메모리 클럭(MHz), 온도(°C), 전력(W), 전력 한도, GPU 사용률, P-state. 타임스탬프로 표본과 연결한다. 배치 측정 외 키 생성·검증 구간도 포함한다.

API 시간은 CPU 난수·해시·내부 버퍼, CUDA 할당·전송·커널·동기화·해제를 포함한다. 외부 입출력 배열 최초 할당, 키 생성, 검증, 파일 저장은 제외한다. 처리량 = batch × 1000 / 시간(ms); Kops/s는 ops/s ÷ 1000이다. 범위는 신뢰구간이 아니다.

nvidia-smi는 관찰만 하며 전력·클럭 설정을 바꾸지 않는다. 지원하지 않는 PCIe 필드나 명령 오류는 telemetry에 그대로 저장한다. 이때 PCIe 값이 확인됐다고 간주하지 말고 metadata의 전체 `nvidia-smi -q`도 확인한다. 유휴 시 링크 속도는 내려갈 수 있으므로 실행 중 값을 확인한다. 약 1초보다 짧은 변동은 포착되지 않을 수 있다.

## 2. Nsight Systems로 흐름 확인

대표 성능 실행을 모두 종료한 뒤 실행한다. CUDA/NVTX를 지원하는 Nsight Systems와 libnvToolsExt가 필요하다. 아래는 3090 예시이며 4080에서도 label/경로만 바꾼다.

```bash
nsys profile --trace=cuda,nvtx,osrt --force-overwrite=true \
  -o PQHybrid/results/rtx3090/systems \
  python3 PQHybrid/scripts/run_kyber_encaps_experiment.py \
  --library PQHybrid/build-cuda126/libpqcuda.so \
  --settings PQHybrid/results/rtx3090/performance/settings.json \
  --label rtx3090 --output PQHybrid/results/rtx3090/systems_run \
  --trace --batches 19680 --warmups 3 --samples 3 --repeats 1
```

Nsight Systems GUI에서 `encaps/batch=.../repeat=.../sample=...` NVTX 범위만 선택한다. 범위 밖에는 키 생성·워밍업·검증이 있다. CUDA API malloc/free, memcpy, streamSynchronize, GPU kernel 레인과 커널 사이 공백을 확인한다. CUDA 레인이 없거나 수집 오류가 난 보고서는 GPU 타이밍 근거로 사용하지 않는다. 필요하면 관심 배치를 바꿔 수집한다.

## 3. CPU·CUDA 구간별 별도 계측

원본 소스와 production 라이브러리를 변경하지 않고 별도 라이브러리를 생성한다. 분석 빌더는 **Linux/WSL2 + CMake Unix Makefiles + 단일 CUDA 아키텍처** 빌드를 대상으로 한다. Ninja·Windows 빌드에는 이 빌더를 사용하지 않는다. 아키텍처와 기존 빌드가 다르면 중단한다. RTX 3090은 86, RTX 4080은 89다. 기존 빌드가 조건에 맞지 않으면 다음처럼 별도 Release 빌드를 준비한다(4080은 86을 89로 변경).

```bash
cmake -S PQHybrid -B PQHybrid/build-analysis-base -G 'Unix Makefiles' \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_CUDA_ARCHITECTURES=86
cmake --build PQHybrid/build-analysis-base -j
python3 PQHybrid/scripts/build_kyber_experiment_analysis.py \
  --build PQHybrid/build-analysis-base --arch 86 \
  --output PQHybrid/results/rtx3090/instrumented_build
python3 PQHybrid/scripts/run_kyber_encaps_experiment.py \
  --library PQHybrid/results/rtx3090/instrumented_build/libpqcuda_analysis.so \
  --settings PQHybrid/results/rtx3090/performance/settings.json \
  --label rtx3090 --output PQHybrid/results/rtx3090/analysis --analysis
python3 PQHybrid/scripts/summarize_kyber_experiment.py \
  --analysis PQHybrid/results/rtx3090/analysis
```

분석도 동일한 8개 배치 / 워밍업 3 / 측정 10 / 전체 5회를 사용한다. `analysis_raw.json`, `breakdown.csv`, `kernels.csv`를 생성한다. CPU 전처리(난수·해시·내부 버퍼 초기화), CPU 후처리(해시·KDF)는 host steady_clock; CUDA 메모리 관리는 malloc/free와 stream 생성·파괴의 host 시간; H2D/D2H와 커널별 합계는 같은 stream의 CUDA event로 측정한다. 이벤트 기록은 실행에 영향을 주므로 이 결과의 처리량은 대표 성능으로 사용하지 않는다.

`sync_host_ms`와 `copy_host_ms`는 별도 관찰값이다. GPU 작업·전송 시간과 중첩되므로 합산하지 않는다. residual은 전체에서 CPU 전후처리·메모리 관리·GPU 전송·커널을 뺀 잔여값이며 순수 동기화 시간이 아니다. 런치, host staging, 공백, 소멸자, 계측 영향이 섞이며 음수도 가능하다. 각 열의 중앙값 합계가 전체 중앙값과 일치할 필요는 없다. 커널 event 구간에는 호스트 enqueue 지연에 의한 공백이 포함될 수 있으므로 정확한 GPU 실행 시간은 Systems 레인과 대조한다.

## 4. 긴 커널만 Nsight Compute로 조사

Systems 또는 `kernels.csv`에서 누적 시간이 긴 커널의 실제 이름을 확인한 뒤 `KERNEL_NAME`을 치환한다. production 라이브러리를 사용한다.

```bash
ncu --kernel-name 'regex:KERNEL_NAME' --launch-count 10 --set full \
  -o PQHybrid/results/rtx3090/compute \
  python3 PQHybrid/scripts/run_kyber_encaps_experiment.py \
  --library PQHybrid/build-cuda126/libpqcuda.so \
  --settings PQHybrid/results/rtx3090/performance/settings.json \
  --label rtx3090 --output PQHybrid/results/rtx3090/compute_run \
  --batches 19680 --warmups 3 --samples 1 --repeats 1
```

이 명령은 이름이 일치하는 최초 10개 launch를 수집하므로 키 생성·워밍업의 일치 커널도 포함될 수 있다. API 대표 성능에는 사용하지 않는다. Systems에서 launch 순서를 확인해 필요하면 `--launch-skip`으로 목표 launch를 선택한다. 메모리 트래픽·정수 연산·레지스터·occupancy·launch 구성을 확인한다. 성능 카운터 접근 권한 오류가 나면 도구 오류를 해결한 뒤 다시 수집한다.

## 5. 두 결과의 수치 비교

```bash
python3 PQHybrid/scripts/summarize_kyber_experiment.py \
  --compare PQHybrid/results/rtx3090/performance PQHybrid/results/rtx4080/performance \
  --output PQHybrid/results/3090_vs_4080.csv
```

같은 배치의 두 GPU 시간·처리량·반복별 범위와 처리량 변화율만 출력한다. 최대 실측 설정은 각 GPU의 `best_measured.json`에 있다. 4.8%와 측정 변동의 관계는 원시 표본과 반복별 범위를 보고 판단한다. 스크립트는 원인이나 통계적 유의성에 관한 결론을 생성하지 않는다. 측정·분석·프로파일러는 동시에 실행하지 않는다.
