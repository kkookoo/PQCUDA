# PQCUDA의 Dilithium v3.1에서 ML-DSA로의 전환

## HashML-DSA 추가 검증 (2026-12-17)

RTX 2080 Ti, CUDA 13.3, SM 75, Release, OpenSSL 3.0.13에서 아래 고정 커밋의 ACVP 615건을 모두 통과했다. 세트마다 KeyGen 25건, SigGen 120건, SigVer 60건이다. 이 중 HashML-DSA는 세트마다 결정적 서명 15건, hedged 서명 15건, 검증 15건이다. 제외한 벡터는 없다. 세 세트 모두 `mldsa_edges`도 통과했다.

PQHybrid 빌드에는 OpenSSL Crypto 1.1.1 이상과 개발 헤더가 필요하다. 단건 API `hash_sign`과 `hash_verify`는 원문을 받아 CPU에서 `01 || len(ctx) || ctx || DER(OID) || PH(M)`을 구성한 뒤 CUDA의 formatted 입력 경로를 사용한다. 컨텍스트는 최대 255바이트다. 해시 이름은 다음 문자열을 정확히 사용한다.

- SHA2-224, SHA2-256, SHA2-384, SHA2-512, SHA2-512/224, SHA2-512/256
- SHA3-224, SHA3-256, SHA3-384, SHA3-512
- SHAKE-128 (32바이트), SHAKE-256 (64바이트)

아래 빌드 및 다운로드 후 `ctest --test-dir build-ml -R 'mldsa_(edges|acvp)' -V`로 재검증한다.

## 초기 Pure ML-DSA 전환 기록

2026-12-16 Linux에서 RTX 2080 Ti와 CUDA 13.3, SM 75, Release 빌드를 사용했다. 세 파라미터 세트에서 NIST 공식 벡터 480건과 일치했다. HashML-DSA 135건은 이번 구현 범위에서 제외했다. 이 결과는 해당 벡터와의 상호운용성에 대한 근거이며 모듈 인증이나 부채널 안전성을 보장하지 않는다.

## 1. 변경 배경과 규격

[CRYSTALS-Dilithium v3.1](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf)과 [FIPS 204 최종본](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)의 제3.6절, 제4–7절, 부록 C·D를 대조했다.

* **D.1**에서 바뀐 64바이트 ρ′와 μ, 당시 32바이트였던 tr은 기존 구현에 반영되어 있었다. CRHBYTES를 64로 유지했다.
* **D.2**에 따라 공개키 해시와 상위 보안 수준의 챌린지 길이를 늘렸다. 서명마다 K와 μ에 새로운 난수를 결합하는 hedged 방식을 기본값으로 채택했다.
* **D.3**은 같은 시드를 다른 파라미터 세트에서 사용할 때 입력을 구분하고 순수 메시지와 사전 해시 메시지를 구분한다. 챌린지의 전체 비트, SHAKE 출력의 시작점, 비정상 Hint 거부도 최종 본문에 맞췄다.

| 기존 모드 | 공개 모드 | k, ℓ | 공개키 | 비밀키 전 → 후 | 서명 전 → 후 | c̃ |
|---|---|---|---:|---:|---:|---:|
| Dilithium-2 | ML-DSA-44 | 4, 4 | 1312 | 2528 → 2560 | 2420 → 2420 | 32 |
| Dilithium-3 | ML-DSA-65 | 6, 5 | 1952 | 4000 → 4032 | 3293 → 3309 | 48 |
| Dilithium-5 | ML-DSA-87 | 8, 7 | 2592 | 4864 → 4896 | 4595 → 4627 | 64 |

길이는 바이트 단위다. 제4절 표 1의 q, n, d, η, τ, β, γ₁, γ₂, ω 및 기존 패킹 폭을 유지했다. 표 2의 길이는 비밀키 헤더를 128바이트로, 서명 헤더를 8k바이트로 계산하면 얻어진다. **기존 키를 다시 생성해야 한다.** 공개키와 44 서명은 길이만으로 버전을 식별할 수 없으므로 기존 파일명과 API 이름을 분리했다.

## 2. 파일과 함수별 변경

아래 코드는 입력과 오프셋을 중심으로 축약했다. 첫 표의 기준 경로는 `ML-DSA/cuDilithium`이다.

| 파일과 함수 | 기존 핵심 코드 | 변경 후 | FIPS 204 |
|---|---|---|---|
| `include/params.h` | `3 * SEEDBYTES`, `SEEDBYTES + L * Z + H` | `2 * SEEDBYTES + TRBYTES`, `CTILDEBYTES + L * Z + H` | 제4절 표 1·2, 알고리즘 24·26 |
| `include/keypair.cuh`, `src/keypair.cu`의 `gpu_keypair` | `SHAKE128(counter)`, `H(ξ,128)` | `H(ξ ∥ byte(k) ∥ byte(ℓ),128)`을 32·64·32로 분리하고 `H(pk,64)`를 워프당 두 번 저장 | 제5·6절 알고리즘 1·6, 22·24 |
| `include/api.cuh`, `include/mldsa_input.h`, `src/api.cu`의 `crypto_sign_keypair`, `upload_random` | `rand_index` | OS 난수 32바이트씩을 비밀키 첫 영역에 임시 적재한 뒤 ρ로 덮어씀 | 제3.6절, 1·6 |
| `src/api.cu`의 `upload_messages`, `crypto_sign_signature` | `H(tr ∥ M)`, `H(K ∥ μ)` | `M′ = 00 ∥ byte(len(ctx)) ∥ ctx ∥ M`, `μ = H(tr ∥ M′,64)`, `ρ″ = H(K ∥ rnd ∥ μ,64)` | 2·7·25 |
| `src/sign.cu`의 `compute_cp_kernel`, `compute_cp_opt_kernel` | `seed[lane]` | `for (i=lane; i<CTILDEBYTES; i+=32)`로 저장 후 전체를 `sample_ball`에 입력 | 7·26·28·29 |
| `include/sampling.cuh`, `src/keypair.cu`, `src/sign.cu`의 `polyvec_matrix_expand_kernel` 및 `_opt_kernel`, `src/verify.cu` | 고정 블록 출력 후 남은 계수 또는 바이트 부족 가능 | `sample_poly<true/false>`, `sample_ball`이 같은 상태에서 `squeezeblocks(state,buf,1)` 반복 | 29–33, 부록 C |
| `include/verify.cuh`, `src/verify.cu`의 `gpu_verify`, `src/api.cu`의 `crypto_sign_verify` | `fail_mask ^= ballot(...)`, 32바이트 비교 | 레인별 오류 OR 후 `__any_sync`, `z = sig + CTILDEBYTES`, 전체 c̃ 차이 누적 | 3·8·21·23·27·29 |
| `src/CMakeLists.txt`, `benches/bench_dilithium.cu` | 타깃별 SHAKE 연결, `SEEDBYTES + MLEN` | 공통 RNG 연결, `TRBYTES + 2 + MLEN` 및 rnd 공간 반영 | 1–3, 7 |
| `tests/CMakeLists.txt`, `tests/test_vectors.cu` | 구버전 출력 파일의 고정 SHA-256 비교 | 난수 기반 10,000건 왕복 검사, 실패 시 비정상 종료. 기존 tvecs 파일은 과거 기록으로 유지 | 1–3 |

두 번째 표의 기준 경로는 `PQHybrid`이다.

| 파일과 함수 | 이전 → 이후 |
|---|---|
| `include/pqcuda.h`, `src/dilithium_dispatch.cpp` | `pqcuda_dilithium_*` → `keypair`, `sign`, `verify`, 2·3·5 → 44·65·87. `sign_internal` 및 `verify_internal`로 전처리 경로를 구분 |
| `src/dilithium_wrapper.cu` | 중복 단일 실행 코드 → 배치 함수 재사용. `TRBYTES + options.prefix() + message_length`로 할당하고 튜닝용 비밀키 삭제 |
| `src/main.c`의 `run_dilithium`, `run_dilithium_benchmark`, `profile_path` | `cudilithium2_*` → `mldsa44_*` 등. 프로필은 `pqcuda_mldsa_fips204_44_op1.profile` 등으로 변경 |
| `src/benchmark_gpu.h`, `src/benchmark_gpu.cu`, `scripts/measure_dilithium_library.py` | 측정 함수 이름 변경. Python의 고정 키 길이를 라이브러리 질의로 대체 |
| `CMakeLists.txt` | 모드별 심볼 분리에 SHAKE 커널 두 개 추가. 정적 테스트 드라이버 및 CTest 등록 |
| `tests/common_crypto_roundtrip_test.cpp`, `tests/dilithium_launch_test.cpp` | 새 공개 모드와 API로 왕복·실행 설정 검사 |
| `tests/mldsa_driver.cpp`, `tests/mldsa_acvp.py`, `tests/mldsa_cli_test.py` | 고정 난수 테스트, 공식 JSON 비교, 두 CLI의 임시 파일 왕복 검사 추가 |

현재 트리에 `src/hybrid.cu`는 없다. 통합 지점은 dispatch와 wrapper이다. ML-KEM과 공통 소스는 수정하지 않았다.

## 3. GPU 실행과 메모리

* `sk = ρ ∥ K ∥ tr ∥ s1 ∥ s2 ∥ t0`에서 s1 시작점은 96에서 128로 이동한다. `sig = c̃ ∥ z ∥ h`에서 z 시작점은 각각 32·48·64다. 서명 재시도의 임시 풀에도 같은 레이아웃을 적용했다.
* `cudaMallocPitch`의 행별 바이트 영역은 256바이트 단위로 정렬한다. tr과 M′는 연속이고 K·rnd·μ는 128바이트 연속이다. μ 다음에 w1 인코딩을 둔다. 풀 폭과 입력 길이를 확인하고 행 단위 복사 후 같은 스트림에서 풀을 지운다. 호스트의 난수 임시 배열도 삭제한다. 호출자가 소유한 비밀키의 삭제는 호출자 책임이다.
* 공통 `getrandom` 또는 `BCryptGenRandom`이 실패하면 오류를 반환한다. 고정 ξ·rnd는 정적 테스트 실행 파일에서만 RNG 심볼을 대체해 제공한다. 공개 API에는 시드 주입 인자가 없다.
* NTT·INTT·Montgomery 연산과 행렬 곱, 기존 1워프·4워프 실행 경로를 유지했다. `compute_y_kernel`과 `compute_y_opt_kernel`은 `ℓ × nonce + l`을 저위 바이트부터 인코딩하고 SHAKE256 출력의 첫 576/640/640바이트를 사용한다. 알고리즘 34의 출력 시작점은 이미 맞았다.
* 재시도 큐는 후보를 nonce 순으로 배치하고 요청별 첫 성공만 복사한다. 16비트 nonce가 순환하기 전에 오류를 반환한다. 기본 큐 2,048개에서도 부록 C의 최소 814회보다 충분히 많은 후보를 처리할 수 있다. 세 XOF 샘플러에는 고정 출력 상한을 두지 않았다.
* Hint의 누적 개수, 상한, 엄격한 오름차순 및 미사용 영역 검사와 z의 norm 검사를 유지했다. 여러 오류가 XOR로 사라지거나 부분 워프의 검사 결과가 누락되는 문제를 수정했다.

## 4. 공개 인터페이스와 재현

`keypair`, `sign`, `verify` 및 각 `_batch` 함수가 기본 진입점이다. 기본 Context는 비어 있으며 항상 `00 00`을 붙인다. `sign_ctx`와 `sign_batch_ctx`의 마지막 인자 세 개는 `ctx, ctx_len, deterministic`이다. 0은 hedged, 1은 32바이트 0을 rnd로 사용하는 결정적 서명이다. `verify_ctx`와 `verify_batch_ctx`는 `ctx, ctx_len`을 받는다. 배치 전체에 같은 Context를 사용하며 메시지는 항목별 같은 길이다. 키 버퍼와 서명 출력 용량은 전체 크기이고 검증의 서명 길이는 한 항목 크기다. 배치 검증은 전부 유효할 때 0을 반환한다.

저장소 루트에서 다음을 실행한다. GPU에 맞춰 아키텍처를 바꿀 수 있다. 최초 다운로드에는 인터넷 연결이 필요하다.

```sh
cmake -S PQHybrid -B build-ml -DCMAKE_CUDA_ARCHITECTURES=75 -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build-ml --parallel 6
python3 PQHybrid/tests/mldsa_acvp.py ./build-ml/pqcuda_mldsa_driver ./build-ml/acvp --download
cmake -S PQHybrid -B build-ml -DMLDSA_ACVP_DIR="$PWD/build-ml/acvp"
ctest --test-dir build-ml --output-on-failure
compute-sanitizer --tool memcheck --error-exitcode 1 ./build-ml/pqcuda_common_crypto_roundtrip_test
./build-ml/pqcuda_test
python3 PQHybrid/scripts/measure_dilithium_library.py --library ./build-ml/libpqcuda.so --batch 5
cmake -S ML-DSA/cuDilithium -B build-cu -DCMAKE_CUDA_ARCHITECTURES=75 -DCMAKE_BUILD_TYPE=Release
cmake --build build-cu --parallel 6
ctest --test-dir build-cu --output-on-failure
```

CLI에서 1 → 2 → 44/65/87 → 1/2/3 순으로 키 생성·서명·검증을 선택한다. 키와 서명은 `@mldsa44_private_key.hex`처럼 파일로 입력할 수 있다. CLI는 평문 비밀키를 현재 디렉터리에 저장하므로 접근을 제한해야 한다. 공식 KAT는 위 Python 드라이버 또는 CTest에서 실행한다. `MLDSA_ACVP_DIR`을 비워 두면 공식 JSON 검사는 등록되지 않는다.

## 5. 초기 Pure ML-DSA 검증 결과 (2026-12-16)

[NIST ACVP-Server 고정 커밋 c719d09](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)의 `ML-DSA-{keyGen,sigGen,sigVer}-FIPS204`에서 `prompt.json`과 `expectedResults.json`을 받아 `(tgId,tcId)`로 연결했다. 공개키·비밀키와 서명은 전체 바이트를 비교하고 검증은 `testPassed`를 비교했다.

| Algorithm | Operation | Total | Pass | Fail | Skipped |
|---|---|---:|---:|---:|---:|
| ML-DSA-44 | KeyGen | 25 | 25 | 0 | 0 |
| ML-DSA-44 | Sign | 120 | 90 | 0 | 30 |
| ML-DSA-44 | Verify | 60 | 45 | 0 | 15 |
| ML-DSA-65 | KeyGen | 25 | 25 | 0 | 0 |
| ML-DSA-65 | Sign | 120 | 90 | 0 | 30 |
| ML-DSA-65 | Verify | 60 | 45 | 0 | 15 |
| ML-DSA-87 | KeyGen | 25 | 25 | 0 | 0 |
| ML-DSA-87 | Sign | 120 | 90 | 0 | 30 |
| ML-DSA-87 | Verify | 60 | 45 | 0 | 15 |
| 합계 | | 615 | 480 | 0 | 135 |

세트별 서명 90건은 결정적 45건과 hedged 45건이다. 각각 외부 Pure, 내부 M′, 내부 μ가 15건씩이다. 세트별 검증 45건은 유효 9건과 무효 36건이다. 내부 입력은 접두어를 다시 붙이지 않으며 μ는 재해시하지 않는다. `preHash=preHash`인 HashML-DSA는 별도 도메인과 해시 식별자 처리가 필요해 세트별 서명 2개 그룹과 검증 1개 그룹을 제외했다.

* 통합 CTest 16/16과 단독 CTest 3/3이 통과했다. 단독 테스트는 세트별 10,000건이다. 정적·공유 CLI에서 각 세트의 키 생성·서명·검증을 배치 3으로 실행했다.
* 빈 메시지, Context 0·255·256바이트, 잘못된 키·서명 길이, 메시지와 c̃ 끝 바이트 변조, 잘못된 Hint, RNG 실패를 검사했다. 동일한 ξ·rnd로 배치 1·3·5·2,049에서 두 커널 구성의 결과가 단일 결과와 일치했다.
* ML-KEM-1024 회귀 검사에서 공식 KeyGen 25건, Encaps 25건, Decaps 10건과 배치 2·25·33, 별도 JSON·키 검사 및 두 CLI가 통과했다.
* Compute Sanitizer 첫 검사에서 SHAKE 템플릿 커널 중복 등록을 발견했다. 모드별 심볼 분리 후 공통 왕복 테스트의 memcheck 오류는 0건이었다.
* ML-DSA-44 KeyGen 자동 탐색에서 후보 25개를 측정하고 프로필 저장·재적용을 확인했다. 준비 3회, 측정 10회, 최고 처리량의 95% 이상 중 배치 전체 완료 시간 중앙값이 최소인 후보를 선택하는 정책을 유지했다. 이 실행은 메모리 정리 위치를 최종 조정하기 전의 기능 확인용이다.

최종 빌드에서 측정 스크립트로 세 세트의 서명 커널을 튜닝하고 각 연산을 실행했다. 다음 수치는 배치 5, 메시지 32바이트, 준비 3회와 측정 10회의 동기식 API 전체 지연 시간 중앙값이다. 소규모 실행으로 기능을 확인한 결과이며 최대 처리량 측정에는 별도 탐색이 필요하다.

| 세트 | KeyGen (ms) | Sign (ms) | Verify (ms) |
|---|---:|---:|---:|
| ML-DSA-44 | 7.886 | 13.855 | 7.283 |
| ML-DSA-65 | 13.075 | 20.563 | 12.771 |
| ML-DSA-87 | 22.369 | 32.158 | 22.289 |

## 6. 한계

Windows 빌드 및 실행, 다른 GPU의 성능, 모든 배치 후보의 서명·검증 자동 탐색, GPU 레지스터·캐시의 물리적 삭제, 부채널 내성, 난수원의 인증 상태와 FIPS 모듈 인증은 검증하지 않았다. 메모리 검사는 공통 왕복 경로만 대상으로 했다. 연구 발표에서 성능 차이를 주장하려면 같은 GPU·툴킷·메시지·배치로 구버전과 최종 빌드를 반복 측정해야 한다.
