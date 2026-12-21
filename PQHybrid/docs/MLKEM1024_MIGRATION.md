# PQCUDA ML-KEM-1024 전환

## 실행 경로와 변경 범위

기준: [NIST FIPS 203 최종본](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)의
§3.3, §4.2.2, §5–§8, 부록 C. 통합 CMake의 실제 실행 경로를 변경했다.

- `PQHybrid/src/kyber_wrapper.cu`: 운영 KEM, 단일/배치 API, 커널 튜닝.
- `ML-KEM/Kyber1024/Kyber_GPU_Batched/{indcpa,poly,polyvec,ntt,reduce,cbd,symmetric-fips202}.cu`:
  `kyber_gpu` 내부 정적 타깃. 이름은 내부 빌드 호환성을 위해 유지한다.
- CPU 해시는 `common/fips202_cpu/fips202.c`, GPU 해시는
  `common/fips202_cuda/thread/fips202.cu`를 실제로 링크한다.
  알고리즘 디렉터리의 `fips202.h`는 공통 헤더를 전달하며, 같은 디렉터리의
  예전 `fips202.cu`는 통합 타깃에서 빌드하지 않는다.

사용자가 이미 변경한 파일의 변경 사항과 기존 실험 자료는 보존했다.
별도의 standalone Kyber 실험 프로그램, 과거 KAT 및 결과 파일은 이번 ML-KEM
검증 대상이 아니다. 과거 실험 스크립트가 구 Kyber API를 사용한다면 새 라이브러리와
호환되지 않는다. 현재 통합 라이브러리는 구 Kyber 알고리즘을 제공하지 않는다.

## 알고리즘

1. 운영 API는 항목별 32바이트 `d`, `z`를 생성한다. GPU `keypair_seed_n`은
   별도의 33바이트 `d || byte(k)` 입력과 64바이트 출력 배열을 사용한다.
   `k=4`이며 출력의 앞/뒤 32바이트를 각각 배치별 rho/sigma 배열에 기록한다.
   dk는 `dk_PKE || ek || H(ek) || z`이다.
2. `rej_uniform`은 3바이트에서 12비트 후보 두 개를 순서대로 추출하고
   3329 미만인 후보만 채택한다. 최초 SHAKE128 출력은 3블록(504바이트)이다.
   168바이트 rate가 3의 배수여서 추가 블록 사이에 후보 조각을 보관할 필요는 없다.
   추가 squeeze의 기존 잘못된 poly 포인터 연산을 제거하고 계수 offset을 전달한다.
   A[i][j]의 입력은 `rho || j || i`, 전치 생성은 `rho || i || j`를 유지한다.
3. 캡슐화는 난수 m을 그대로 사용한다. `G(m || H(ek))`의 앞 절반 K를 보관하여
   반환하고 뒤 절반 r로 CPA 암호화한다. `H(c)`와 후속 KDF를 제거했다.
4. 디캡슐화는 복호화/재암호화 후 모든 암호문 바이트를 비교한다.
   `J(z || c)`를 항상 계산하고 마스크로 K' 또는 대체 키를 선택한다.
   재암호화 불일치는 성공과 같은 반환 코드 0을 사용한다.
5. 기존 NTT, 역 NTT, 다항식 연산, 압축/직렬화는 재사용하며 최종 ACVP의
   ek/dk/c/K 바이트 일치로 검사한다.

## 공개 API 호환성

소스/ABI 호환성을 변경했다. 구 `pqcuda_kyber1024_*` 심볼을 ML-KEM으로
조용히 바꾸지 않고 제거했다. ML-DSA와 이름이 겹치는 함수에는 `kem_`을 붙인다. 크기 상수는
`PQCUDA_MLKEM1024_*`이다. 알고리즘 식별자는 `ML-KEM-1024-FIPS203`이며
구 알고리즘 식별 문자열 `Kyber1024-round2`와 구별된다.

암호 API의 각 포인터 바로 뒤에 실제 총 바이트 길이를 전달한다.
배치 API는 마지막에 항목 수를 전달한다. 버퍼들은 서로 겹치지 않아야 하며,
오류 발생 시 출력 버퍼의 내용은 사용할 수 없다.

```c
kem_keypair(ek, 1568, dk, 3168);
encapsulate(c, 1568, k, 32, ek, 1568);
decapsulate(k, 32, c, 1568, dk, 3168);

kem_keypair_batch(ek, n*1568, dk, n*3168, n);
encapsulate_batch(c, n*1568, k, n*32, ek, n*1568, n);
decapsulate_batch(k, n*32, c, n*1568, dk, n*3168, n);
```

크기는 정확히 일치해야 한다. 최대 배치 32768개를 먼저 확인하므로 길이 곱셈은
오버플로하지 않는다. 모든 배치 항목의 ek 12비트 계수 범위 또는 dk 저장 해시를
GPU 실행 전에 검사한다. 반환값은 성공 0, 실행 실패 -1, 입력 검사 실패 -2,
난수 생성 실패 -3이다. 암묵적 거부는 입력 검사 실패와 구별되며 성공 0이다.

고정 d/z/m 경로는 `PQCUDA_MLKEM_TESTING`으로 별도 컴파일한 테스트 실행파일에만
존재한다. 운영 shared/static 라이브러리에는 해당 테스트 심볼을 넣지 않는다.

CLI/벤치마크도 새 API를 사용한다. 출력 파일은 `mlkem1024_*.hex`, 저장 프로파일은
`pqcuda_mlkem_fips203_1024_op*.profile`이다. 기존 Kyber 프로파일은 자동 재사용하지 않는다.
`measure_kyber.py`, `measure_kyber_key_exchange.py`는 파일명은 유지하고 새 API와
`mlkem1024_*` 결과 파일로 갱신했다. `plot_kyber.py`도 새 결과 파일을 읽는다.

## 중간값과 오류 처리

- CPU의 d/z/m, 복호화 메시지, coins, 중간 키와 해시 입력/출력을 scope 종료 시
  volatile 쓰기로 지운다. CPU one-shot SHA3/SHAKE 상태도 지운다.
- GPU context가 모든 할당을 즉시 소유하여 부분 할당 실패에서도 해제한다.
  스트림 완료 후 버퍼들을 0으로 덮고 동기화한 뒤 해제한다.
- GPU seed 확장, PRF 입력 복사, noise 바이트, 공통 one-shot SHA3/SHAKE의
  상태/출력 임시 버퍼 및 absorb 임시 버퍼를 지운다.
- CPA 경로의 CUDA 복사, 즉시 커널 launch 오류, 비동기 완료 오류와 정상 경로의
  삭제/해제 오류를 검사한다. 여러 커널 중 최초 즉시 launch 오류를 보존한다.
- CLI의 비밀키/공유 비밀과 hex 입력 임시 메모리도 해제 전에 지운다.

이는 소프트웨어가 소유하는 메모리의 삭제 조치다. GPU 레지스터/캐시나 컴파일러가
만든 모든 복제본의 삭제를 증명한 것은 아니며, CUDA context가 고장 난 경우의
삭제 성공 역시 보장할 수 없다. 마스크 선택을 사용하지만 기계어/하드웨어 수준의
전체 부채널 안전성 인증이나 타이밍 증명은 수행하지 않았다.

## 난수 검증 상태

기존 운영 RNG를 유지한다: Linux `getrandom(..., 0)` / Windows
`BCryptGenRandom(..., BCRYPT_USE_SYSTEM_PREFERRED_RNG)`.
부분 반환과 Linux EINTR을 처리하며 실패하면 암호 API가 -3을 반환한다.
실제로 실행한 Linux 운영 경로와 별도의 난수 실패 테스트를 확인했다.

OS 난수 API 사용만으로 FIPS 203 §3.3의 승인된 RBG 및 ML-KEM-1024에 필요한
보안 강도를 입증할 수 없다. 이 시스템의 RBG/entropy source에 대한 NIST 검증 자료가
제공되지 않았으므로 §3.3 적합성과 FIPS/CMVP 인증은 **확인되지 않았다**.
이 변경이나 ACVP 예제 벡터의 일치는 NIST 알고리즘/모듈 인증을 의미하지 않는다.

## ACVP 벡터와 재현

출처는 NIST의 다음 두 `internalProjection.json`이다.

- https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-keyGen-FIPS203
- https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203

`tests/acvp/mlkem1024.txt`에 해당 파일의 ML-KEM-1024 사례 80개 전체를 추출했고,
헤더에 원본 SHA-256을 기록했다. 원본의 d/z/m/ek/dk/c/k 바이트는 변환하지 않는다.
`master`가 변경되더라도 커밋된 fixture는 고정된다.

```sh
python3 PQHybrid/scripts/import_mlkem_acvp.py keygen.json encapdecap.json output.txt
cmake -S PQHybrid -B PQHybrid/build-mlkem-cuda126 \
  -DCMAKE_CUDA_COMPILER=/usr/local/cuda-12.6/bin/nvcc \
  -DCMAKE_CUDA_ARCHITECTURES=61 -DBUILD_TESTING=ON
cmake --build PQHybrid/build-mlkem-cuda126 -j 4
ctest --test-dir PQHybrid/build-mlkem-cuda126 --output-on-failure
/usr/local/cuda-12.6/bin/compute-sanitizer --tool memcheck --error-exitcode 99 \
  PQHybrid/build-mlkem-cuda126/pqcuda_mlkem_acvp_test PQHybrid/tests/acvp/mlkem1024.txt
```

이 환경에서는 CUDA 12.6, GCC 13.3, RTX 2080 Ti를 사용했다. 기본 CUDA 13.3은
compute_61을 지원하지 않아서 CUDA 12.6으로 빌드했다. 다른 장비에서는 지원하는
architecture를 선택해야 한다. GPU가 없는 환경의 ACVP/CUDA 테스트는 77로 skip한다.

검증 내역과 한계는 아래에 기록한다.

### 실제 통과한 검증

- shared/static 라이브러리와 CLI 전체 CMake 빌드.
- CTest 10/10 통과 (최종 전체 실행 11.71초).
- ACVP: 키 생성 25개 ek/dk, 캡슐화 25개 c/K,
  디캡슐화 10개 K(정상 5개, 암묵적 거부 5개)를 바이트 단위로 비교.
- 같은 ACVP 입력의 단일 실행과 서로 다른 입력을 묶은 배치 2/25/33의 일치.
  마지막 불완전 CUDA block과 반복 입력도 포함한다.
- ACVP ek 범위 검사 10개, dk 해시 검사 10개 및 배치 마지막 항목의 손상 검사.
  잘못된 길이/배치 수/난수 실패는 GPU 작업 전에 오류로 반환한다.
- 기본 커널 설정, 32-thread 프로파일, 배치 33 튜닝 프로파일에서 공식 결과 확인.
- shared/static CLI의 운영 OS 난수 기반 키 생성/캡슐화/디캡슐화 배치 1/3,
  공식 정상·거부 디캡슐화 입력의 파일 로딩/출력 일치.
- 기존 Dilithium 2/3/5 왕복, CPU/GPU FIPS202, benchmark policy/platform 회귀 검사.
- 최종 ACVP 실행을 CUDA Compute Sanitizer memcheck로 검사: exit 0,
  `ERROR SUMMARY: 0 errors` (키 검사·단일·배치·튜닝 포함).
- 운영 shared 라이브러리의 심볼 검사: 구 `pqcuda_kyber1024_*` 및
  고정 난수 테스트 엔트리 심볼이 없음.
- `measure_kyber_key_exchange.py`의 배치 1/33 실행: 커널별 튜닝,
  준비/워밍업/10회 전체 키 교환 측정 및 공유 비밀 일치 검사 통과.
  이번 smoke 실행의 CSV는 `/tmp/pqcuda_mlkem1024_key_exchange.csv`에 있다.
- `git diff --check` 및 갱신한 Python 스크립트 문법 검사.

### 수행하지 않은 검증

Windows/MSVC 빌드 및 BCrypt 실행, 다른 GPU/드라이버 조합, 전체 성능 배치 sweep,
최대 배치 32768에 대한 ACVP 실행, 기계어 수준 부채널 평가, RBG/entropy source의
NIST 인증은 수행하지 않았다. GPU가 없어 생략된 검증은 없다.
