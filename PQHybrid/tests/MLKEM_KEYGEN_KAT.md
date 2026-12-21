# 다운로드한 NIST KeyGen JSON 검사

`mlkem_keygen_json_test.py`는 다운로드한 `v1.1.0.41` 원본 JSON을 읽고,
`pqcuda_mlkem_keygen_driver`를 통해 CUDA ML-KEM-1024 KeyGen을 실행한다.
기존 `mlkem1024.txt` fixture나 캡슐화/디캡슐화 벡터는 사용하지 않는다.

입력 디렉터리 기본값:

```text
PQHybrid/tests/acvp/v1.1.0.41/ML-KEM-keyGen-FIPS203/
```

사용하는 데이터:

- `prompt.json`: `d`, `z` 입력. `parameterSet=ML-KEM-1024` 그룹만 선택한다.
- `expectedResults.json`: 예상 `ek`, `dk`. 그룹의 `tgId`와 사례의 `tcId`로 연결한다.
- `internalProjection.json`: 입력/예상 결과가 앞의 두 파일과 일치하는지 검사한다.
- `registration.json`, `validation.json`: 내려받은 메타데이터이며 이번 실행 결과로
  사용하지 않는다. 특히 원본 `validation.json`의 `passed`를 현재 구현의 성공으로
  간주하지 않는다.

현재 구현은 ML-KEM-1024만 지원하므로 ML-KEM-512/768은 명시적으로 제외한다.

## 빌드

기존에 구성한 빌드 디렉터리가 있다면 다음과 같이 구성 갱신 후 빌드한다.

```sh
cmake -S PQHybrid -B PQHybrid/build-mlkem-cuda126 -DBUILD_TESTING=ON
cmake --build PQHybrid/build-mlkem-cuda126 --target pqcuda_mlkem_keygen_driver -j 4
```

새 빌드 디렉터리에서는 CUDA Toolkit과 architecture 설정도 필요하다.
이 환경에서 사용한 설정은 CUDA 12.6, `-DCMAKE_CUDA_ARCHITECTURES=61`이다.
다른 환경에서는 해당 GPU/Toolkit에 맞게 설정한다.

## 실행

저장소 루트에서:

```sh
python3 PQHybrid/tests/mlkem_keygen_json_test.py \
  --driver PQHybrid/build-mlkem-cuda126/pqcuda_mlkem_keygen_driver \
  --vectors PQHybrid/tests/acvp/v1.1.0.41/ML-KEM-keyGen-FIPS203 \
  --report PQHybrid/build-mlkem-cuda126/mlkem_keygen_v1.1.0.41_report.json
```

`--vectors`는 생략하면 위의 다운로드 디렉터리를 사용한다.
`--report`는 선택 사항이며, 성공 시 원본 3개 파일의 SHA-256과 사례별 결과를 저장한다.
보고서는 이번 실행이 성공한 경우에만 생성/갱신되므로 실행의 종료 코드도 확인한다.

CTest로 실행:

```sh
ctest --test-dir PQHybrid/build-mlkem-cuda126 \
  -R '^mlkem_keygen_json_v1_1_0_41$' --output-on-failure
```

## 검사 내용

1. ACVP algorithm/mode/revision/vsId 및 그룹/사례 ID 일치 여부.
2. d/z가 각각 정확히 32바이트인지, ek/dk가 각각 1568/3168바이트인지.
3. 고정 d/z를 사용해 25개 사례를 각각 단일 요청으로 실행.
4. 같은 입력들을 혼합 배치 2/25/33으로 실행. 배치 33에서는 25개 사례를 순환한다.
5. 각 결과의 ek와 dk 전체를 예상 바이트와 비교.
6. 결과 누락/재정렬/잘못된 길이를 거부.

총 결과 행은 25+2+25+33=85개이며, 각각 ek와 dk를 비교한다.
SHA-256은 원본 파일 식별용이다. 키의 실제 비교는 해시만 비교하는 방식이 아니라
1568/3168바이트 전체의 직접 비교다.

실패 예시:

```text
FAIL: single batch=1 item=0 tcId=51 ek mismatch at byte 0: expected ab, actual cd
```

바이트 위치는 0부터 시작한다. 이 예시는 표시 형식 설명이며 실제 실패 기록은 아니다.

테스트 드라이버는 `PQCUDA_MLKEM_TESTING`으로 컴파일된 내부 KeyGen 경로를 사용한다.
고정 난수를 운영 공개 API로 노출하거나, 운영 RNG를 변경하지 않는다.
JSON 파싱은 Python 표준 라이브러리로 처리하므로 별도의 C++ JSON 의존성이 없다.

종료 코드: 0=통과, 1=실패, 77=CUDA GPU가 없어 생략.
GPU가 없어서 생략된 경우에는 통과로 보고하지 않는다.

## 확인한 실행 결과

2026-11-13, RTX 2080 Ti / CUDA 12.6 환경:

```text
Loaded 25 ML-KEM-1024 KeyGen cases
Skipped unsupported parameter sets: ML-KEM-512, ML-KEM-768
PASS: 25 single KeyGen cases; mixed batches 2/25/33; 85 results,
      ek=1568 and dk=3168 bytes all match
```

비교기의 별도 검사에서도 정상 결과 수용, 첫 ek 바이트 손상 검출,
결과 행 누락 검출을 확인했다. 이는 공식 NIST 인증 절차를 수행했다는 의미는 아니다.
