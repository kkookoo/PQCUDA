# 다운로드한 NIST 캡슐화·디캡슐화 JSON 검사

`mlkem_encapdecap_json_test.py`는 다음 폴더의 `v1.1.0.41` JSON을 직접 읽는다.

```text
PQHybrid/tests/acvp/v1.1.0.41/ML-KEM-encapDecap-FIPS203/
```

`prompt.json`의 입력과 `expectedResults.json`의 예상 결과를 `tgId`/`tcId`로 연결하고,
`internalProjection.json`의 입력/결과와도 일치하는지 확인한다.
`registration.json`, `validation.json`은 내려받은 메타데이터이며 테스트의 예상 결과로
사용하지 않는다. 특히 원본 validation의 `passed`를 현재 구현의 성공으로 간주하지 않는다.
기존 `mlkem1024.txt` fixture는 사용하지 않는다.

현재 구현이 지원하는 ML-KEM-1024만 검사하고 ML-KEM-512/768은 명시적으로 제외한다.

## 빌드

저장소 루트에서 기존 빌드 설정을 갱신한 다음:

```sh
cmake -S PQHybrid -B PQHybrid/build-mlkem-cuda126 -DBUILD_TESTING=ON
cmake --build PQHybrid/build-mlkem-cuda126 --target pqcuda_mlkem_encapdecap_driver -j 4
```

새 빌드 디렉터리라면 GPU에 맞는 CUDA Toolkit과 architecture 설정도 필요하다.
이 환경에서 사용한 설정은 CUDA 12.6과 `CMAKE_CUDA_ARCHITECTURES=61`이다.

## 실행

어느 디렉터리에서 실행하든 사용할 수 있는 절대 경로 CTest 명령:

```sh
ctest --test-dir /home/junekoo/PQCUDA/PQHybrid/build-mlkem-cuda126 \
  -R '^mlkem_encapdecap_json_v1_1_0_41$' --output-on-failure -V
```

저장소 루트에서 JSON 결과 보고서까지 저장하려면:

```sh
python3 -B PQHybrid/tests/mlkem_encapdecap_json_test.py \
  --driver PQHybrid/build-mlkem-cuda126/pqcuda_mlkem_encapdecap_driver \
  --vectors PQHybrid/tests/acvp/v1.1.0.41/ML-KEM-encapDecap-FIPS203 \
  --report PQHybrid/build-mlkem-cuda126/mlkem_encapdecap_v1.1.0.41_report.json
```

`--vectors`를 생략하면 위 다운로드 디렉터리를 사용한다.
`--report`는 선택 사항이다. 성공한 실행의 원본 SHA-256과 사례별 결과를 기록한다.
실패 시 이전 보고서가 남아 있을 수 있으므로 반드시 이번 실행의 종료 코드도 확인한다.

## 검사 범위

고유 벡터 55개:

| 기능 | 사례 | 비교/확인 대상 |
| --- | ---: | --- |
| encapsulation | 25 | 원본 ek와 고정 m으로 c 1568바이트, K 32바이트 비교 |
| decapsulation | 10 | 원본 dk/c로 K 32바이트 비교, 정상 5개·암묵적 거부 5개 |
| encapsulationKeyCheck | 10 | 실제 공개 API의 성공 0 또는 입력 오류 -2 |
| decapsulationKeyCheck | 10 | 실제 공개 API의 성공 0 또는 입력 오류 -2 |

위 55개를 먼저 모두 단일 API로 실행한다.
그다음 서로 다른 고정 입력을 묶어 배치 API를 실행한다.

- 캡슐화: 배치 2/25/33. 33개는 25개 사례를 순환한다.
- 디캡슐화: 배치 2/10/18. 정상·암묵적 거부가 섞인 입력을 사용한다.
- 키 검사 20개는 각 입력을 개별 검사한다.

총 결과 행: 55 + (2+25+33) + (2+10+18) = 145개.
캡슐화 85개 결과, 디캡슐화 40개 결과, 키 검사 20개 결과다.

일치 여부는 키/암호문의 전체 바이트를 직접 비교한다. 해시만 비교하지 않는다.
불일치하면 함수, single/batch, 배치 수, 항목 번호, tcId, c/k 종류,
최초 불일치 바이트 위치(0부터 시작), 예상/실제 바이트를 출력한다.
누락·재정렬된 결과, 잘못된 길이, 잘못된 반환 코드도 실패 처리한다.

### 잘못된 길이의 키도 보정하지 않는다

이 태그의 ML-KEM-1024 encapsulationKeyCheck 거부 사례 5개는 원본 ek가
1984바이트다. 원본 reason은 `noisy linear system values too large`이지만,
실제 길이는 정상 1568바이트와 다르다. 테스트가 이를 잘라내거나 정상 길이로
바꾸면 다른 입력을 검사하게 되므로 원본 그대로 전달한다.
현재 API가 이 실제 길이를 -2로 거부하는지를 확인한다.
따라서 이 5개를 “정상 길이에서 계수 범위만 거부한 사례”라고 해석하지 않는다.
정상 길이의 계수 범위 거부는 기존 ML-KEM API 테스트의 별도 검사 대상이다.

키 검사에는 유효한 키의 성공 사례와 비밀키의 저장 H(ek)가 변조된 실패 사례도 있다.
암묵적 거부는 오류 -2와 다르며, 디캡슐화 반환은 0이고 예상 대체 K와 일치해야 한다.

## 실행 구조

Python JSON 파싱/예상 결과 검사
  -> 임시 파일에 원본 입력만 기록 (예상 결과는 드라이버에 전달하지 않음)
  -> 테스트 전용 C++ 드라이버
  -> 실제 encapsulate/decapsulate 및 배치 공개 API
  -> CUDA CPA 커널
  -> 실제 c/K와 반환 코드를 Python으로 전달
  -> 예상 결과와 직접 비교

고정 m은 이 테스트 실행파일에만 링크하는 RNG 대체 함수로 공급한다.
운영 OS RNG나 운영 라이브러리는 수정하지 않는다.
키 검사 실패 시 난수가 소비되지 않는지도 확인한다.
기존 KeyGen 테스트 파일의 JSON decode/indexed 보조 함수를 재사용하므로
`mlkem_keygen_json_test.py`는 같은 tests 디렉터리에 있어야 한다.
추가 C++ JSON 라이브러리는 필요하지 않다.

종료 코드: 0=통과, 1=실패, 77=GPU 없음으로 생략.
GPU가 없는 경우 통과로 보고하지 않는다.

## 비교기 자체의 확인

정상 가상 결과 145행의 수용과 아래 오류의 거부를 별도로 확인했다.

- 캡슐화 암호문 첫 바이트 손상
- 디캡슐화 공유 비밀 첫 바이트 손상
- 잘못된 키 검사 반환 코드
- 결과 행 누락
- expectedResults.json과 internalProjection.json의 불일치

이 테스트는 NIST 공개 벡터와 구현을 비교하는 검사이며 공식 NIST 인증 절차는 아니다.

## 실행 결과

2026-11-13, RTX 2080 Ti / CUDA 12.6:

```text
PASS: 55 unique cases; 145 checked results;
      ciphertexts, shared secrets and key-validation outcomes all match
```

CTest에서도 기존 KeyGen JSON 검사와 새 검사를 함께 실행하여 2/2 통과했다.
새 캡슐화·디캡슐화 CTest 실행 시간은 2.14초였다.
실행 보고서: `build-mlkem-cuda126/mlkem_encapdecap_v1.1.0.41_report.json`.
