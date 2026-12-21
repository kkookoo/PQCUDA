# PQCUDA

NVIDIA GPU에서 양자내성암호 연산을 병렬로 처리하는 CUDA 라이브러리입니다.
C API로 여러 요청을 한 번에 처리하고, 대화형 벤치마크로 배치 크기에 따른 처리량을 비교할 수 있습니다.

## 지원 알고리즘

| 알고리즘 | 주요 기능 |
| --- | --- |
| [ML-KEM-1024](PQHybrid/docs/MLKEM1024_MIGRATION.md) | 키 쌍 생성, 캡슐화 및 역캡슐화 |
| [ML-DSA-44/65/87](PQHybrid/docs/MLDSA_MIGRATION.md) | 키 쌍 생성, 전자서명 및 검증 |

## Linux 빌드 및 실행

NVIDIA 드라이버와 CUDA Toolkit, CMake 3.20 이상, C11 및 C++17 컴파일러,
OpenMP, OpenSSL 1.1.1 이상의 개발 패키지가 필요합니다.

저장소 루트에서 다음 명령을 실행하세요.

```bash
cmake -S PQHybrid -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
./build/pqcuda_test
```

- **1. Run algorithm**을 선택하면 ML-KEM 또는 ML-DSA 연산을 실행할 수 있습니다.
- **2. Benchmark**를 선택하면 연산별 처리량을 측정할 수 있습니다.

Windows 빌드와 공유·정적 라이브러리 설치 방법은 [빌드 및 연동 가이드](PQHybrid/README.md)를 참고하세요.

## 테스트

빌드 후 저장소 루트에서 CTest로 구현을 검증합니다.
CMake 구성 전에 Python 3를 설치하면 CLI 및 JSON 테스트도 추가됩니다.

```bash
ctest --test-dir build --output-on-failure
```

## 프로젝트 구조

| 경로 | 내용 |
| --- | --- |
| [PQHybrid](PQHybrid/) | [공개 C API](PQHybrid/include/pqcuda.h), 실행 프로그램, 테스트 |
| [ML-KEM](ML-KEM/) | ML-KEM-1024 배치 연산용 CUDA 코드 |
| [ML-DSA](ML-DSA/) | cuDilithium 기반 전자서명 및 검증 코드 |
| [common](common/) | 공통 해시 및 난수 모듈 |
| [PQHybrid/scripts](PQHybrid/scripts/) | 벤치마크 실행 및 분석 스크립트 |

[ML-KEM 성능 실험](PQHybrid/results/README.md) · [전자서명 처리량 비교](PQHybrid/results/dilithium_library_throughput.md)
