# 빌드·부팅 자동 검증

main에 합치기 전에 이 한 명령을 돌립니다. CI(`.github/workflows/verify.yml`)도 같은 명령을 씁니다.

```sh
git fetch origin main
python3 tools/verify/verify.py               # 빠른 검증: 덮어쓰기 검사, 빌드, 멀티코어 부팅, UEFI 디스크 부팅
python3 tools/verify/verify.py --tier full   # + 게스트 자체 시험과 T_*.EXE 전체 (CI 기준)
python3 tools/verify/verify.py --repeat 100  # + 4코어 100회 반복 부팅
python3 tools/verify/verify.py --repro       # + 두 번 빌드해 이미지 해시 비교
```

결과는 `build/verify/`의 `report.json`, `summary.md`, 부팅별 직렬 로그에 남습니다.
종료 코드는 0 통과, 1 실패, 2 도구 없음입니다. QEMU TCG 결과이므로 증거 등급은 `GUEST_RUN`까지이며 실기기 증거가 아닙니다.

## 필요한 것 (Ubuntu 24.04)

```sh
sudo apt-get install gcc gcc-multilib clang libclang-rt-18-dev lld llvm mingw-w64 nasm make binutils flex bison \
  openssl python3 python3-pil python3-pefile qemu-system-x86 ovmf mtools dosfstools xorriso
```

첫 Win64 빌드는 고정된 업스트림 소스를 내려받으므로 네트워크가 필요합니다.

## 병렬 작업 규칙

1. 자기 브랜치에서 작업하고, 올리기 전에 `git fetch origin main && git merge origin/main`을 합니다.
2. 파일을 통째로 복사해 덮어쓰지 않습니다. `overwrite_guard.py`가 최근 40개 커밋의 작업이 사라지면 실패시킵니다.
3. 일부러 되돌릴 때는 커밋 메시지에 한 줄을 넣습니다: `Reverts-Intentionally: <경로 또는 커밋>`
4. `known_failures.txt`는 이미 알려진 실패 목록입니다. 결과에는 `KNOWN`으로 계속 표시되고, 목록에 없는 실패가 생기면 검증이 실패합니다.
   `intermittent`로 적힌 부팅 구성은 최대 3번 시도하고 3번 모두 실패할 때만 막습니다. 100회 반복(`--repeat`, 매일 CI)은 재시도 없이 셉니다.
   고친 항목은 `FIXED`로 표시되니 목록에서 지웁니다. 새 실패를 통과시키려고 항목을 추가하지 않습니다.
