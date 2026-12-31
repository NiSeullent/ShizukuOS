# ShizukuDOS 10.0 — GPU (그래픽 가속)

기준 시각 2026-12-31 (3D·ABI v2 절). 2D 표의 수치는 2026-09-29 측정. 대상: Kernel64 **standalone 프로파일**(QEMU `-kernel` 스텁으로 부팅, Supervisor 없음).
증거 종류는 BASELINE/STATUS와 같다: `SOURCE` · `BUILT` · `HOST_TESTED` · `GUEST_RUN` · `HARDWARE` · `USER_REPORTED`,
그리고 실행하지 못한 항목은 `BLOCKED`(이유와 필요한 환경을 적는다). 이 세션의 환경: KVM 없는 클라우드 컨테이너,
Ubuntu 24.04, **QEMU 8.2.2 TCG**(`1:8.2.2+ds-0ubuntu1.18`), libvirglrenderer1 1.0.0, Mesa 25.2.8(llvmpipe), GPU 없음,
`/dev/dri` 없음.

## 1. 결론

- 이 시스템에서 "실제 그래픽 가속"이 가능한 유일한 경로는 **반가상화 virtio-gpu**다. Kernel64에는 실제 GPU(Intel/AMD/NVIDIA)
  드라이버가 없다.
- **2D(virtio-gpu 2D)**: 구현·게스트 실행으로 검증됨(`GUEST_RUN`, TCG). 바탕 화면은 호스트 쪽 리소스이고, 게스트는 바뀐 사각형만
  `TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH`로 보낸다. 그리기 자체(GDI)는 여전히 **게스트 CPU**가 한다. 즉 2D는 "가속된 그리기"가
  아니라 "복사량을 줄인 표시 경로 + 하드웨어 커서 평면"이다.
- **3D(virgl)**: **게스트 → QEMU → virglrenderer 종단 실행이 검증됨**(`GUEST_RUN`, TCG). 게스트가 그린 삼각형을 다시 읽어
  픽셀까지 맞췄다. 다만 이 환경의 호스트 GL은 Mesa llvmpipe, 즉 **CPU 래스터화**이므로 "GPU로 빨라졌다"는 증거는 아니다.
- **ABI v2** (`SHZ_GPU_FEAT_V2`): 모든 virgl 리소스, 컨텍스트 사이 공유, 백킹 64 MiB, 비동기 제출과 fence, 멈춘 GPU의
  리셋·복구. 시험 T_GPU_V2 통과(`GUEST_RUN`).
- **없는 것**: Direct3D 11/DXGI, OpenGL ICD(`opengl32.dll`/WGL), Vulkan ICD. Windows 프로그램은 GPU를 쓸 수 없다.
  `shzgpu.dll`은 Shizuku 전용 API이며 Windows API 호환을 주장하지 않는다(5절 로드맵).
- Supervisor 프로파일(실제 제품 경로)에는 디스플레이 장치가 전달되지 않으므로 GUI·GPU 호출은 전부 `STATUS_NO_SUCH_DEVICE`다.

## 2. 무엇이 가속되고 무엇이 아닌가

| 기능 | Bochs VBE 백엔드 (`-vga std`) | virtio-gpu 2D (`-device virtio-vga`) | virtio-gpu + virgl (`virtio-vga-gl`) |
| --- | --- | --- | --- |
| GDI 그리기(선, 사각형, 글꼴, BitBlt) | 게스트 CPU | 게스트 CPU | 게스트 CPU (GDI는 virgl을 쓰지 않음) |
| 화면 갱신 | CPU가 바뀐 사각형을 LFB(uncached)로 복사 | 바뀐 사각형만 전송 + flush, 호스트가 표시 | 동일 |
| 하드웨어 커서 | 없음 (`STATUS_NOT_SUPPORTED`) | 있음: 64x64 ARGB, 별도 평면 | 동일 |
| EDID / 표시 모드 정보 | 없음 | `GET_EDID`, `GET_DISPLAY_INFO` | 동일 |
| 3D 렌더링 | 없음 | 없음 (VIRGL 미협상, `STATUS_NOT_SUPPORTED`) | **호스트 GL이 실행** (virgl → GLSL → 호스트 GL), 종단 `GUEST_RUN` (llvmpipe) |
| D3D / OpenGL / Vulkan | 없음 | 없음 | 없음 (5절) |

## 3. 검증한 것 (재현 명령과 결과)

빌드: `python3 shizukudos/kbuild.py && python3 shizukudos/win64/build.py` (`BUILT`, `-Werror`, 두 커널 프로파일 모두).

| 검증 | 증거 | 결과 |
| --- | --- | --- |
| `shizukudos/tests/test_virtio_host.py`: split virtqueue 모델(`virtq.c`)을 시뮬레이션 장치로 | HOST_TESTED (ASan/UBSan) | 2,885,583 검사 PASS (65536 인덱스 wrap 포함) |
| 같은 스크립트: `kernel64/virtio_gpu.h`(명세에서 작성) vs 호스트 `<linux/virtio_gpu.h>` 코드·크기·오프셋 | HOST_TESTED | 91 검사 PASS |
| 같은 스크립트: `shzvirgl.h` 인코더 상수·패킷 배치를 고정한 virglrenderer 1.0.0 `virgl_protocol.h`/`virgl_hw.h`로 디코드 | HOST_TESTED (ASan/UBSan) | 334 검사 PASS |
| 같은 스크립트: **같은 스트림을 호스트 libvirglrenderer 1.0.0 + Mesa llvmpipe(EGL surfaceless)가 실행**, 결과 픽셀 판독 | HOST_TESTED | 64x64 중 1,291 픽셀이 무게중심 보간 색(±2/255), 2,799 픽셀이 지운 색, 모서리 6 픽셀 비교 제외. 잘못된 길이의 `DRAW_VBO`는 거부됨 |
| `run_k64_gui.py --display vga` | GUEST_RUN (TCG) | PASS, 58 검사, 15개 장면 전부 픽셀 일치 |
| `run_k64_gui.py --display virtio` | GUEST_RUN (TCG) | PASS, 63 검사. **15개 장면 전부 vga와 같은 기대 화면에 픽셀 단위로 일치**. 5회 실행 중 3회 전체 PASS; 나머지 2회도 GPU·GUI 검사는 모두 PASS였고 실패는 T_NET_LOOP.EXE 하나(아래) |
| virtio: 32x16 무효화 1회의 트래픽 (T_GPU_2D 커널 카운터) | GUEST_RUN | present 1회, 512 픽셀, `TRANSFER_TO_HOST_2D` 1회 2048 바이트, `RESOURCE_FLUSH` 1회 |
| 같은 구간의 QEMU 자체 기록 (`-trace virtio_gpu_*`, 두 표지에서 VM 정지 중 오프셋 기록) | GUEST_RUN | 바탕 리소스에 transfer 1회, flush 1회 `w 32, h 16, x 344, y 263` — 게스트 계수와 일치 |
| 실행 전체의 바탕 화면 갱신 | GUEST_RUN | transfer 981회 중 전체 화면(1024x768)은 3회(초기화, 테스트 패턴, 그 뒤 재합성) |
| 하드웨어 커서 | GUEST_RUN | QEMU 기록: `update x 700 y 300 res 0x2`, `move x 720 y 310`, `update res 0x0`(숨김). 커서 **이미지**는 픽셀로 검증하지 않았다 (QEMU `screendump`는 커서 평면을 포함하지 않음) |
| EDID·모드 | GUEST_RUN | EDID 1024 바이트, 헤더·체크섬 유효, 제조사 `RHT`, 선호 모드 1024x768 = QEMU에 준 `xres/yres`; `GET_DISPLAY_INFO`도 1024x768 |
| 인터럽트 | GUEST_RUN | INTx(IRQ 10, PIC)로 완료 통지. 선이 다른 드라이버 것이면 폴링으로 전환(코드 경로, 이 실행에서는 발생 안 함) |
| T_GPU_3D, VIRGL 없음(vga·virtio) | GUEST_RUN | 모든 3D 호출이 `STATUS_NOT_SUPPORTED`로 거부됨을 확인 (3D 경로 자체의 검증이 아님) |
| `run_k64_standalone.py` (디스플레이 없음) 2회 | GUEST_RUN | 2회 PASS. T_GPU_2D/3D는 `SKIP: no display device` 후 종료 코드 0 |
| `run_k64_gui.py --display virtio-gl` (`egl-headless`) | **BLOCKED** | QEMU: `egl: no drm render node available`. 러너는 PASS가 아니라 BLOCKED(종료 코드 2)를 보고한다 |
| `xvfb-run … run_k64_gui.py --display virtio-gl-x11` (2026-12-31) | GUEST_RUN (TCG, llvmpipe) | T_GPU_3D `triangle verified`, T_GPU_V2 `verified` + `recovered after a hang`, GPU 검사 전부 PASS. **화면 픽셀은 검사하지 않음**(GL 스캔아웃은 `screendump` 불가). 러너 전체는 아래 main 항목 때문에 FAIL |
| `run_k64_standalone.py --display bochs` (2026-12-31) | GUEST_RUN (TCG) | PASS |
| `test_virtio_host.py` (2026-12-31) | HOST_TESTED | PASS |

2026-12-31 현재 `run_k64_gui.py`는 모든 디스플레이에서 GPU와 무관한 이유로 FAIL이다. vga(이 변경이 건드리지 않는 경로)에서도
같다: 창 제목줄 색 등 장면 기대값이 현재 테마와 다름, T_GUI_NATIVE의 정상 종료 코드 7을 러너가 실패로 셈, 러너에 소리 장치가
없어 T_U_AUDIO·T_U_MCI 실패, T_GUI_STATUS가 DLL을 64개까지만 보고함. virtio에서는 `orphan2` 장면이 창 닫기 애니메이션 도중에
찍혀 한 건이 더 실패한다(0.6초 뒤에 찍으면 픽셀 전부 일치).

`shz.py test --suite win64`가 위 호스트 테스트와 vga/virtio GUI 실행, virtio-gl(PASS/BLOCKED/FAIL 구분)을 실행한다.

관찰된 무관한 불안정: virtio 실행 5회 중 2회에서 네트워크 루프백 시험 T_NET_LOOP.EXE가 실패했다(한 번은 "a socket with a full send
buffer is not writable" 검사 — 부분 쓰기 뒤 20 ms 동안 송신 버퍼가 비워질 수 있는 경합, 한 번은 `gethostname` 검사 직후
ntdll `RtlFreeHeap`의 잘못된 포인터 접근). 이 시험은 GUI·GPU 호출을 하지 않고, 그 시점에는 virtio-gpu 명령이 오가지 않는다.
vga 2회와 디스플레이 없는 실행 4회에서는 통과했다. 원인은 이 작업에서 조사하지 않았다(별도 과제).

### 3D 종단 실행 방법

- render node 없는 호스트(클라우드 컨테이너 포함): X 서버 안에서 SDL GL 디스플레이를 쓴다.
  `xvfb-run -a -s "-screen 0 1280x1024x24" python3 shizukudos/tests/run_k64_gui.py --display virtio-gl-x11 --timeout 500`
  (패키지: `qemu-system-gui`, `qemu-system-modules-opengl`, `xvfb`, `libgl1-mesa-dri`, `libvirglrenderer1`). 렌더링은 CPU다.
- DRM render node(`/dev/dri/renderD128`)가 있는 호스트: `--display virtio-gl`. 화면 픽셀까지 검사하며, 실제 호스트 GPU가 그린다.
  이 경로는 아직 실행하지 못했다(`BLOCKED`).
- 실제 하드웨어(`HARDWARE`)에서는 어떤 경로도 실행하지 않았다.

## 4. 구조

```
Win64 앱 ──user32/gdi32──► NtGdiPresent ──► gfx_wm.c 합성기 ──► gfx_fb_present(rect)
                                                                   │  (gfx_fb.c: 단 하나의 백엔드 훅)
         ┌─────────────────────────────────────────────────────────┴───────────────┐
         ▼                                                                         ▼
  Bochs VBE: rep movs → LFB                     gfx_virtio.c: TRANSFER_TO_HOST_2D(rect) + RESOURCE_FLUSH(rect)
                                                                   │
Win64 앱 ──shzgpu.dll──► NtShzGpu* (0xd0-0xd9, 0x114-0x117) ──► gpu_sys.c ──► gfx_virtio.c (EDID, 커서, capset, CTX/3D 리소스/SUBMIT_3D/전송)
                 ▲                                                 │
           shzvirgl.h (virgl 스트림 인코더)                          ▼
                                       virtio_pci.c (modern 전송: capability, 기능 협상, split virtqueue, INTx/폴링)
                                                                   │  virtq.c (링 모델, 호스트에서도 동일 코드로 테스트)
                                                                   ▼
                              QEMU virtio-gpu ──► 2D: pixman 리소스/스캔아웃  3D: virglrenderer ──► 호스트 GL ──► GPU
```

- 백엔드 선택: `gfx_fb.c`의 표 `{virtio-gpu, Bochs VBE}`를 순서대로 시도한다. virtio-gpu가 있으면(QEMU `-device virtio-vga`)
  그것을, 없으면 BGA를 쓴다. 부팅 모드는 1024x768x32이고 실행 중에 바꿀 수 있다(아래).
- virtio-gpu 바탕 화면: `RESOURCE_CREATE_2D`(B8G8R8X8)의 게스트 백킹이 **합성기의 백 버퍼 그 자체**이고(`ATTACH_BACKING`,
  물리 연속 구간으로 합침) 스캔아웃 0에 연결된다. present는 두 명령을 한 번의 doorbell로 보내고 두 응답을 모두 받은 뒤 반환하므로,
  반환 시점에 그 사각형은 호스트 화면에 있다.
- 명령 엔진: 요청/작은 응답은 DMA 슬롯 페이지 4개로 반송, 큰 데이터(백킹 목록, 3D 스트림, capset)는 추가 디스크립터로 전달.
  모든 장치 접근은 한 뮤텍스로 직렬화된다. 비동기 제출은 8개까지 동시에 떠 있다.
- **멈춘 GPU**: 동기 명령이 5초, 비동기 제출이 10초 안에 응답하지 않으면 장치를 리셋하고 링을 다시 만들어 바탕 화면을
  되살린다. 그 전의 컨텍스트·리소스·fence는 `STATUS_DEVICE_REMOVED`를 돌려주고, 프로그램은 새로 만들면 된다. 3번 넘게
  리셋되면 디스플레이를 끈다. 멈춤 감지는 GPU 호출이나 화면 갱신이 있을 때 일어난다(별도 타이머 없음).
- 3D 객체 소유권: 컨텍스트와 리소스는 만든 프로세스만 쓰고 지울 수 있다. 커널은 리소스를 그 프로세스의 컨텍스트에만
  연결하므로, 명령 스트림이 다른 프로세스나 바탕 화면의 리소스를 가리켜도 호스트가 찾지 못한다(게스트 시험: 다른 프로세스의
  id로 읽기·지우기·제출이 `STATUS_INVALID_HANDLE`). v1 리소스는 만든 컨텍스트에 속하고, v2 리소스는 프로세스의 모든
  컨텍스트가 함께 쓰며 컨텍스트를 지워도 남는다. 죽은 프로세스의 것은 다음 GPU 시스템 호출 때 회수한다.
  장치에 넘기는 메모리는 모두 커널 메모리다(사용자 페이지를 장치에 주지 않음).

### 시스템 호출과 `shzgpu.dll` (`win64/include/shzgpu.h`에 문서화)

| 호출 | 번호 | `shzgpu.dll` | 설명 |
| --- | --- | --- | --- |
| `NtShzGpuQuery` | 0xd0 | `ShzGpuQuery` | 백엔드, 기능 비트, 모드, EDID 요약, capset, virtio 기능 비트, 통계 |
| `NtShzGpuEdid` | 0xd1 | `ShzGpuGetEdid` | 스캔아웃 0의 EDID |
| `NtShzGpuCursor` | 0xd2 | `ShzGpuSetCursor/MoveCursor/HideCursor` | 하드웨어 커서 |
| `NtShzGpuCapset` | 0xd3 | `ShzGpuGetCapset` | 호스트 capset (virgl `virgl_caps_v1/v2`) |
| `NtShzGpuCtxCreate/CtxDestroy` | 0xd4/0xd5 | `ShzGpuCreateContext/DestroyContext` | virgl 컨텍스트 |
| `NtShzGpuResourceCreate/Destroy` | 0xd6/0xd7 | `ShzGpuCreateResource/DestroyResource` | `RESOURCE_CREATE_3D` + 백킹 + 컨텍스트 연결 (버퍼, 32비트 2D 텍스처) |
| `NtShzGpuSubmit` | 0xd8 | `ShzGpuSubmit` | `SUBMIT_3D` (fence: 호스트가 끝낸 뒤 응답) |
| `NtShzGpuTransfer` | 0xd9 | `ShzGpuReadback/Upload` | `TRANSFER_FROM/TO_HOST_3D` |
| `NtShzGpuResourceCreate2` | 0x114 | `ShzGpuCreateResource2` | v2: 임의의 virgl target/format/bind, mip, 샘플, 백킹 64 MiB까지 |
| `NtShzGpuTransfer2` | 0x115 | `ShzGpuTransfer2` | v2: 상자 전체, stride, layer stride, 백킹 offset |
| `NtShzGpuSubmit2` | 0x116 | `ShzGpuSubmit2` | v2: 기다리지 않는 제출, 64비트 fence 반환 |
| `NtShzGpuFence` | 0x117 | `ShzGpuWaitFence/SignaledFence` | v2: fence 대기(시간 제한)와 조회 |

v2 구조체는 크기 필드를 가지며 크기가 다르면 `STATUS_INFO_LENGTH_MISMATCH`다. 프로세스당 리소스 백킹은 합계 256 MiB까지이고,
커널은 RAM의 마지막 32 MiB를 GPU 백킹에 내주지 않는다.

`shzvirgl.h`의 인코더가 다루는 것: surface, framebuffer, blend/DSA/rasterizer, TGSI **텍스트** 셰이더(virgl이 전송하는 형식;
호스트가 GLSL로 변환), vertex elements/buffers, inline write, viewport, clear, 비인덱스 draw. 텍스처 샘플링, 쿼리, streamout,
compute, 인덱스 draw는 없다.

### 해상도 변경과 화면 회전

- `EnumDisplaySettings`/`ChangeDisplaySettings(Ex)`가 `NtGdiDisplayConfig`의 `SHZ_DISP_ENUMMODE`/`SETMODE`
  (`win64/include/shzgfx.h`, `kernel64/gfx_mode.c`)를 부른다. 목록은 640x480부터 2560x1600까지이고 0/90/180/270도 회전을 받는다.
  `CDS_TEST`, `CDS_UPDATEREGISTRY`(메모리에만 저장, 재부팅하면 사라짐), `CDS_FULLSCREEN`(프로세스가 끝나면 되돌림)을 지원한다.
- virtio-gpu와 Bochs VBE는 실제 모드를 바꾼다. UEFI GOP와 같이 고정된 패널은 그보다 작은 바탕 화면만 확대해서 보여주며(비율 유지,
  검은 여백), 패널보다 큰 모드는 거절한다.
- 전환하면 백 버퍼, 유리 효과 버퍼, 바탕 화면 표면을 새로 만들고 최상위 창에 `WM_DISPLAYCHANGE`를 보낸다. 최대화 창은 새 크기에
  맞추고 화면 밖에 남는 창은 안으로 옮긴다. 터치와 절대 좌표 포인터는 회전·확대를 거꾸로 적용한다.
- 증거 등급 GUEST_RUN: `T_DISP_MODES`와 `run_k64_gui.py`의 `mode-800`, `mode-rot90` 화면 비교(QEMU TCG, `--display vga`,
  `--display virtio`). GOP 확대 경로와 실제 모니터는 시험하지 않았다.
- 없는 것: 여러 모니터, 모니터가 알려 주는 모드(EDID)를 목록에 넣기, 주사율 선택, 8/16비트 색.

## 5. 없는 것과 앞으로의 경로 (ICD 로드맵)

현재 Windows 프로그램이 GPU를 쓸 방법은 없다(OpenGL·Vulkan·D3D는 별도 작업에서 진행 중). 제안하는 순서와 대략의 노력(추정이며 측정값이 아님):

1. **OpenGL ICD (`opengl32.dll` + WGL) over virgl** — 가장 짧은 길.
   Mesa(MIT)에는 이미 Windows용 WGL 프런트엔드(`src/gallium/frontends/wgl`, `targets/libgl-gdi`)와 virgl Gallium 드라이버
   (`src/gallium/drivers/virgl`), GLSL 컴파일러(`src/compiler/glsl`, MIT)와 NIR→TGSI가 있다. 필요한 새 코드는
   **Shizuku용 virgl winsys**(리소스 생성, 전송, 제출, fence 대기를 `shzgpu.dll` 위에 구현; Mesa의 기존 winsys는 DRM과 vtest뿐)와
   SwapBuffers를 창 표면/스캔아웃에 연결하는 부분이다.
   선행 조건: Mesa가 링크하는 C 런타임(현재 테스트용 `shzcrt`뿐 — msvcrt/UCRT 호환 CRT 필요), Win32 스레드·TLS·동기화의 충분한
   구현, 커널 쪽 fence를 기다릴 수 있는 객체와 GPU 메모리 계정. 노력: 수 인월(Mesa 포팅·CRT가 대부분), 커널 쪽 수 주.
2. **Direct3D 11/DXGI** — (a) WineD3D(LGPL-2.1, D3D→GL)를 1 위에, 또는 (b) DXVK(zlib, D3D→Vulkan)를 3 위에.
   DXGI 스왑체인은 창 합성기와의 연동이 추가로 필요하다. 노력: 1 또는 3 완료 후 수 인월.
3. **Vulkan ICD** — Mesa **Venus**(MIT, Vulkan을 virtio-gpu로 직렬화) 드라이버. 커널에 `VIRTIO_GPU_F_CONTEXT_INIT`(Venus
   컨텍스트 타입), `VIRTIO_GPU_F_RESOURCE_BLOB`, virtio-pci 공유 메모리 영역(호스트 가시 메모리 매핑)이 필요하고, 호스트에는
   Vulkan 드라이버와 Venus를 지원하는 QEMU(9.2 이상)가 필요하다. 모두 현재 없음. 노력: 커널 수 주 + Mesa 포팅(1과 공유).

어느 경로도 **호스트 GPU가 있어야** 실제로 가속된다. GPU 없는 호스트에서는 llvmpipe(CPU)로 기능 검증만 가능하다.

## 6. 알려진 한계

- 스캔아웃 1개(모니터 한 대). 호스트의 디스플레이 변경 이벤트는 세기만 한다. blob 리소스, 컨텍스트 타입, MSI-X, 간접
  디스크립터, `EVENT_IDX` 없음.
- v1 리소스는 버퍼와 32비트 2D 텍스처만(백킹 16 MiB). v2는 형식 제한이 없고 호스트가 검증한다. 스트림 최대 256 KiB/제출.
- fence 대기는 커널 안의 대기이며 `WaitForMultipleObjects`에 넣을 수 있는 객체가 아니다.
- QEMU가 잘못된 3D 스트림을 게스트에 오류로 돌려주는지는 버전에 따라 다르다. 거부 동작은 호스트 테스트로만 확인했다.
- virtio-gpu와 NIC가 같은 INTx 선을 쓰면 virtio-gpu는 인터럽트 없이 폴링한다(벡터당 처리기 1개, 연결 체인 없음).
