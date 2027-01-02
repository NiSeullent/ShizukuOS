# Intel 무선랜 펌웨어

`nic_iwx.c` 드라이버는 Intel Wi-Fi 6/6E 카드에 올릴 펌웨어를 실행 중에 읽는다. 저장소와 ISO에는 펌웨어가 들어 있지 않다.

**상태: 실제 하드웨어에서 한 번도 실행하지 않았다.** 컴파일과 펌웨어 파서·수신 파서의 호스트 시험(`tests/run_nic_iwx_host.py`)만 통과했다.

## 파일을 두는 곳

`\SHZ\FIRMWARE\` 폴더에 둔다. 시스템 볼륨을 먼저 찾고, 없으면 `C:`부터 `Z:`까지의 다른 볼륨(USB 메모리 포함)을 찾는다. 파일이 없으면 필요한 파일 이름이 `netsh wlan` 상태와 부팅 로그에 나온다.

## 칩별 파일

어떤 파일을 쓸지는 카드의 PCI ID와 카드가 알려 주는 MAC/RF 종류로 정한다. 아래는 흔한 경우다.

| 카드 | PCI 장치 ID (8086:) | 파일 |
| --- | --- | --- |
| AX200 | 2723 | `iwlwifi-cc-a0-77.ucode` |
| AX201 | 02f0, 06f0, a0f0, 34f0, 3df0, 4df0, 43f0 | `iwlwifi-Qu-b0-hr-b0-77.ucode`, `iwlwifi-Qu-c0-hr-b0-77.ucode`, `iwlwifi-QuZ-a0-hr-b0-77.ucode` 중 하나 |
| AX210, AX211 | 2725, 2726, 51f0, 54f0, 7af0, 7f70 | `iwlwifi-ty-a0-gf-a0-*.ucode` 또는 `iwlwifi-so-a0-gf-a0-*.ucode`, 그리고 같은 이름의 `.pnvm` |
| Meteor Lake CNVi | 7e40 | `iwlwifi-ma-b0-*-89.ucode`, `.pnvm` |

AX210 계열의 `so-a0`, `ty-a0` 이미지는 linux-firmware에 77 버전이 없어서 72 버전도 받는다.

## 구하는 곳과 라이선스

파일은 [linux-firmware](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git) 저장소에 있다. 라이선스는 그 저장소의 `LICENCE.iwlwifi_firmware`다. 수정하지 않은 바이너리를 고지와 함께 재배포할 수 있고, 리버스 엔지니어링은 금지한다. GPL이 아니므로 이 저장소에는 넣지 않는다. 프로젝트 소유자는 ISO에도 넣지 않기로 했다(2026-12-31). 사용자가 펌웨어 파일을 직접 넣는다.
