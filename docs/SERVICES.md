# 서비스와 포트 (버전 1)

사용자 공간 서비스는 따로 통신 방식을 만들지 말고 여기 있는 **포트**와 **shzlaunchd**를 쓴다. 헤더는 `shizukudos/abi/shz_port.h`(커널·사용자 공통)와 `shizukudos/win64/include/shzport.h`(프로그램용)다.

## 포트

- 포트에는 **받는 권한**과 **보내는 권한**이 있고, 각각 다른 핸들이다. 보내는 핸들은 받는 핸들이 될 수 없다. 받는 핸들은 다른 프로세스가 `DuplicateHandle`로 가져갈 수 없고, **호출의 답(reply)에 실어야만** 넘어간다. `Send`나 `Call` 요청에 실으면 `STATUS_ACCESS_DENIED`다. reply 핸들은 메시지에 실을 수 없다. (큐 안에 자기를 살리는 권한이 갇히는 순환을 막기 위한 규칙이다.) 메시지에 실린 핸들은 보낸 쪽이 바로 닫아도 살아 있다.
- 메시지는 바이트(64 KiB까지)와 핸들(4개까지)을 담는다. 큰 데이터는 섹션(공유 메모리) 핸들로 넘긴다.
- 받는 쪽은 커널이 채운 **보낸 사람 정보**(pid, 계정, 세션, integrity, sandbox 여부)를 본다. 메시지 내용에 적힌 신원은 믿지 않는다.
- `NtShzPortCall`은 답을 기다린다. 받는 쪽은 한 번만 쓰는 reply 핸들을 받는다. 답하지 않고 닫히면(서비스가 죽으면) 부른 쪽은 바로 `STATUS_PORT_DISCONNECTED`를 받는다. `NtShzPortSend`는 답이 없는 알림이다.
- 받는 핸들은 메시지가 기다리는 동안 signaled 상태라서 다른 객체와 함께 기다릴 수 있다.
- 받는 핸들이 모두 닫히면 포트는 끊긴다. 대기 중인 호출은 `STATUS_PORT_DISCONNECTED`로 끝나고 이름이 지워진다.
- sandbox 프로세스(SANDBOX 주체나 box 안)는 `SHZ_PORT_ALLOW_SANDBOX`로 만든 포트만 이름으로 열 수 있다. 보낸 쪽 box는 `sender_box`에 담긴다. box가 다른 쪽끼리는 핸들이 넘어가지 않는다(`SHZ_PORT_MSG_NO_HANDLES`).

## shzlaunchd

서비스는 `shizukudos/win64/services/<이름>.ini` 파일 하나로 등록한다. 빌드가 이 파일을 `C:\SHZ\SERVICES\`에 담는다.

```
port=shz.audio
image=C:\SHZ\APPS\SHZAUDIOD.EXE
start=demand          ; demand(첫 메시지 때) 또는 boot
restart=on-failure    ; always, on-failure, never
sandbox=deny          ; allow면 sandbox 프로세스도 열 수 있음
```

- shzlaunchd가 부팅 때 선언된 포트를 모두 만들고 받는 권한을 쥔다. `shz.` 로 시작하는 이름은 shzlaunchd만 만든다.
- 서비스는 시작하면 `shz_service_checkin("shz.audio", &port)`로 받는 권한을 넘겨받는다. shzlaunchd가 시작한 프로세스만 받을 수 있다.
- 서비스가 뜨기 전이나 다시 시작하는 동안 온 메시지는 포트에서 기다린다. 다만 처리 중이던 호출은 `STATUS_PORT_DISCONNECTED`로 끝나므로, 클라이언트는 다시 부를 수 있어야 한다.
- 버전 1의 서비스는 shzlaunchd처럼 로그인하지 않은 시스템 프로세스로 돈다. **계정이 만들어진 설치본에서는 파일을 읽을 수만 있고 쓸 수 없으며**, ShizukuFS 볼륨은 열지 못한다. 저장해야 하는 설정은 클라이언트가 저장해 넘기거나, 쓰기 권한이 필요하면 커널 작업에 요청한다. 사용자 계정으로 도는 서비스는 아직 없다. (계정 환경에서의 동작은 코드로만 확인했고 게스트에서 실행해 보지는 않았다.)
- `shz.nolaunchd` 부팅 옵션은 shzlaunchd를 띄우지 않는다. 프로세스가 하나도 없어야 하는 시험 구성 `shz.smp=workers`에서도 띄우지 않는다.
- `start=demand` 서비스가 할 일이 없어 정상 종료(exit 0)해도, 다음 메시지가 오면 다시 시작한다.
- 계속 죽는 서비스는 점점 긴 간격을 두고 다시 시작하고, 1분에 5번 넘게 죽으면 멈춘다. 그동안 그 포트의 호출은 실패한다.

## 버전

`shz_port_msg.size`로 구조체 버전을 확인한다. 필드는 뒤에만 더한다.
