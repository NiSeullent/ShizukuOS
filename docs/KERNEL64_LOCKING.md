# Kernel64 잠금 규칙

2026-12-25 기준 코드(`shizukudos/kernel64`)를 읽고 정리했고, 이후 바뀐 부분을 덧붙였다. 아래 잠금 호출 수는 2026-12-25 `SOURCE` 등급이다.

## 현재 상태

- **기본 부팅에서 일반 스레드는 BSP에서만 돈다.** `shz.smp=user`(standalone 전용, 기본 꺼짐)를 주면 사용자 스레드의 ring 3 코드만 AP에서도 돈다. 아래 "AP에서 도는 사용자 스레드"를 본다. `shz.smp=dispatch`는 SMP 시험 스레드(`ap_kernel_cohort`)만 AP에서 돌린다.
- **`ksem_t`와 `kmutex_t`는 코어 사이에서 안전하다.** 상태와 대기 목록은 실행 큐 ticket lock 아래에서만 바꾼다. 시간 제한이 있는 대기(`sem_wait_timeout`)는 만료를 BSP tick이 처리하므로 BSP 스레드만 쓸 수 있고, AP에서 부르면 `KASSERT`로 멈춘다. 4코어 시험(`shz.smp=dispatch`)의 `SMP-DISPATCH sync` 줄이 두 잠금의 동시 접근을 확인한다.
- **SMP에서 안전한 잠금은 두 곳이다.** 페이지·힙 할당자(`mem_lock.h`의 `shz_mem_lock_t`)와 실행 큐(`sched_cpu.h`의 ticket lock). 둘 다 `kcommon/pma_sync.h`의 ticket lock을 쓴다.
- **나머지는 인터럽트 차단(`irq_save`)을 잠금으로 쓴다.** 44개 파일에 약 400곳이다. 한 코어에서만 상호 배제가 된다.

`irq_save`가 많은 파일(`sched.c`는 실행 큐 ticket lock도 함께 쓴다):

| 영역 | 파일(호출 수) |
| --- | --- |
| 보안·계정 | `sysk32_auth.c` 34, `sysk32_sec.c` 13 |
| IPC | `npfs.c` 20, `ipc_proc.c` 20, `ipc_io.c` 14, `ipc_core.c` 13, `ipc_section.c` 8 |
| NT 드라이버 호스트 | `ntdrv_ex.c` 28, `ntdrv_ke.c` 15 |
| 프로세스·객체 | `sysk32_proc.c` 26, `proc.c` 11, `objects.c` 11 |
| 스케줄러 | `sched.c` 24 |
| 메모리 | `vad.c` 11 |
| 장치·기타 | `subsys64.c` 16, `nvme.c` 15, `sysx.c` 9 |

## 주소 공간 잠금 (`vad_lock`)

- 프로세스마다 ticket lock 하나(`process_t.vm_lock`)가 descriptor와 페이지 테이블을 지킨다. `vad.c`의 공개 함수, `copy_from_user`·`copy_to_user`, 이미지 페이지 게시, 섹션 view 해제, 프로세스 해체가 잡는다.
- 섹션 view 목록과 view의 copy-on-write 사본은 그 프로세스의 주소 공간 lock이 지킨다. 섹션의 페이지 디렉터리는 프로세스끼리 공유하므로 lock 없이 compare-and-swap으로 게시한다. view fault가 파일을 읽는 동안에는 lock을 놓고 `view_t.busy`로 view를 붙잡아 두며, 읽은 뒤 처음부터 다시 찾는다. 시험: `shizukudos/tests/test_file_section_cache_1a36.py`(lock을 빼면 `duplicated==0`이 실패한다).
- 잡은 동안 인터럽트는 꺼져 있고, 중첩할 수 없고, 잠들 수 없다. 파일을 읽는 두 fault(이미지, 섹션 view)는 읽는 동안 lock을 놓는다. 이미지 fault는 아직 BSP에서만 일어난다고 가정한다.
- 페이지 테이블의 중간 단계는 compare-and-swap으로 넣으므로 `vm_map`끼리는 서로를 덮어쓰지 않는다.
- AP가 커널 코드(syscall, page fault)를 실행하기 전에 남은 일: 객체의 대기·신호 상태의 SMP 보호, `vad_find`를 lock 없이 부르는 호출자 정리, `sysk32_proc.c`의 전체 commit 합산 보호.
- 시험: `shz.smp=dispatch`의 `SMP-DISPATCH vm` 줄(`smp_vm_test.c`). lock을 빼면 4코어 부팅이 panic·fault·정지로 실패한다.

- 이미지(VK_IMAGE) 페이지는 내용이 같으면 프로세스들이 한 프레임을 나눠 쓴다(copy-on-write, `mem.c` `pmm_share_frame`). 공유
  프레임의 사용자 매핑은 항상 읽기 전용이다(`vm_map`이 `PT_W`를 지운다). 커널이 direct map으로 사용자 이미지 페이지에 쓸 때는
  반드시 `image_kpage`/`image_poke`를 쓴다. 쓰기 fault와 이 경로가 먼저 사본을 만든다. `pmm_free()`는 공유 프레임의 매핑 하나만 뺀다.
  `vm_lookup`으로 얻은 포인터에 직접 쓰면 다른 프로세스의 코드나 데이터를 바꾼다.
- 메모리가 모자라면 오래 안 쓴 개인·스택 페이지를 압축해 메모리에 둔다(`vm_swap.c`, 디스크에는 쓰지 않는다. `shz.noswap`으로 끈다).
  압축된 페이지의 PTE는 present가 아니고 `PT_SWAPPED`를 가진다. 그래서 `vm_lookup`은 0을 돌려주지만 비어 있는 것이 아니다. 새
  페이지를 만들기 전에 `vm_swapped`를 보고 `vm_swap_in`으로 되살린다(`vm_map`은 압축 항목을 덮어쓰지 않는다). 압축 대상은 그
  프로세스의 `vad_lock` 아래에서 고르므로, `vm_lookup`으로 얻은 사용자 페이지 포인터는 lock을 놓는 순간 무효다. TEB, PEB, 이미지,
  view, `VirtualLock`한 페이지는 압축하지 않는다. 지금은 pageout 스레드를 BSP만 쓰는 구성(`shz.smp` 없음, `shz.smp=user`)에서만
  띄운다. 시험: `win64/tests/t_swap.c`, `tests/test_k64_vm_lz.py`.
- 커널 자신의 할당(프로그램 적재, 스레드 스택, 페이지 테이블)은 주소 공간 lock을 잡고 하므로 스스로 압축할 수 없다. 그래서 ring 3의
  page fault는 여유 페이지가 pageout 기준의 절반보다 적으면 먼저 `vm_keep_reserve`로 조금 압축한다. 이 함수와 `vm_reclaim`은 주소 공간
  lock 없이 부른다. 한 번 lock을 잡는 동안 보는 페이지(`SCAN_BATCH`)는 적게 둔다. 압축은 인터럽트를 끈 채 하므로 길면 시계가 늦어진다.

## 객체 잠금 (`ob_lock`)

- `objects.c`의 ticket lock 하나가 이름 목록, 핸들 표, 객체의 마지막 참조 해제를 지킨다. 참조 수는 atomic이라 마지막이 아닌 `ob_ref`·`ob_deref`는 잠금이 없다.
- 다른 잠금 안에서 잡아도 되는 말단 잠금이다. 잡은 동안 다른 lock을 잡거나, 할당하거나, 기다리지 않는다.
- 이름으로 열 때는 `ob_open_named`(찾기와 참조가 한 번), 이름을 붙일 때는 객체를 다 채운 뒤 `ob_publish`를 쓴다. 같은 이름이 이미 있으면 그 객체를 돌려받는다.
- **아직 BSP에서만 안전한 것:** 대기·신호 상태(`waiters`, `signaled`, semaphore 수, mutant 소유, 타이머 목록)는 인터럽트 차단뿐이다. `handle_lookup`은 참조 없이 포인터를 돌려주므로 호출자를 `handle_ref`로 바꿔야 한다.
- 시험: `shz.smp=dispatch`의 `SMP-DISPATCH ob` 줄. 모든 코어가 같은 이름 두 개를 만들고 열고 닫는다. lock을 빼면 4코어 부팅이 heap 검사 panic으로 실패한다.

## AP에서 도는 사용자 스레드 (`shz.smp=user`)

AP는 사용자 스레드의 ring 3 코드만 실행한다. 커널 일은 모두 BSP에서 하므로 `irq_save`를 잠금으로 쓰는 subsystem은 바뀌지 않는다.

- **AP에서 커널로 들어오면 BSP로 돌아간다.** AP는 `EFER.SCE`가 꺼져 있어 `syscall`이 `#UD`가 되고, 예외 gate는 모두 DPL0이라 `int3`·`int n`도 fault가 된다. ring 3의 모든 예외에서 AP는 `sched_to_home()`만 부른다. 스레드는 같은 interrupt frame을 가진 채 BSP에서 이어지고, `iretq`가 그 명령을 BSP에서 다시 실행한다.
- **넘기는 때.** BSP의 timer tick이 ring 3을 4번 연속(그 사이 syscall 없이) 끊었고, 가장 한가한 AP의 부하가 BSP 대기 수 이하면 `cpu_mask`를 AP들로 바꾼다. single-step 중인 스레드는 옮기지 않는다.
- **정지·종료·context 읽기.** `sched_recall()`이 `cpu_mask`를 BSP로 되돌리고, 돌고 있는 AP에 IPI를 보낸 뒤 내려올 때까지 기다린다. suspend, kill, `GetThreadContext`, 스케줄 정책 변경이 먼저 부른다.
- **AP의 커널 코드가 하는 일**은 timer·reschedule IPI·TLB shootdown 처리와 스레드 전환뿐이다. 여기에 새 일을 넣으려면 그 subsystem이 SMP에서 안전해야 한다.
- 시험: `shizukudos/tests/run_k64_smp_user.py`(게스트 프로그램 `win64/tests/t_smp_user.c`). 2·4·8코어 부팅을 반복한다.

## 규칙

1. **AP에서 실행할 수 있는 코드는 `irq_save`만으로 공유 상태를 보호하지 않는다.** `shz_mem_lock_t` 형태의 잠금(IRQ 차단 후 ticket lock)을 쓴다.
2. **spinlock을 잡은 채 잠들거나, 콜백을 부르거나, 사용자 메모리를 접근하거나, 다른 subsystem의 할당자를 부르지 않는다.**
3. **잠금은 데이터에 붙인다.** 전역 하나(big kernel lock)를 새로 만들지 않는다.
4. **순서는 위에서 아래로만 잡는다.** 거꾸로 필요하면 위 잠금을 풀고 다시 잡는다.

   | 단계 | 잠금 | 종류 |
   | --- | --- | --- |
   | 1 | subsystem mutex(`authority_lock`, gfx, 파일시스템 mount 등) | 잠들 수 있음 |
   | 2 | 객체·IPC 큐별 spinlock | 잠들 수 없음 |
   | 3 | 주소 공간(프로세스별 VAD·페이지 테이블) | 잠들 수 없음 |
   | 4 | 실행 큐 ticket lock | 잠들 수 없음 |
   | 5 | 힙, 페이지 할당자(서로 중첩하지 않음) | 잠들 수 없음 |

   2·3단계 잠금은 아직 코드에 없다. 새로 만들 때 이 순서를 따른다.
5. **페이지를 매핑 해제하거나 권한을 줄일 때는, 그 주소 공간이 다른 코어에서 돌 수 있게 된 뒤부터 TLB shootdown이 먼저 있어야 한다.** `vm_unmap`·`vm_protect`는 부른 코어만 비우므로, 다음에 `tlb_shootdown(va, pages)`(`tlb.c`)를 부르고 그것이 돌아온 뒤에 프레임을 반납한다. 요청은 스레드를 돌리는 모든 코어에 가고, 응답이 없으면 panic이다. 인터럽트를 끈 채 lock을 기다리는 루프는 `tlb_poll()`을 불러야 한다(보낸 쪽이 그 lock을 잡고 응답을 기다릴 수 있다). `vad.c`의 주소 공간 lock이 그렇게 한다. 지금 연결된 곳은 `vad.c`(해제·보호 변경·discard), 섹션 view 해제와 COW 교체(`ipc_section.c`), 그래픽 arena 해제(`gfx_fb.c`)다. NT 드라이버 창처럼 다른 곳에 매핑 해제를 새로 넣을 때도 같이 불러야 한다. (`cpu_tlb.c`는 별개의 부팅 진단이다.)
6. **인터럽트 차단 구간은 짧게 둔다.** 길이가 입력에 비례하는 일(복사, 탐색)은 구간을 나눈다.

## 전환 순서

AP가 일반 스레드를 받기 전에 필요한 것부터다.

1. (완료) per-CPU `current`와 idle 스레드, 그리고 `mutex`·`sem`의 SMP 구현.
2. (완료) 주소 공간 잠금(`vad.c`, `copy_from_user`·`copy_to_user`)과 TLB shootdown(`tlb.c`). `shz.smp=dispatch`의 `SMP-DISPATCH tlb` 줄이 옛 매핑 읽기를 센다. shootdown을 빼면 4코어 부팅이 실패한다.
3. (완료, 기본 꺼짐) 사용자 스레드의 ring 3만 AP에서 실행(`shz.smp=user`).
4. 객체 관리자(`objects.c`)와 IPC(`ipc_*.c`, `npfs.c`). 참조 수·이름·핸들 표는 끝났고, 대기·신호와 IPC 큐가 남았다. syscall을 AP에서 처리하려면 필요하다.
5. 프로세스 생성·종료(`proc.c`, `ldr.c`).
6. 장치와 그래픽. 그 전까지는 BSP에서만 다룬다.

각 단계는 4코어 QEMU 부팅 시험(`shz.smp=dispatch`)과 해당 subsystem의 동시 접근 시험을 함께 추가해야 끝난 것으로 본다.

## 커널 보호 장치 (참고)

- 사용자 메모리는 `copy_from_user`·`copy_to_user`로만 접근한다. SMAP이 켜진 CPU에서는 직접 접근이 `#PF`로 멈춘다.
- 커널 text는 두 매핑 모두 읽기 전용이고, 커널 데이터는 실행할 수 없다. 코드를 고쳐 쓰는 기능은 별도 창(예: NT 드라이버 창)에 만든다.
- 커널 주소는 부팅마다 다르다(`kernel64/kaslr.c`). 이미지는 최상위 1 GiB 안의 4 KiB 단위 위치로, direct map은 PML4 슬롯 256~319 중
  하나로 옮긴다. 커널 코드는 `K64_VIRT_BASE`나 `0xffff8000...`를 직접 쓰지 말고 `k64_image_base`, `DIRECT_MAP`/`p2v()`를 쓴다.
  재배치표는 `kbuild.py`가 만들며, 표에 담지 못하는 참조 형식이 생기면 빌드가 실패한다. `shz.nokaslr`로 끌 수 있다(덤프의 주소를
  링크 주소와 맞춰 볼 때). 시험: `tests/run_k64_kaslr.py`.
