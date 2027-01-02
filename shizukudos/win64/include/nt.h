/* SPDX-License-Identifier: GPL-2.0-only
 * Common definitions for the Shizuku Win64 user-mode runtime (ntdll, kernel32, CRT).
 * Types come from the mingw-w64 public headers; system calls follow ntsys.h of Kernel64.
 */
#ifndef SHZ_WIN64_NT_H
#define SHZ_WIN64_NT_H
#include <stdarg.h>
#define WIN32_NO_STATUS
#define WIN32_LEAN_AND_MEAN
#ifdef SHZ_NTDLL_BUILD
#define _NTSYSTEM_                              /* ntdll defines the Rtl* functions it declares: no dllimport */
#endif
#include <windef.h>
#include <winbase.h>
#include <winnt.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <stdint.h>
#include <stddef.h>

#ifndef NTAPI
#define NTAPI __stdcall
#endif
#define SHZ_EXPORT __declspec(dllexport)
#ifndef DLLAPI
#define DLLAPI __declspec(dllexport)      /* exported function of an extra module under win64/dlls/<name>/ */
#endif
#define NT_SUCCESS(s) ((LONG)(s) >= 0)

typedef LONG NTSTATUS;
typedef struct _UNICODE_STRING_SHZ { USHORT Length, MaximumLength; PWSTR Buffer; } SHZ_UNICODE_STRING;
typedef struct _SHZ_OBJECT_ATTRIBUTES {
    ULONG Length; HANDLE RootDirectory; SHZ_UNICODE_STRING *ObjectName; ULONG Attributes;
    PVOID SecurityDescriptor, SecurityQualityOfService;
} SHZ_OBJECT_ATTRIBUTES;
typedef struct _SHZ_IO_STATUS_BLOCK { ULONG_PTR Status; ULONG_PTR Information; } SHZ_IO_STATUS_BLOCK;

/* ---- TEB / PEB access. x64: GS:[0x30] = TEB, TEB+0x60 = PEB. x86 (32-bit programs): FS:[0x18] = TEB,
 *      TEB+0x30 = PEB. SHZ_ARCH picks the documented Windows offset of the build. ---- */
#ifdef __x86_64__
#define SHZ_ARCH(x64, x86) (x64)
#define SHZ_TEB_SEG "gs"
#else
#define SHZ_ARCH(x64, x86) (x86)
#define SHZ_TEB_SEG "fs"
#endif
#define SHZ_TEB_READ(off, out) __asm__ volatile("mov %%" SHZ_TEB_SEG ":%c1, %0" : "=r"(out) : "i"(off))
static inline uintptr_t shz_teb(void) { uintptr_t v; SHZ_TEB_READ(SHZ_ARCH(0x30, 0x18), v); return v; }
static inline uintptr_t shz_peb(void) { uintptr_t v; SHZ_TEB_READ(SHZ_ARCH(0x60, 0x30), v); return v; }
static inline DWORD shz_last_error(void) { DWORD v; SHZ_TEB_READ(SHZ_ARCH(0x68, 0x34), v); return v; }
static inline void shz_set_last_error(DWORD e)
{
    __asm__ volatile("movl %0, %%" SHZ_TEB_SEG ":%c1" : : "r"(e), "i"(SHZ_ARCH(0x68, 0x34)) : "memory");
}
static inline DWORD shz_tid(void) { DWORD v; SHZ_TEB_READ(SHZ_ARCH(0x48, 0x24), v); return v; }
static inline DWORD shz_pid(void) { DWORD v; SHZ_TEB_READ(SHZ_ARCH(0x40, 0x20), v); return v; }

/* ---- native system calls (ntdll exports; implemented in the generated stubs) ---- */
NTSTATUS NTAPI NtTerminateProcess(HANDLE, NTSTATUS);
NTSTATUS NTAPI NtTerminateThread(HANDLE, NTSTATUS);
NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, PVOID, PVOID, SHZ_IO_STATUS_BLOCK *, const void *, ULONG, PLARGE_INTEGER, PULONG);
NTSTATUS NTAPI NtReadFile(HANDLE, HANDLE, PVOID, PVOID, SHZ_IO_STATUS_BLOCK *, void *, ULONG, PLARGE_INTEGER, PULONG);
NTSTATUS NTAPI NtCreateFile(PHANDLE, ACCESS_MASK, SHZ_OBJECT_ATTRIBUTES *, SHZ_IO_STATUS_BLOCK *, PLARGE_INTEGER, ULONG,
                            ULONG, ULONG, ULONG, PVOID, ULONG);
NTSTATUS NTAPI NtClose(HANDLE);
NTSTATUS NTAPI NtAllocateVirtualMemory(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
NTSTATUS NTAPI NtFreeVirtualMemory(HANDLE, PVOID *, PSIZE_T, ULONG);
NTSTATUS NTAPI NtProtectVirtualMemory(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
NTSTATUS NTAPI NtCreateThreadEx(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
NTSTATUS NTAPI NtWaitForSingleObject(HANDLE, BOOLEAN, PLARGE_INTEGER);
NTSTATUS NTAPI NtWaitForMultipleObjects(ULONG, HANDLE *, ULONG, BOOLEAN, PLARGE_INTEGER);
NTSTATUS NTAPI NtCreateEvent(PHANDLE, ACCESS_MASK, SHZ_OBJECT_ATTRIBUTES *, ULONG, BOOLEAN);
NTSTATUS NTAPI NtSetEvent(HANDLE, PLONG);
NTSTATUS NTAPI NtResetEvent(HANDLE, PLONG);
NTSTATUS NTAPI NtCreateMutant(PHANDLE, ACCESS_MASK, SHZ_OBJECT_ATTRIBUTES *, BOOLEAN);
NTSTATUS NTAPI NtReleaseMutant(HANDLE, PLONG);
NTSTATUS NTAPI NtCreateSemaphore(PHANDLE, ACCESS_MASK, SHZ_OBJECT_ATTRIBUTES *, LONG, LONG);
NTSTATUS NTAPI NtReleaseSemaphore(HANDLE, LONG, PLONG);
NTSTATUS NTAPI NtDelayExecution(BOOLEAN, PLARGE_INTEGER);
NTSTATUS NTAPI NtQuerySystemTime(PLARGE_INTEGER);
NTSTATUS NTAPI NtQueryPerformanceCounter(PLARGE_INTEGER, PLARGE_INTEGER);
NTSTATUS NTAPI NtYieldExecution(void);
NTSTATUS NTAPI NtQueryInformationProcess(HANDLE, ULONG, PVOID, ULONG, PULONG);
NTSTATUS NTAPI NtQueryInformationThread(HANDLE, ULONG, PVOID, ULONG, PULONG);
NTSTATUS NTAPI NtContinue(PCONTEXT, BOOLEAN);
NTSTATUS NTAPI NtRaiseException(PEXCEPTION_RECORD, PCONTEXT, BOOLEAN);
NTSTATUS NTAPI NtDuplicateObject(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
NTSTATUS NTAPI NtQueryInformationFile(HANDLE, SHZ_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
NTSTATUS NTAPI NtSetInformationFile(HANDLE, SHZ_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
NTSTATUS NTAPI NtOpenFile(PHANDLE, ACCESS_MASK, SHZ_OBJECT_ATTRIBUTES *, SHZ_IO_STATUS_BLOCK *, ULONG, ULONG);
NTSTATUS NTAPI NtQueryDirectoryFile(HANDLE, HANDLE, PVOID, PVOID, SHZ_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG, BOOLEAN,
                                    SHZ_UNICODE_STRING *, BOOLEAN);
NTSTATUS NTAPI NtSetInformationThread(HANDLE, ULONG, PVOID, ULONG);
NTSTATUS NTAPI NtCreateProcessEx(PHANDLE, PHANDLE, SHZ_UNICODE_STRING *, SHZ_UNICODE_STRING *, SHZ_UNICODE_STRING *);
NTSTATUS NTAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
NTSTATUS NTAPI NtLoadImage(SHZ_UNICODE_STRING *, PULONG64, ULONG, SHZ_UNICODE_STRING *);   /* name, base, flags, dirs (ldr_search.c) */
#include "shz_loader_protocol.h"
NTSTATUS NTAPI NtShzLoaderControl(ULONG, PVOID, shz_ldr_retire_buffer *, ULONG);
NTSTATUS NTAPI NtShzLoaderCommit(ULONG64);
NTSTATUS NTAPI NtShzDebugPrint(const char *, ULONG);
NTSTATUS NTAPI NtShzEvidence(ULONG, ULONG64);
NTSTATUS NTAPI NtCreateTimer(PHANDLE, ACCESS_MASK, PVOID, ULONG);
NTSTATUS NTAPI NtSetTimer(HANDLE, PLARGE_INTEGER, PVOID, PVOID, BOOLEAN, LONG, PBOOLEAN);
NTSTATUS NTAPI NtCancelTimer(HANDLE, PBOOLEAN);
NTSTATUS NTAPI NtWaitForAlertByThreadId(PVOID, PLARGE_INTEGER);
NTSTATUS NTAPI NtAlertThreadByThreadId(ULONG_PTR);
NTSTATUS NTAPI NtQueryVolumeInformationFile(HANDLE, SHZ_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
NTSTATUS NTAPI NtLockFile(HANDLE, HANDLE, PVOID, PVOID, SHZ_IO_STATUS_BLOCK *, PLARGE_INTEGER, PLARGE_INTEGER, ULONG, BOOLEAN, BOOLEAN);
NTSTATUS NTAPI NtUnlockFile(HANDLE, SHZ_IO_STATUS_BLOCK *, PLARGE_INTEGER, PLARGE_INTEGER, ULONG);
NTSTATUS NTAPI NtCancelIoFile(HANDLE, SHZ_IO_STATUS_BLOCK *);
NTSTATUS NTAPI NtGetContextThread(HANDLE, PCONTEXT);
/* kernel32 support calls (kernel64/sysk32_proc.c; the class numbers are the kernel's K32Q_* / K32S_*) */
NTSTATUS NTAPI NtShzQueryK32(ULONG cls, HANDLE h, PVOID buf, ULONG len, PULONG ret);
NTSTATUS NTAPI NtShzSetK32(ULONG cls, HANDLE h, PVOID buf, ULONG len);
#define K32Q_THREAD_TIMES 1         /* {create FILETIME, exit FILETIME, kernel 100ns, user 100ns, cycles} (5 x ULONG64) */
#define K32Q_PROCESS_TIMES 2        /* same layout, all threads of the process (exited ones included) */
#define K32Q_PROCESS_INFO 3         /* ULONG {handles, threads, pid, parent pid, priority class, 0} */
#define K32Q_PROCESS_LIST 4         /* array of {ULONG pid, ppid, threads, priority class; char name[32]} */
#define K32Q_MODULE_LIST 5          /* h = process id (0: caller): array of {ULONG64 base, size; char name[48]; char path[128]} */
#define K32Q_SYSTEM_PERF 7          /* {total pages, free pages, commit, peak commit, kernel heap total, used; ULONG procs, threads, handles, 0} */
#define K32Q_PROCESS_MEMORY 8       /* ULONG64 {page faults, working set, peak working set, private bytes, peak private bytes} */
#define K32Q_WORKING_SET_EX 9       /* in/out array of PSAPI_WORKING_SET_EX_INFORMATION */
#define K32Q_IMAGE_PATH 10          /* the executable's path on C: as a NUL-terminated byte string */
#define K32Q_FIRMWARE 11            /* ULONG FIRMWARE_TYPE */
#define K32Q_THREAD_SETTINGS 12     /* ULONG {priority boost disabled, memory priority, power throttling control, state} */
#define K32Q_PROCESS_SETTINGS 13    /* ULONG {memory priority, power throttling control, state} */
#define K32Q_CPU_CLOCK 14           /* ULONG64 time-stamp counter rate in Hz, measured by the kernel against its tick */
#define K32Q_SAME_OBJECT 15         /* h = first handle, buffer = HANDLE second: STATUS_SUCCESS or STATUS_NOT_SAME_OBJECT */
#define K32Q_THREAD_NAME 16         /* thread handle: the SetThreadDescription text (UTF-16, no terminator), *ret = its bytes */
#define K32Q_PROCESS_QUERY_ACCESS 17 /* process QUERY_INFORMATION: zero payload, optional *ret = 0 */
#define K32Q_MAPPED_FILE_PATH 18    /* process QUERY_INFORMATION: address in, retained PID and loaded-image path out */
#define K32Q_THREAD_SETTINGS_STRICT 19 /* same16B settings as12, requires full THREAD_QUERY_INFORMATION */
typedef struct { ULONG64 address; ULONG pid, reserved; char path[256]; } SHZ_K32_MAPPED_FILE_PATH;
typedef char shz_k32_mapped_file_path_size[(sizeof(SHZ_K32_MAPPED_FILE_PATH) == 272) ? 1 : -1];
#define K32S_PRIORITY_CLASS 1       /* ULONG class value (process handle) */
#define K32S_THREAD_BOOST 2         /* ULONG disable (thread handle) */
#define K32S_THREAD_MEM_PRIORITY 3  /* ULONG 1..5 (thread handle) */
#define K32S_DISCARD 4              /* ULONG64 {base, size}: contents discarded, pages stay committed */
#define K32S_LOCK 5                 /* ULONG64 {base, size}: VirtualLock */
#define K32S_UNLOCK 6               /* ULONG64 {base, size}: VirtualUnlock */
#define K32S_PREFETCH 7             /* ULONG64 {base, size}: fault committed pages in */
#define K32S_THREAD_POWER 8         /* ULONG {control mask, state mask} (thread handle) */
#define K32S_PROCESS_MEM_PRIORITY 9 /* ULONG 1..5 (process handle) */
#define K32S_PROCESS_POWER 10       /* ULONG {control mask, state mask} (process handle) */
#define K32S_SUSPEND_PROCESS 11     /* every thread of the process (NtSuspendProcess) */
#define K32S_RESUME_PROCESS 12      /* NtResumeProcess */
#define K32S_THREAD_NAME 13         /* thread handle: UTF-16 text without terminator (len 0 clears); > 65534 bytes is INVALID_PARAMETER */
#define K32S_PROCESS_AFFINITY 14    /* process SET_INFORMATION: exact ULONG64 mask; CPU0 mask 1 only */

/* advapi32 support calls 0x9d-0x9e (kernel64/sysk32_sec.c; operation codes as in kernel64/ntsys.h) */
NTSTATUS NTAPI NtShzToken(ULONG_PTR op, ULONG_PTR, ULONG_PTR, ULONG_PTR);
NTSTATUS NTAPI NtShzSecurityObject(ULONG_PTR op, ULONG_PTR handle, ULONG_PTR buf, ULONG_PTR len, ULONG_PTR pneeded);
/* the NT names (ntdll/ntobj.c) */
NTSTATUS NTAPI NtOpenProcessToken(HANDLE, ACCESS_MASK, PHANDLE);
NTSTATUS NTAPI NtOpenProcessTokenEx(HANDLE, ACCESS_MASK, ULONG, PHANDLE);
NTSTATUS NTAPI NtOpenThreadToken(HANDLE, ACCESS_MASK, BOOLEAN, PHANDLE);
NTSTATUS NTAPI NtOpenThreadTokenEx(HANDLE, ACCESS_MASK, BOOLEAN, ULONG, PHANDLE);
NTSTATUS NTAPI NtDuplicateToken(HANDLE, ACCESS_MASK, SHZ_OBJECT_ATTRIBUTES *, BOOLEAN, ULONG, PHANDLE);
NTSTATUS NTAPI NtSuspendProcess(HANDLE);
NTSTATUS NTAPI NtResumeProcess(HANDLE);
#define SHZ_TOK_OPEN_PROCESS 1
#define SHZ_TOK_OPEN_THREAD 2
#define SHZ_TOK_QUERY 3
#define SHZ_TOK_SET 4
#define SHZ_TOK_DUPLICATE 5
#define SHZ_TOK_IMPERSONATE 6
#define SHZ_TOKF_INTEGRITY 1
#define SHZ_TOKF_SESSION 2
#define SHZ_TOKF_PRIVS 3
#define SHZ_SOB_QUERY 1
#define SHZ_SOB_SET 2
/* Token data the kernel keeps (advapi32 renders the Windows information classes from it). */
typedef struct shz_token_info {
    ULONG type, imp_level, integrity_rid, flags;
    ULONG64 id, modified_id, auth_id;
    ULONG session, elevation_type;
    ULONG64 owner_pid;
} shz_token_info;

#define CURRENT_PROCESS ((HANDLE)(LONG_PTR)-1)
#define CURRENT_THREAD ((HANDLE)(LONG_PTR)-2)

/* Loader database layout published by Kernel64 (see kernel64/ldr.c). */
#define SHZ_LDR_NEEDS_INIT 0x1u
#define SHZ_LDR_IMAGE_DLL 0x4u
#define SHZ_LDR_CALLBACK_ACTIVE 0x80000000u /* private: a loader callback must return before retirement */
#define SHZ_LDR_DETACH_CALLED 0x40000000u   /* private: interrupted retirement must never detach twice */
#define SHZ_LDR_RETIRING 0x20000000u
#define SHZ_LDR_AWAITING_TURN 0x10000000u   /* private: a static import the running initialisation loop will reach */
typedef struct _SHZ_LDR_ENTRY {
    LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
#ifndef __i386__
    ULONG pad0;                          /* x86 has FullDllName right after SizeOfImage (0x24) */
#endif
    SHZ_UNICODE_STRING FullDllName;
    SHZ_UNICODE_STRING BaseDllName;
    ULONG Flags;
    USHORT LoadCount, TlsIndex;
} SHZ_LDR_ENTRY;
typedef struct _SHZ_PEB_LDR_DATA {
    ULONG Length; BOOLEAN Initialized; PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList;
} SHZ_PEB_LDR_DATA;
#ifdef __i386__
_Static_assert(__builtin_offsetof(SHZ_LDR_ENTRY, BaseDllName) == 0x2c && __builtin_offsetof(SHZ_LDR_ENTRY, Flags) == 0x34, "x86 loader entry");
_Static_assert(__builtin_offsetof(SHZ_PEB_LDR_DATA, InLoadOrderModuleList) == 0x0c, "x86 loader data");
#else
_Static_assert(__builtin_offsetof(SHZ_LDR_ENTRY, BaseDllName) == 0x58 && __builtin_offsetof(SHZ_LDR_ENTRY, Flags) == 0x68, "x64 loader entry");
#endif

/* PEB fields we use (documented offsets). */
#define PEB_IMAGE_BASE(peb) (*(PVOID *)((uintptr_t)(peb) + SHZ_ARCH(0x10, 0x08)))
#define PEB_LDR(peb) (*(SHZ_PEB_LDR_DATA **)((uintptr_t)(peb) + SHZ_ARCH(0x18, 0x0c)))
#define PEB_PARAMS(peb) (*(PUCHAR *)((uintptr_t)(peb) + SHZ_ARCH(0x20, 0x10)))
#define PEB_PROCESS_HEAP(peb) (*(PVOID *)((uintptr_t)(peb) + SHZ_ARCH(0x30, 0x18)))
#define PEB_LOADER_LOCK(peb) (*(PVOID *)((uintptr_t)(peb) + SHZ_ARCH(0x110, 0xa0)))
#define PEB_OS_MAJOR(peb) (*(ULONG *)((uintptr_t)(peb) + SHZ_ARCH(0x118, 0xa4)))
#define PEB_OS_MINOR(peb) (*(ULONG *)((uintptr_t)(peb) + SHZ_ARCH(0x11c, 0xa8)))
#define PEB_OS_BUILD(peb) (*(USHORT *)((uintptr_t)(peb) + SHZ_ARCH(0x120, 0xac)))
#define PEB_OS_CSD(peb) (*(const WORD *)((uintptr_t)(peb) + SHZ_ARCH(0x122, 0xae)))

/* RTL_USER_PROCESS_PARAMETERS fields. */
#define PP_CWD_LENGTH SHZ_ARCH(0x38, 0x24)
#define PP_CWD_BUFFER SHZ_ARCH(0x40, 0x28)
#define PP_STDIN SHZ_ARCH(0x20, 0x18)
#define PP_STDOUT SHZ_ARCH(0x28, 0x1c)
#define PP_STDERR SHZ_ARCH(0x30, 0x20)
#define PP_COMMAND_LINE_BUFFER SHZ_ARCH(0x78, 0x44)
#define PP_ENVIRONMENT SHZ_ARCH(0x80, 0x48)
#define PEB_OS_PLATFORM(peb) (*(ULONG *)((uintptr_t)(peb) + SHZ_ARCH(0x124, 0xb0)))

/* ntdll internals shared between its translation units. */
void ShzInitHeap(void);
PVOID NTAPI RtlAllocateHeap(PVOID heap, ULONG flags, SIZE_T size);
BOOLEAN NTAPI RtlFreeHeap(PVOID heap, ULONG flags, PVOID p);
SIZE_T NTAPI RtlSizeHeap(PVOID heap, ULONG flags, PVOID p);
PVOID NTAPI RtlReAllocateHeap(PVOID heap, ULONG flags, PVOID p, SIZE_T size);
/* The process heap handle lives in PEB.ProcessHeap; ntdll publishes it there, every module reads it from there. */
static inline PVOID ShzProcessHeap(void) { return PEB_PROCESS_HEAP(shz_peb()); }
ULONG NTAPI RtlNtStatusToDosError(NTSTATUS status);
void ShzRunInitRoutines(int reason, void *reserved);
void ShzRunThreadAttach(int reason);
void ShzDebugLine(const char *s);
__attribute__((noreturn)) VOID NTAPI RtlExitUserProcess(NTSTATUS);
__attribute__((noreturn)) VOID NTAPI RtlExitUserThread(NTSTATUS);
void ShzEvidence(unsigned slot, unsigned long long v);
#endif
