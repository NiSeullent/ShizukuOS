/* SPDX-License-Identifier: GPL-2.0-only
 * Rtl bitmap and seconds-since-epoch helpers, as documented for ntdll (RTL_BITMAP is {SizeOfBitMap, Buffer}). */
#include "nt.h"

typedef struct {
    ULONG SizeOfBitMap;
    ULONG *Buffer;
} SHZ_BITMAP;

SHZ_EXPORT VOID NTAPI RtlInitializeBitMap(SHZ_BITMAP *map, ULONG *buffer, ULONG bits)
{
    map->SizeOfBitMap = bits;
    map->Buffer = buffer;
}

static void bits_apply(SHZ_BITMAP *map, ULONG start, ULONG count, int set)
{
    ULONG i;
    if (start >= map->SizeOfBitMap) return;
    if (count > map->SizeOfBitMap - start) count = map->SizeOfBitMap - start;
    for (i = start; i < start + count; ++i) {
        if (set) map->Buffer[i / 32] |= 1u << (i % 32);
        else map->Buffer[i / 32] &= ~(1u << (i % 32));
    }
}

static BOOLEAN bits_are(const SHZ_BITMAP *map, ULONG start, ULONG count, ULONG want)
{
    ULONG i;
    if (!count || start >= map->SizeOfBitMap || count > map->SizeOfBitMap - start) return FALSE;
    for (i = start; i < start + count; ++i)
        if (((map->Buffer[i / 32] >> (i % 32)) & 1) != want) return FALSE;
    return TRUE;
}

SHZ_EXPORT VOID NTAPI RtlSetBits(SHZ_BITMAP *map, ULONG start, ULONG count)
{
    bits_apply(map, start, count, 1);
}

SHZ_EXPORT VOID NTAPI RtlClearBits(SHZ_BITMAP *map, ULONG start, ULONG count)
{
    bits_apply(map, start, count, 0);
}

SHZ_EXPORT BOOLEAN NTAPI RtlAreBitsSet(const SHZ_BITMAP *map, ULONG start, ULONG count)
{
    return bits_are(map, start, count, 1);
}

SHZ_EXPORT BOOLEAN NTAPI RtlAreBitsClear(const SHZ_BITMAP *map, ULONG start, ULONG count)
{
    return bits_are(map, start, count, 0);
}

/* 100 ns ticks between 1601-01-01 and 1970-01-01 */
#define SHZ_EPOCH_1970 116444736000000000LL

SHZ_EXPORT BOOLEAN NTAPI RtlTimeToSecondsSince1970(const LARGE_INTEGER *time, ULONG *seconds)
{
    LONGLONG s = (time->QuadPart - SHZ_EPOCH_1970) / 10000000;
    if (time->QuadPart < SHZ_EPOCH_1970 || s > 0xffffffffLL) return FALSE;
    *seconds = (ULONG)s;
    return TRUE;
}

SHZ_EXPORT VOID NTAPI RtlSecondsSince1970ToTime(ULONG seconds, LARGE_INTEGER *time)
{
    time->QuadPart = SHZ_EPOCH_1970 + (LONGLONG)seconds * 10000000;
}

typedef struct { USHORT Length, MaximumLength; char *Buffer; } SHZ_ASTR;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } SHZ_USTR;
NTSTATUS NTAPI RtlAnsiStringToUnicodeString(SHZ_USTR *, const SHZ_ASTR *, BOOLEAN);

/* A freshly allocated (process heap) UTF-16 copy of an ANSI string, freed with RtlFreeUnicodeString. */
SHZ_EXPORT BOOLEAN NTAPI RtlCreateUnicodeStringFromAsciiz(SHZ_USTR *out, const char *src)
{
    SHZ_ASTR ansi;
    ULONG n = 0;
    while (src[n] && n < 0xfffe) ++n;
    if (src[n]) return FALSE;
    ansi.Length = (USHORT)n;
    ansi.MaximumLength = (USHORT)(n + 1);
    ansi.Buffer = (char *)src;
    return RtlAnsiStringToUnicodeString(out, &ansi, TRUE) >= 0;
}
