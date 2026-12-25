/* SPDX-License-Identifier: GPL-2.0-only
 * Which partitions Kernel64 mounts for writing (kernel64/disk_policy.h). */
#include <stdio.h>
#include "../kernel64/disk_policy.h"

static int failures;
#define CHECK(x) do { if (!(x)) { printf("FAIL %s\n", #x); ++failures; } } while (0)

int main(void)
{
    static const unsigned char none[16] = {0};
    static const unsigned char basic[16] = {0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44,
                                            0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7};
    static const unsigned char esp[16] = {0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
                                          0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b};
    static const unsigned char recovery[16] = {0xa4, 0xbb, 0x94, 0xde, 0xd1, 0x06, 0x40, 0x4d,
                                               0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac};
    CHECK(shz_fat_writable(0, 0, none));                 /* superfloppy USB stick */
    CHECK(shz_fat_writable(1, 0xee, basic));             /* GPT data partition */
    CHECK(shz_fat_writable(1, 0x0c, none));              /* MBR FAT32 */
    CHECK(!shz_fat_writable(1, 0xee, esp));              /* EFI system partition */
    CHECK(!shz_fat_writable(1, 0xee, recovery));         /* Windows recovery */
    CHECK(!shz_fat_writable(1, 0xee, none));
    CHECK(!shz_fat_writable(1, 0xef, none));             /* MBR EFI system partition */
    CHECK(!shz_fat_writable(1, 0x27, none));             /* hidden recovery */
    CHECK(!shz_fat_writable(1, 0x1c, none));             /* hidden FAT32 */
    CHECK(shz_ext_writable((const unsigned char *)"SHZSYS\0\0\0\0\0\0\0\0\0\0"));
    CHECK(shz_ext_writable((const unsigned char *)"SHZSFS\0\0\0\0\0\0\0\0\0\0"));
    CHECK(!shz_ext_writable((const unsigned char *)"ubuntu-root\0\0\0\0\0"));
    CHECK(!shz_ext_writable(none));
    printf("disk policy: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
