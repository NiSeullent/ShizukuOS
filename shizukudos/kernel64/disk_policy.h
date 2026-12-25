/* SPDX-License-Identifier: GPL-2.0-only
 * Which volumes Kernel64 may write to on its own. A real PC carries other systems' partitions: the
 * EFI system partition, Windows recovery, a Linux root. Those are mounted read-only. */
#ifndef SHZ_DISK_POLICY_H
#define SHZ_DISK_POLICY_H

/* FAT: whole-device volumes, plain MBR FAT types and GPT "Microsoft basic data" are data volumes.
 * The EFI system partition, hidden/recovery/vendor types and unknown GUIDs are not. */
static inline int shz_fat_writable(int is_partition, unsigned mbr_type, const unsigned char type_guid[16])
{
    static const unsigned char basic_data[16] = {0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44,
                                                 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7};
    unsigned i;
    if (!is_partition) return 1;
    if (mbr_type == 0xee) {                                     /* GPT: blk.c keeps the type GUID */
        for (i = 0; i < 16; ++i)
            if (type_guid[i] != basic_data[i]) return 0;
        return 1;
    }
    return mbr_type == 0x01 || mbr_type == 0x04 || mbr_type == 0x06 || mbr_type == 0x0b || mbr_type == 0x0c ||
           mbr_type == 0x0e;
}

/* ext4: only ShizukuFS volumes, which the installer and mkfs label "SHZ..." (superblock s_volume_name). */
static inline int shz_ext_writable(const unsigned char label[16])
{
    return label[0] == 'S' && label[1] == 'H' && label[2] == 'Z';
}
#endif
