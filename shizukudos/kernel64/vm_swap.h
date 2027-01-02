/* SPDX-License-Identifier: GPL-2.0-only
 * Memory compressor: the swap stage that stays in RAM (vm_swap.c). Idle private pages are compressed into a pool and
 * their page table entries remember where; a fault brings them back. */
#ifndef K64_VM_SWAP_H
#define K64_VM_SWAP_H
#include <stdint.h>

/* A not-present entry with this software bit holds (slot handle << 12). vm_map() refuses to overwrite it. */
#define PT_SWAPPED (1ull << 9)

int vm_swapped(uint64_t pml4, uint64_t va);                     /* 1: the page at va is in the compressor */
int vm_swap_in(uint64_t pml4, uint64_t va, uint64_t flags);    /* 0 ok, -1 no memory or not swapped */
void zswap_free(uint64_t handle);                               /* drops one compressed page */
uint64_t vm_reclaim(uint64_t pages);                            /* compresses idle pages; returns how many frames */
void vm_keep_reserve(void);                                        /* call without address space locks, before allocating */
void k64_pageout_start(void);                                   /* allocates the pool tables and starts the thread */
#endif
