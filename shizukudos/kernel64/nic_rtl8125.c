/* SPDX-License-Identifier: GPL-2.0-only
 * Placeholder so the driver table links; the implementation replaces this file.
 */
#include "nic.h"

static int no_match(const pci_dev_t *d) { (void)d; return 0; }

const nic_ops_t nic_ops_rtl8125 = { .name = "shz-rtl8125", .match = no_match };
