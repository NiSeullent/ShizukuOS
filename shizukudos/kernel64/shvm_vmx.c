/* SPDX-License-Identifier: GPL-2.0-only
 * ShizukuVM on Intel VT-x. */
#include "shvm.h"

const shvm_backend_t *shvm_vmx_probe(uint32_t *reason)
{
    (void)reason;
    return 0;
}
