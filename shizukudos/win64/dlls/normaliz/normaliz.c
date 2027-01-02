/* SPDX-License-Identifier: GPL-2.0-only
 * normaliz.dll: the IDN conversions, which live in kernel32 here (module.json forwards the names). */
int __stdcall DllMain(void *module, unsigned long reason, void *reserved)
{
    (void)module; (void)reason; (void)reserved;
    return 1;
}
