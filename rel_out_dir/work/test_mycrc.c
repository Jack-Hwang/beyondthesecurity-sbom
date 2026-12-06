/* generated linkage test for mycrc: every API symbol resolves and has an address */
#include "mycrc_cr.h"
#include <stdio.h>

int main(void) {
    int fail = 0;
    const void *syms[] = { (const void *)&my_crc8 };
    for (unsigned i = 0; i < sizeof syms / sizeof syms[0]; i++) if (!syms[i]) fail++;
    printf("contract: %d symbols, %d failed\n", 1, fail);
    return fail ? 1 : 0;
}
