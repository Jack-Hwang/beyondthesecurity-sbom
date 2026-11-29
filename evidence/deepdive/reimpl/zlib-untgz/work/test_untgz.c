/* generated linkage test for untgz: every API symbol resolves and has an address */
#include "untgz_cr.h"
#include <stdio.h>

int main(void) {
    int fail = 0;
    const void *syms[] = { (const void *)&error, (const void *)&TGZfname, (const void *)&TGZnotfound, (const void *)&getoct, (const void *)&strtime, (const void *)&setfiletime, (const void *)&push_attr, (const void *)&restore_attr, (const void *)&ExprMatch, (const void *)&makedir, (const void *)&matchname, (const void *)&tar, (const void *)&help };
    for (unsigned i = 0; i < sizeof syms / sizeof syms[0]; i++) if (!syms[i]) fail++;
    printf("contract: %d symbols, %d failed\n", 13, fail);
    return fail ? 1 : 0;
}
