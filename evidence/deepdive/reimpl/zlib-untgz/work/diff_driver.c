/* generated differential driver: original vs clean-room implementation, same inputs */
#include "untgz_cr.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

extern void orig_error(const char *msg);
extern char * orig_TGZfname(const char *arcname);
extern void orig_TGZnotfound(const char *arcname);
extern int orig_getoct(char *p, int width);
extern char * orig_strtime(time_t *t);
extern int orig_setfiletime(char *fname, time_t ftime);
extern int orig_ExprMatch(char *string, char *expr);
extern int orig_makedir(char *newdir);
extern void orig_help(int exitval);
static const unsigned char pool[] = {165,77,202,24,37,48,187,29,109,19,44,222,214,35,123,46,217,30,63,114,31,203,25,113,23,68,148,214,73,60,157,92,52,96,190,49,32,30,105,254,218,160,238,232,185,153,127,92,124,41,153,253,175,229,147,37,60,214,84,175,77,250,215,20,39,160,174,179,254,233,35,47,138,242,33,31,158,228,145,197,177,11,236,181,86,59,252,30,111,147,66,126,203,200,254,41,85,229,205,142,70,220,142,212,183,194,118,77,42,90,77,118,119,6,248,93,134,144,2,74,214,189,163,64,27,233,200,203,204,201,53,246,205,31,97,34,106,225,83,56,174,26,52,0,77,51,186,13,36,106,192,76,129,177,186,242,62,59,249,238,245,247,159,43,73,52,175,135,245,82,11,105,185,75,13,152,46,133,187,85,182,114,168,114,99,122,205,116,102,252,182,14,14,143,241,132,99,176,228,178,186,41,112,52,116,240,100,172,104,247,0,245,176,43,61,198,102,244,91,222,170,44,202,237,205,43,81,87,65,14,77,238,74,242,179,79,67,10,7,52,71,222,99,108,14,128,108,149,123,166,132,214,67,31,181,234,215,66,77,9,225,93,2,76,88,72,242,61,31,166,247,54,29,127,97,141,21,50,231,14,32,226,166,102,141,231,244,126,132,103,229,70,213,62,200,226,161,37,123,219,37,108,155,62,79,187,73,129,70,239,112,48,203,249,83,114,82,220,206,173,215,100,182,163,47,187,9,173,234,225,9,196,169,151,32,57,117,53,43,135,139,20,92,138,66,216,132,207,76,253,167,45,142,29,93,217,37,137,8,45,133,42,113,34,135,62,232,5,173,213,137,66,22,122,56,82,134,25,92,103,159,156,105,148,228,91,138,177,9,128,18,7,9,97,243,125,228,54,221,253,201,157,110,117,175,101,71,207,177,27,66,7,36,130,220,83,28,43,195,144,124,150,23,235,94,80,137,228,1,134,186,168,165,125,17,158,111,182,93,0,171,195,42,243,142,102,127,2,46,135,45,73,204,21,201,11,153,155,119,43,79,199,166,253,76,145,74,22,219,71,8,117,43,15,21,68,184,53,192,231,25,9,125,250,135,1,233,35,47,33,242,129,38,135,120,105,118,235,252,195,39,245,147,23,101,39,75,169,130,155,68,6};
static int total = 0, mism = 0;
static int shown_error = 0;
static int shown_TGZfname = 0;
static int shown_TGZnotfound = 0;
static int shown_getoct = 0;
static int shown_strtime = 0;
static int shown_setfiletime = 0;
static int shown_ExprMatch = 0;
static int shown_makedir = 0;
static int shown_help = 0;
static int first_diff(const unsigned char *a, const unsigned char *b, int n) {
    for (int i = 0; i < n; i++) if (a[i] != b[i]) return i;
    return -1;
}

int main(void) {
    { /* error #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("tab\tsep");
      error("tab\tsep");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("");
      error("");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("tab\tsep");
      error("tab\tsep");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("  42abc");
      error("  42abc");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("a");
      error("a");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"a\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("0x1f");
      error("0x1f");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"0x1f\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("tab\tsep");
      error("tab\tsep");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("  42abc");
      error("  42abc");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("9999999999999999999999");
      error("9999999999999999999999");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"9999999999999999999999\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("  42abc");
      error("  42abc");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("tab\tsep");
      error("tab\tsep");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("tab\tsep");
      error("tab\tsep");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("tab\tsep");
      error("tab\tsep");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("a");
      error("a");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"a\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("9999999999999999999999");
      error("9999999999999999999999");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"9999999999999999999999\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("0x1f");
      error("0x1f");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"0x1f\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("  42abc");
      error("  42abc");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("a");
      error("a");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"a\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("tab\tsep");
      error("tab\tsep");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("");
      error("");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("  42abc");
      error("  42abc");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("tab\tsep");
      error("tab\tsep");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("a");
      error("a");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"a\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("9999999999999999999999");
      error("9999999999999999999999");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"9999999999999999999999\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("tab\tsep");
      error("tab\tsep");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("  42abc");
      error("  42abc");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("ABCdef012");
      error("ABCdef012");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"ABCdef012\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("0x1f");
      error("0x1f");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"0x1f\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("0x1f");
      error("0x1f");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"0x1f\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("a");
      error("a");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"a\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("x=1;y=2");
      error("x=1;y=2");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"x=1;y=2\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("a");
      error("a");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"a\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("hello world");
      error("hello world");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"hello world\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("9999999999999999999999");
      error("9999999999999999999999");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"9999999999999999999999\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("  42abc");
      error("  42abc");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* error #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_error("-17");
      error("-17");
      total++; if (0) { mism++; if (shown_error < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_error++; printf("MISMATCH error(msg=\"-17\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZfname #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("hello world");
      const void *rn = (const void *)TGZfname("hello world");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"hello world\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("x=1;y=2");
      const void *rn = (const void *)TGZfname("x=1;y=2");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"x=1;y=2\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("9999999999999999999999");
      const void *rn = (const void *)TGZfname("9999999999999999999999");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"9999999999999999999999\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("  42abc");
      const void *rn = (const void *)TGZfname("  42abc");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"  42abc\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("a");
      const void *rn = (const void *)TGZfname("a");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"a\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("-17");
      const void *rn = (const void *)TGZfname("-17");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"-17\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("0x1f");
      const void *rn = (const void *)TGZfname("0x1f");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"0x1f\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("tab\tsep");
      const void *rn = (const void *)TGZfname("tab\tsep");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"tab\\tsep\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("tab\tsep");
      const void *rn = (const void *)TGZfname("tab\tsep");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"tab\\tsep\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("ABCdef012");
      const void *rn = (const void *)TGZfname("ABCdef012");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"ABCdef012\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("");
      const void *rn = (const void *)TGZfname("");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("hello world");
      const void *rn = (const void *)TGZfname("hello world");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"hello world\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("");
      const void *rn = (const void *)TGZfname("");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("tab\tsep");
      const void *rn = (const void *)TGZfname("tab\tsep");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"tab\\tsep\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("tab\tsep");
      const void *rn = (const void *)TGZfname("tab\tsep");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"tab\\tsep\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("ABCdef012");
      const void *rn = (const void *)TGZfname("ABCdef012");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"ABCdef012\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("  42abc");
      const void *rn = (const void *)TGZfname("  42abc");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"  42abc\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("hello world");
      const void *rn = (const void *)TGZfname("hello world");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"hello world\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("ABCdef012");
      const void *rn = (const void *)TGZfname("ABCdef012");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"ABCdef012\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("-17");
      const void *rn = (const void *)TGZfname("-17");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"-17\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("ABCdef012");
      const void *rn = (const void *)TGZfname("ABCdef012");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"ABCdef012\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("-17");
      const void *rn = (const void *)TGZfname("-17");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"-17\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("a");
      const void *rn = (const void *)TGZfname("a");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"a\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("-17");
      const void *rn = (const void *)TGZfname("-17");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"-17\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("");
      const void *rn = (const void *)TGZfname("");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("-17");
      const void *rn = (const void *)TGZfname("-17");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"-17\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("-17");
      const void *rn = (const void *)TGZfname("-17");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"-17\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("ABCdef012");
      const void *rn = (const void *)TGZfname("ABCdef012");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"ABCdef012\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("a");
      const void *rn = (const void *)TGZfname("a");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"a\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("0x1f");
      const void *rn = (const void *)TGZfname("0x1f");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"0x1f\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("");
      const void *rn = (const void *)TGZfname("");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("  42abc");
      const void *rn = (const void *)TGZfname("  42abc");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"  42abc\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("  42abc");
      const void *rn = (const void *)TGZfname("  42abc");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"  42abc\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("-17");
      const void *rn = (const void *)TGZfname("-17");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"-17\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("a");
      const void *rn = (const void *)TGZfname("a");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"a\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZfname #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      const void *ro = (const void *)orig_TGZfname("ABCdef012");
      const void *rn = (const void *)TGZfname("ABCdef012");
      total++; if (((ro == 0) != (rn == 0))) { mism++; if (shown_TGZfname < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZfname++; printf("MISMATCH TGZfname(arcname=\"ABCdef012\"): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("ABCdef012");
      TGZnotfound("ABCdef012");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"ABCdef012\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("x=1;y=2");
      TGZnotfound("x=1;y=2");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"x=1;y=2\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("a");
      TGZnotfound("a");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"a\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("-17");
      TGZnotfound("-17");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"-17\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("ABCdef012");
      TGZnotfound("ABCdef012");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"ABCdef012\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("  42abc");
      TGZnotfound("  42abc");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("");
      TGZnotfound("");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("  42abc");
      TGZnotfound("  42abc");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("a");
      TGZnotfound("a");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"a\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("");
      TGZnotfound("");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("  42abc");
      TGZnotfound("  42abc");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("hello world");
      TGZnotfound("hello world");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"hello world\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("0x1f");
      TGZnotfound("0x1f");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"0x1f\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("  42abc");
      TGZnotfound("  42abc");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("ABCdef012");
      TGZnotfound("ABCdef012");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"ABCdef012\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("9999999999999999999999");
      TGZnotfound("9999999999999999999999");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"9999999999999999999999\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("-17");
      TGZnotfound("-17");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"-17\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("0x1f");
      TGZnotfound("0x1f");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"0x1f\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("-17");
      TGZnotfound("-17");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"-17\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("ABCdef012");
      TGZnotfound("ABCdef012");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"ABCdef012\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("");
      TGZnotfound("");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("ABCdef012");
      TGZnotfound("ABCdef012");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"ABCdef012\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("9999999999999999999999");
      TGZnotfound("9999999999999999999999");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"9999999999999999999999\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("9999999999999999999999");
      TGZnotfound("9999999999999999999999");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"9999999999999999999999\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("0x1f");
      TGZnotfound("0x1f");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"0x1f\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("a");
      TGZnotfound("a");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"a\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("");
      TGZnotfound("");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("ABCdef012");
      TGZnotfound("ABCdef012");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"ABCdef012\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("tab\tsep");
      TGZnotfound("tab\tsep");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("x=1;y=2");
      TGZnotfound("x=1;y=2");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"x=1;y=2\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("hello world");
      TGZnotfound("hello world");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"hello world\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("  42abc");
      TGZnotfound("  42abc");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"  42abc\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("tab\tsep");
      TGZnotfound("tab\tsep");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"tab\\tsep\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("");
      TGZnotfound("");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("9999999999999999999999");
      TGZnotfound("9999999999999999999999");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"9999999999999999999999\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* TGZnotfound #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_TGZnotfound("hello world");
      TGZnotfound("hello world");
      total++; if (0) { mism++; if (shown_TGZnotfound < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_TGZnotfound++; printf("MISMATCH TGZnotfound(arcname=\"hello world\"): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* getoct #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)8LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)8LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=8): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)1000LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)1000LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=1000): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)255LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)255LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)100LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)100LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=100): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)32LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)32LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=32): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)32LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)32LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=32): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)31LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)31LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)2147483647LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)2147483647LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=2147483647): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)31LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)31LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)128LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)128LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=128): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)2147483647LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)2147483647LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=2147483647): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)16LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)16LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)32LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)32LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=32): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)1000LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)1000LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=1000): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)32768LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)32768LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=32768): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)-2147483648LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)-2147483648LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=2147483648): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)128LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)128LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=128): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)3LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)3LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)8LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)8LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=8): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)2147483647LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)2147483647LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=2147483647): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)8LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)8LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=8): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)2LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)2LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=2): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)15LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)15LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=15): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)32767LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)32767LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=32767): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)1000LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)1000LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=1000): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)32768LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)32768LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=32768): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)16LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)16LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)256LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)256LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=256): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)100LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)100LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=100): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)256LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)256LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=256): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)255LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)255LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)7LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)7LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=7): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)32768LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)32768LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=32768): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)15LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)15LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=15): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)16LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)16LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)2LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)2LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=2): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #36 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)8LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)8LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=8): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #37 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)100LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)100LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=100): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #38 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)32768LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)32768LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=32768): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #39 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)2LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)2LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=2): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #40 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)100LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)100LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=100): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #41 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)16LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)16LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #42 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)127LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)127LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=127): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #43 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)31LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)31LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #44 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)65535LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)65535LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #45 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)15LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)15LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=15): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #46 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)0LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)0LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* getoct #47 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_getoct((char *)ob, (int)255LL);
      unsigned long long rn = (unsigned long long)getoct((char *)nb, (int)255LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_getoct < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_getoct++; printf("MISMATCH getoct(p=outbuf, width=255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* strtime #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 1, sn0 = 1;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 255, sn0 = 255;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 255, sn0 = 255;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 0, sn0 = 0;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 255, sn0 = 255;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 255, sn0 = 255;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 1, sn0 = 1;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 1, sn0 = 1;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 0, sn0 = 0;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 255, sn0 = 255;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 1, sn0 = 1;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 255, sn0 = 255;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 0, sn0 = 0;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 1, sn0 = 1;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 0, sn0 = 0;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 0, sn0 = 0;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 0, sn0 = 0;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 65535, sn0 = 65535;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 1, sn0 = 1;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 0, sn0 = 0;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 1, sn0 = 1;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 1, sn0 = 1;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* strtime #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      time_t so0 = 1, sn0 = 1;
      const void *ro = (const void *)orig_strtime(&so0);
      const void *rn = (const void *)strtime(&sn0);
      total++; if (((ro == 0) != (rn == 0)) || (so0 != sn0)) { mism++; if (shown_strtime < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_strtime++; printf("MISMATCH strtime(t=&1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", (unsigned long long)(ro != 0), (unsigned long long)(rn != 0), di, ob_b, nb_b); } }
    }
    { /* setfiletime #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32767LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32767LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32767): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)2147483648LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)2147483648LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=2147483648): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)3LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)3LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)4294967295LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)4294967295LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=4294967295): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)2147483647LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)2147483647LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=2147483647): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)256LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)256LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=256): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)2LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)2LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=2): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32768LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32768LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32768): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)1LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)1LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)0LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)0LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)7LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)7LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=7): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)16LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)16LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)65535LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)65535LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)1LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)1LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)2147483647LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)2147483647LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=2147483647): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)4294967295LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)4294967295LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=4294967295): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)7LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)7LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=7): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)2147483647LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)2147483647LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=2147483647): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)31LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)31LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32767LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32767LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32767): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)2147483647LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)2147483647LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=2147483647): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)255LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)255LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=255): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)4294967295LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)4294967295LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=4294967295): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)3LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)3LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)3LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)3LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)2LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)2LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=2): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32767LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32767LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32767): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)65535LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)65535LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=65535): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)15LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)15LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=15): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)128LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)128LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=128): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)31LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)31LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)16LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)16LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)65536LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)65536LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=65536): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)0LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)0LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #36 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)0LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)0LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #37 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32768LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32768LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32768): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #38 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #39 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)256LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)256LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=256): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #40 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)31LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)31LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #41 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)100LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)100LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=100): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #42 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)2147483647LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)2147483647LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=2147483647): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #43 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)16LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)16LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #44 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)1000LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)1000LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=1000): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #45 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32767LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32767LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32767): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #46 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)16LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)16LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* setfiletime #47 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_setfiletime((char *)ob, (time_t)32768LL);
      unsigned long long rn = (unsigned long long)setfiletime((char *)nb, (time_t)32768LL);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_setfiletime < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_setfiletime++; printf("MISMATCH setfiletime(fname=outbuf, ftime=32768): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #36 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #37 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #38 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #39 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #40 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #41 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #42 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #43 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #44 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #45 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #46 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* ExprMatch #47 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_ExprMatch((char *)ob, (char *)ob);
      unsigned long long rn = (unsigned long long)ExprMatch((char *)nb, (char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_ExprMatch < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_ExprMatch++; printf("MISMATCH ExprMatch(string=outbuf, expr=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* makedir #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_makedir((char *)ob);
      unsigned long long rn = (unsigned long long)makedir((char *)nb);
      total++; if ((ro != rn) || memcmp(ob, nb, sizeof ob)) { mism++; if (shown_makedir < 4) { int di = first_diff(ob, nb, 1024); unsigned ob_b = di >= 0 ? ob[di] : 0, nb_b = di >= 0 ? nb[di] : 0; shown_makedir++; printf("MISMATCH makedir(newdir=outbuf): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* help #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)16LL);
      help((int)16LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=16): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)0LL);
      help((int)0LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=0): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)255LL);
      help((int)255LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=255): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)-1LL);
      help((int)-1LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=4294967295): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)2147483647LL);
      help((int)2147483647LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=2147483647): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)32LL);
      help((int)32LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=32): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)1LL);
      help((int)1LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=1): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)0LL);
      help((int)0LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=0): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)15LL);
      help((int)15LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=15): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)1000LL);
      help((int)1000LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=1000): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)-2147483648LL);
      help((int)-2147483648LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=2147483648): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)2147483647LL);
      help((int)2147483647LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=2147483647): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)255LL);
      help((int)255LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=255): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)2LL);
      help((int)2LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=2): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)31LL);
      help((int)31LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=31): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)16LL);
      help((int)16LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=16): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)-2147483648LL);
      help((int)-2147483648LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=2147483648): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)255LL);
      help((int)255LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=255): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)127LL);
      help((int)127LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=127): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)16LL);
      help((int)16LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=16): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)1000LL);
      help((int)1000LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=1000): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)1LL);
      help((int)1LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=1): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)-1LL);
      help((int)-1LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=4294967295): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)100LL);
      help((int)100LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=100): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)-1LL);
      help((int)-1LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=4294967295): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)255LL);
      help((int)255LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=255): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)127LL);
      help((int)127LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=127): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)-2147483648LL);
      help((int)-2147483648LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=2147483648): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)128LL);
      help((int)128LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=128): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)15LL);
      help((int)15LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=15): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)0LL);
      help((int)0LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=0): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)32LL);
      help((int)32LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=32): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)32767LL);
      help((int)32767LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=32767): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)2LL);
      help((int)2LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=2): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)15LL);
      help((int)15LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=15): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    { /* help #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      orig_help((int)1000LL);
      help((int)1000LL);
      total++; if (0) { mism++; if (shown_help < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_help++; printf("MISMATCH help(exitval=1000): out_diff_at=%d orig_byte=%u new_byte=%u\n", di, ob_b, nb_b); } }
    }
    printf("DIFF-SUMMARY functions=%d cases=%d total=%d mismatches=%d\n", 9, 360, total, mism);
    return mism ? 1 : 0;
}
