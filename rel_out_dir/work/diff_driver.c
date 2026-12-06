/* generated differential driver: original vs clean-room implementation, same inputs */
#include "mycrc_cr.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

extern unsigned int orig_my_crc8(unsigned int crc, const unsigned char *buf, int len);
static const unsigned char pool[] = {165,77,202,24,37,48,187,29,109,19,44,222,214,35,123,46,217,30,63,114,31,203,25,113,23,68,148,214,73,60,157,92,52,96,190,49,32,30,105,254,218,160,238,232,185,153,127,92,124,41,153,253,175,229,147,37,60,214,84,175,77,250,215,20,39,160,174,179,254,233,35,47,138,242,33,31,158,228,145,197,177,11,236,181,86,59,252,30,111,147,66,126,203,200,254,41,85,229,205,142,70,220,142,212,183,194,118,77,42,90,77,118,119,6,248,93,134,144,2,74,214,189,163,64,27,233,200,203,204,201,53,246,205,31,97,34,106,225,83,56,174,26,52,0,77,51,186,13,36,106,192,76,129,177,186,242,62,59,249,238,245,247,159,43,73,52,175,135,245,82,11,105,185,75,13,152,46,133,187,85,182,114,168,114,99,122,205,116,102,252,182,14,14,143,241,132,99,176,228,178,186,41,112,52,116,240,100,172,104,247,0,245,176,43,61,198,102,244,91,222,170,44,202,237,205,43,81,87,65,14,77,238,74,242,179,79,67,10,7,52,71,222,99,108,14,128,108,149,123,166,132,214,67,31,181,234,215,66,77,9,225,93,2,76,88,72,242,61,31,166,247,54,29,127,97,141,21,50,231,14,32,226,166,102,141,231,244,126,132,103,229,70,213,62,200,226,161,37,123,219,37,108,155,62,79,187,73,129,70,239,112,48,203,249,83,114,82,220,206,173,215,100,182,163,47,187,9,173,234,225,9,196,169,151,32,57,117,53,43,135,139,20,92,138,66,216,132,207,76,253,167,45,142,29,93,217,37,137,8,45,133,42,113,34,135,62,232,5,173,213,137,66,22,122,56,82,134,25,92,103,159,156,105,148,228,91,138,177,9,128,18,7,9,97,243,125,228,54,221,253,201,157,110,117,175,101,71,207,177,27,66,7,36,130,220,83,28,43,195,144,124,150,23,235,94,80,137,228,1,134,186,168,165,125,17,158,111,182,93,0,171,195,42,243,142,102,127,2,46,135,45,73,204,21,201,11,153,155,119,43,79,199,166,253,76,145,74,22,219,71,8,117,43,15,21,68,184,53,192,231,25,9,125,250,135,1,233,35,47,33,242,129,38,135,120,105,118,235,252,195,39,245,147,23,101,39,75,169,130,155,68,6};
static int total = 0, mism = 0;
static int shown_my_crc8 = 0;
static int first_diff(const unsigned char *a, const unsigned char *b, int n) {
    for (int i = 0; i < n; i++) if (a[i] != b[i]) return i;
    return -1;
}

int main(void) {
    { /* my_crc8 #0 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 31), (int)31LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 31), (int)31LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=1000, buf=pool+31, len=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #1 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 50), (int)3LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 50), (int)3LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=31, buf=pool+50, len=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #2 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)2147483648ULL, (const unsigned char *)(pool + 250), (int)5LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)2147483648ULL, (const unsigned char *)(pool + 250), (int)5LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=2147483648, buf=pool+250, len=5): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #3 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)4294967295ULL, (const unsigned char *)(pool + 264), (int)5LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)4294967295ULL, (const unsigned char *)(pool + 264), (int)5LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=4294967295, buf=pool+264, len=5): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #4 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)256ULL, (const unsigned char *)(pool + 238), (int)31LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)256ULL, (const unsigned char *)(pool + 238), (int)31LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=256, buf=pool+238, len=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #5 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 281), (int)3LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 281), (int)3LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=3, buf=pool+281, len=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #6 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)32ULL, (const unsigned char *)(pool + 43), (int)31LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)32ULL, (const unsigned char *)(pool + 43), (int)31LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=32, buf=pool+43, len=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #7 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)0ULL, (const unsigned char *)(pool + 148), (int)31LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)0ULL, (const unsigned char *)(pool + 148), (int)31LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=0, buf=pool+148, len=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #8 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 259), (int)31LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 259), (int)31LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=2, buf=pool+259, len=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #9 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 198), (int)3LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 198), (int)3LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=31, buf=pool+198, len=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #10 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)15ULL, (const unsigned char *)(pool + 38), (int)100LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)15ULL, (const unsigned char *)(pool + 38), (int)100LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=15, buf=pool+38, len=100): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #11 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 72), (int)64LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 72), (int)64LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=2, buf=pool+72, len=64): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #12 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 184), (int)2LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 184), (int)2LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=31, buf=pool+184, len=2): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #13 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)65536ULL, (const unsigned char *)(pool + 260), (int)5LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)65536ULL, (const unsigned char *)(pool + 260), (int)5LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=65536, buf=pool+260, len=5): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #14 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 186), (int)3LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 186), (int)3LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=3, buf=pool+186, len=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #15 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 248), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 248), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=1000, buf=pool+248, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #16 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)0ULL, (const unsigned char *)(pool + 81), (int)0LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)0ULL, (const unsigned char *)(pool + 81), (int)0LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=0, buf=pool+81, len=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #17 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 230), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 230), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=1000, buf=pool+230, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #18 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)32ULL, (const unsigned char *)(pool + 72), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)32ULL, (const unsigned char *)(pool + 72), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=32, buf=pool+72, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #19 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)127ULL, (const unsigned char *)(pool + 192), (int)8LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)127ULL, (const unsigned char *)(pool + 192), (int)8LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=127, buf=pool+192, len=8): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #20 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 169), (int)0LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 169), (int)0LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=3, buf=pool+169, len=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #21 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)100ULL, (const unsigned char *)(pool + 173), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)100ULL, (const unsigned char *)(pool + 173), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=100, buf=pool+173, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #22 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 100), (int)0LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 100), (int)0LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=3, buf=pool+100, len=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #23 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)32ULL, (const unsigned char *)(pool + 129), (int)8LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)32ULL, (const unsigned char *)(pool + 129), (int)8LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=32, buf=pool+129, len=8): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #24 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 201), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 201), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=2, buf=pool+201, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #25 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)65535ULL, (const unsigned char *)(pool + 39), (int)8LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)65535ULL, (const unsigned char *)(pool + 39), (int)8LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=65535, buf=pool+39, len=8): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #26 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)255ULL, (const unsigned char *)(pool + 140), (int)0LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)255ULL, (const unsigned char *)(pool + 140), (int)0LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=255, buf=pool+140, len=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #27 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 52), (int)0LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 52), (int)0LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=31, buf=pool+52, len=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #28 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)2147483648ULL, (const unsigned char *)(pool + 146), (int)2LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)2147483648ULL, (const unsigned char *)(pool + 146), (int)2LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=2147483648, buf=pool+146, len=2): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #29 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)16ULL, (const unsigned char *)(pool + 136), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)16ULL, (const unsigned char *)(pool + 136), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=16, buf=pool+136, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #30 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)32767ULL, (const unsigned char *)(pool + 161), (int)3LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)32767ULL, (const unsigned char *)(pool + 161), (int)3LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=32767, buf=pool+161, len=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #31 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)127ULL, (const unsigned char *)(pool + 219), (int)0LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)127ULL, (const unsigned char *)(pool + 219), (int)0LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=127, buf=pool+219, len=0): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #32 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)2147483647ULL, (const unsigned char *)(pool + 204), (int)64LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)2147483647ULL, (const unsigned char *)(pool + 204), (int)64LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=2147483647, buf=pool+204, len=64): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #33 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)32768ULL, (const unsigned char *)(pool + 104), (int)1LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)32768ULL, (const unsigned char *)(pool + 104), (int)1LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=32768, buf=pool+104, len=1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #34 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)1ULL, (const unsigned char *)(pool + 210), (int)31LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)1ULL, (const unsigned char *)(pool + 210), (int)31LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=1, buf=pool+210, len=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #35 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)65536ULL, (const unsigned char *)(pool + 70), (int)5LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)65536ULL, (const unsigned char *)(pool + 70), (int)5LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=65536, buf=pool+70, len=5): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #36 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 25), (int)64LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 25), (int)64LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=1000, buf=pool+25, len=64): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #37 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)7ULL, (const unsigned char *)(pool + 87), (int)31LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)7ULL, (const unsigned char *)(pool + 87), (int)31LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=7, buf=pool+87, len=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #38 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)255ULL, (const unsigned char *)(pool + 175), (int)5LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)255ULL, (const unsigned char *)(pool + 175), (int)5LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=255, buf=pool+175, len=5): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #39 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)32ULL, (const unsigned char *)(pool + 130), (int)5LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)32ULL, (const unsigned char *)(pool + 130), (int)5LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=32, buf=pool+130, len=5): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #40 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)128ULL, (const unsigned char *)(pool + 122), (int)5LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)128ULL, (const unsigned char *)(pool + 122), (int)5LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=128, buf=pool+122, len=5): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #41 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 285), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 285), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=1000, buf=pool+285, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #42 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 85), (int)2LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)3ULL, (const unsigned char *)(pool + 85), (int)2LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=3, buf=pool+85, len=2): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #43 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 106), (int)64LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 106), (int)64LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=2, buf=pool+106, len=64): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #44 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 281), (int)3LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)1000ULL, (const unsigned char *)(pool + 281), (int)3LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=1000, buf=pool+281, len=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #45 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)256ULL, (const unsigned char *)(pool + 170), (int)31LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)256ULL, (const unsigned char *)(pool + 170), (int)31LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=256, buf=pool+170, len=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #46 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)255ULL, (const unsigned char *)(pool + 71), (int)64LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)255ULL, (const unsigned char *)(pool + 71), (int)64LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=255, buf=pool+71, len=64): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #47 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)15ULL, (const unsigned char *)(pool + 124), (int)1LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)15ULL, (const unsigned char *)(pool + 124), (int)1LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=15, buf=pool+124, len=1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #48 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)8ULL, (const unsigned char *)(pool + 175), (int)64LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)8ULL, (const unsigned char *)(pool + 175), (int)64LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=8, buf=pool+175, len=64): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #49 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 163), (int)3LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)2ULL, (const unsigned char *)(pool + 163), (int)3LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=2, buf=pool+163, len=3): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #50 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)127ULL, (const unsigned char *)(pool + 132), (int)100LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)127ULL, (const unsigned char *)(pool + 132), (int)100LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=127, buf=pool+132, len=100): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #51 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)15ULL, (const unsigned char *)(pool + 10), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)15ULL, (const unsigned char *)(pool + 10), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=15, buf=pool+10, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #52 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)128ULL, (const unsigned char *)(pool + 211), (int)64LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)128ULL, (const unsigned char *)(pool + 211), (int)64LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=128, buf=pool+211, len=64): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #53 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)15ULL, (const unsigned char *)(pool + 192), (int)5LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)15ULL, (const unsigned char *)(pool + 192), (int)5LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=15, buf=pool+192, len=5): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #54 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)100ULL, (const unsigned char *)(pool + 31), (int)31LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)100ULL, (const unsigned char *)(pool + 31), (int)31LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=100, buf=pool+31, len=31): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #55 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 294), (int)8LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 294), (int)8LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=31, buf=pool+294, len=8): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #56 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)7ULL, (const unsigned char *)(pool + 257), (int)64LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)7ULL, (const unsigned char *)(pool + 257), (int)64LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=7, buf=pool+257, len=64): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #57 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)2147483647ULL, (const unsigned char *)(pool + 110), (int)1LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)2147483647ULL, (const unsigned char *)(pool + 110), (int)1LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=2147483647, buf=pool+110, len=1): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #58 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 127), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)31ULL, (const unsigned char *)(pool + 127), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=31, buf=pool+127, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    { /* my_crc8 #59 */
      static unsigned char ob[1024], nb[1024]; (void)ob; (void)nb;
      memset(ob, 0xA5, sizeof ob); memset(nb, 0xA5, sizeof nb);
      unsigned long long ro = (unsigned long long)orig_my_crc8((unsigned int)128ULL, (const unsigned char *)(pool + 228), (int)16LL);
      unsigned long long rn = (unsigned long long)my_crc8((unsigned int)128ULL, (const unsigned char *)(pool + 228), (int)16LL);
      total++; if ((ro != rn)) { mism++; if (shown_my_crc8 < 4) { int di = -1; unsigned ob_b = 0, nb_b = 0; shown_my_crc8++; printf("MISMATCH my_crc8(crc=128, buf=pool+228, len=16): orig=%llu new=%llu out_diff_at=%d orig_byte=%u new_byte=%u\n", ro, rn, di, ob_b, nb_b); } }
    }
    printf("DIFF-SUMMARY functions=%d cases=%d total=%d mismatches=%d\n", 1, 60, total, mism);
    return mism ? 1 : 0;
}
