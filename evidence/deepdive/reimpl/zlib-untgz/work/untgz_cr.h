/* clean-room interface header for untgz - declarations only, rendered from the interface model */
#ifndef BTS_CR_UNTGZ_H
#define BTS_CR_UNTGZ_H

#include <stddef.h>
#include <stdint.h>
#ifndef __cplusplus
#include <stdbool.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef int64_t z_off64_t;

struct attr_item;
struct gzFile_s;

struct attr_item {
    struct attr_item * next;
    char * fname;
    int mode;
    time_t time;
};
struct gzFile_s {
    unsigned have;
    unsigned char * next;
    z_off64_t pos;
};
typedef struct gzFile_s* gzFile;

void error(const char *msg);
char * TGZfname(const char *arcname);
void TGZnotfound(const char *arcname);
int getoct(char *p, int width);
char * strtime(time_t *t);
int setfiletime(char *fname, time_t ftime);
void push_attr(struct attr_item **list, char *fname, int mode, time_t time);
void restore_attr(struct attr_item **list);
int ExprMatch(char *string, char *expr);
int makedir(char *newdir);
int matchname(int arg, int argc, char **argv, char *fname);
int tar(gzFile in, int action, int arg, int argc, char **argv);
void help(int exitval);

#ifdef __cplusplus
}
#endif

#endif /* BTS_CR_UNTGZ_H */
