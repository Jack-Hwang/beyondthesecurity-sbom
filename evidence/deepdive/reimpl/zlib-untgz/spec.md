# Clean-room spec (C): untgz

Why reimplementation: CVE-2026-22184 (untgz TGZfname global buffer overflow) has NO upstream fix release. TARGET TOOLCHAIN: MinGW-w64 gcc on Windows. Port facts: mkdir(path) single-arg or _mkdir; localtime()+strftime or localtime_s under _WIN32 guard; <sys/utime.h> for _utime/_utimbuf; no POSIX-only calls without a _WIN32 guard

## Requirements

- write a NEW C source file `untgz.c` that defines every external function listed below, with exactly these signatures
- start with `#include "untgz_cr.h"`: it declares the types, constants and prototypes below (generated from this spec - do not redeclare them)
- use only the C standard library (<string.h>, <stdint.h>, <stddef.h>, <limits.h>, <stdlib.h> ...) - no other project headers
- helper functions must be `static`; export nothing that is not listed
- the file must compile warning-free with `-Wall -Wextra`

## Constants and types (declared in the header)

- struct `attr_item`
- typedef `gzFile`
- struct `gzFile_s`: gzgetc() macro and its supporting function and exposed data structure.  Note that the real internal state is much larger than the exposed structure. This abbrev

## Function contracts

- `void error(const char *msg)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `char * TGZfname(const char *arcname)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `void TGZnotfound(const char *arcname)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `int getoct(char *p, int width)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `char * strtime(time_t *t)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `int setfiletime(char *fname, time_t ftime)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `void push_attr(struct attr_item **list, char *fname, int mode, time_t time)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `void restore_attr(struct attr_item **list)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `int ExprMatch(char *string, char *expr)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `int makedir(char *newdir)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `int matchname(int arg, int argc, char **argv, char *fname)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `int tar(gzFile in, int action, int arg, int argc, char **argv)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)
- `void help(int exitval)`:
  (contract unspecified - implement the obvious behaviour of the name and signature)

## Clean-room rule

Write original code. Do not reproduce any existing implementation text.
