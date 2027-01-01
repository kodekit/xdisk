// LD_PRELOAD shim: reads touching sectors 2000-2007 and 9000 of a *.img fail with EIO.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static int hit(int fd, off_t o, size_t n) {
    char l[64], p[512];
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    ssize_t k = readlink(l, p, sizeof p - 1);
    if (k < 8) return 0;
    p[k] = 0;
    if (strcmp(p + k - 8, "sick.img")) return 0;
    long a[2][2] = {{2000, 2008}, {9000, 9001}};
    for (int i = 0; i < 2; i++)
        if (o < a[i][1] * 512 && o + (off_t)n > a[i][0] * 512) return 1;
    return 0;
}
ssize_t pread64(int fd, void *b, size_t n, off_t o) {
    static ssize_t (*real)(int, void *, size_t, off_t);
    if (!real) real = dlsym(RTLD_NEXT, "pread64");
    if (hit(fd, o, n)) { errno = EIO; return -1; }
    return real(fd, b, n, o);
}
