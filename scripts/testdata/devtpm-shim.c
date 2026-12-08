/*
 * devtpm-shim.c: LD_PRELOAD shim for tests (rc2 item 24 C). It lets a
 * wolfPKCS11 module built for the Linux TPM device (/dev/tpmrm0, /dev/tpm0;
 * e.g. the released p11/rc1 module) talk to swtpm instead: open() of those
 * paths returns a TCP socket connected to swtpm's server port, which takes
 * raw TPM 2.0 commands, and read() on it returns one whole response (the
 * device returns a response in one read; TCP may split it).
 *
 *   gcc -shared -fPIC -o devtpm-shim.so scripts/testdata/devtpm-shim.c -ldl
 *   LD_PRELOAD=$PWD/devtpm-shim.so NVOLT_SHIM_TPM_PORT=2321 <program>
 *
 * Test-only; never shipped.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int shimFd = -1;

static int is_tpm(const char* p)
{
    return p != NULL && (strcmp(p, "/dev/tpmrm0") == 0 || strcmp(p, "/dev/tpm0") == 0);
}

static int shim_connect(void)
{
    struct sockaddr_in a;
    const char* port = getenv("NVOLT_SHIM_TPM_PORT");
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)atoi(port != NULL ? port : "2321"));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr*)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    shimFd = fd;
    return fd;
}

typedef int (*open_fn)(const char*, int, ...);

#define SHIM_OPEN(name)                                                     \
    int name(const char* path, int flags, ...)                              \
    {                                                                       \
        static open_fn real;                                                \
        mode_t mode = 0;                                                    \
        if (is_tpm(path))                                                   \
            return shim_connect();                                          \
        if (flags & O_CREAT) {                                              \
            va_list ap;                                                     \
            va_start(ap, flags);                                            \
            mode = (mode_t)va_arg(ap, int);                                 \
            va_end(ap);                                                     \
        }                                                                   \
        if (real == NULL)                                                   \
            real = (open_fn)dlsym(RTLD_NEXT, #name);                        \
        return real(path, flags, mode);                                     \
    }

SHIM_OPEN(open)
SHIM_OPEN(open64)

typedef ssize_t (*read_fn)(int, void*, size_t);

static ssize_t read_full(read_fn real, int fd, unsigned char* b, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = real(fd, b + got, n - got);
        if (r <= 0)
            return r < 0 ? r : (ssize_t)got;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

ssize_t read(int fd, void* buf, size_t count)
{
    static read_fn real;
    unsigned char* b = (unsigned char*)buf;
    ssize_t r;
    size_t total;

    if (real == NULL)
        real = (read_fn)dlsym(RTLD_NEXT, "read");
    if (fd != shimFd || fd < 0 || count < 10)
        return real(fd, buf, count);
    /* TPM response header: tag(2) size(4, big endian) rc(4) */
    r = read_full(real, fd, b, 10);
    if (r != 10)
        return r;
    total = ((size_t)b[2] << 24) | ((size_t)b[3] << 16) | ((size_t)b[4] << 8) | b[5];
    if (total > count)
        total = count;
    if (total > 10) {
        r = read_full(real, fd, b + 10, total - 10);
        if (r < 0)
            return r;
        return 10 + r;
    }
    return 10;
}
