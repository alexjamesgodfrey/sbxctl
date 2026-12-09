#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fuse.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef SBX_ZSTD_STATIC
#include <zstd.h>
#else
#include <dlfcn.h>
#endif

#include "sbximg_format.h"

#define LAZYFS_FUSE_MINOR 31U
#define LAZYFS_MAX_READ (128U * 1024U)
#define LAZYFS_READ_BUF_SIZE (256U * 1024U)
#define LAZYFS_DEFAULT_TOC_HINT (512U * 1024U)
#define LAZYFS_DEFAULT_CACHE_MB 64U
#define LAZYFS_DEFAULT_READAHEAD 4U
#define LAZYFS_DEFAULT_WORKERS 4U
#define LAZYFS_COALESCE_SPAN (256U * 1024U)
#define LAZYFS_HTTP_POOL_SIZE 8
#define LAZYFS_VALID_SECS 3600ULL
#define LAZYFS_MAX_WORKERS 64U
#define LAZYFS_MAX_HTTP_BODY (64ULL * 1024ULL * 1024ULL)

static pid_t waitpid_eintr(pid_t pid, int *status) {
    pid_t r;
    do {
        r = waitpid(pid, status, 0);
    } while (r < 0 && errno == EINTR);
    return r;
}

/* ---------------------------------------------------------------- Timing & Logging */

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static void log_err(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "sbx-lazyfs: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* ---------------------------------------------------------------- CRC32 (IEEE 802.3) */

static uint32_t g_crc32_tab[256];
static pthread_once_t g_crc32_once = PTHREAD_ONCE_INIT;

static void init_crc32_table(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++) {
            c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
        }
        g_crc32_tab[i] = c;
    }
}

static uint32_t calc_crc32(const uint8_t *data, size_t len) {
    pthread_once(&g_crc32_once, init_crc32_table);
    uint32_t c = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        c = g_crc32_tab[(c ^ data[i]) & 0xFFU] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFU;
}

/* ---------------------------------------------------------------- Embedded SHA-256 */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx_t;

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; i++, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) | (uint32_t)data[j + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(m[i - 15], 7) ^ ROR32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = ROR32(m[i - 2], 17) ^ ROR32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K256[i] + m[i];
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_calc(const uint8_t *buf, size_t len, uint8_t out[32]) {
    sha256_ctx_t ctx;
    ctx.datalen = 0;
    ctx.bitlen = 0;
    ctx.state[0] = 0x6a09e667; ctx.state[1] = 0xbb67ae85;
    ctx.state[2] = 0x3c6ef372; ctx.state[3] = 0xa54ff53a;
    ctx.state[4] = 0x510e527f; ctx.state[5] = 0x9b05688c;
    ctx.state[6] = 0x1f83d9ab; ctx.state[7] = 0x5be0cd19;

    for (size_t i = 0; i < len; i++) {
        ctx.data[ctx.datalen++] = buf[i];
        if (ctx.datalen == 64) {
            sha256_transform(&ctx, ctx.data);
            ctx.bitlen += 512;
            ctx.datalen = 0;
        }
    }
    size_t i = ctx.datalen;
    if (ctx.datalen < 56) {
        ctx.data[i++] = 0x80;
        while (i < 56) ctx.data[i++] = 0x00;
    } else {
        ctx.data[i++] = 0x80;
        while (i < 64) ctx.data[i++] = 0x00;
        sha256_transform(&ctx, ctx.data);
        memset(ctx.data, 0, 56);
    }
    ctx.bitlen += (uint64_t)ctx.datalen * 8ULL;
    for (int j = 0; j < 8; j++) {
        ctx.data[63 - j] = (uint8_t)((ctx.bitlen >> (j * 8)) & 0xFFU);
    }
    sha256_transform(&ctx, ctx.data);
    for (int j = 0; j < 8; j++) {
        out[j * 4 + 0] = (uint8_t)((ctx.state[j] >> 24) & 0xFFU);
        out[j * 4 + 1] = (uint8_t)((ctx.state[j] >> 16) & 0xFFU);
        out[j * 4 + 2] = (uint8_t)((ctx.state[j] >> 8) & 0xFFU);
        out[j * 4 + 3] = (uint8_t)(ctx.state[j] & 0xFFU);
    }
}

/* ---------------------------------------------------------------- Zstd Abstraction */

#ifdef SBX_ZSTD_STATIC
static int zstd_init_backend(void) { return 0; }
static void *zstd_dctx_create(void) { return ZSTD_createDCtx(); }
static void zstd_dctx_free(void *ctx) { if (ctx) ZSTD_freeDCtx((ZSTD_DCtx *)ctx); }
static int zstd_decompress_buf(void *ctx, uint8_t *dst, size_t dst_len, const uint8_t *src, size_t src_len) {
    size_t rc = ctx ? ZSTD_decompressDCtx((ZSTD_DCtx *)ctx, dst, dst_len, src, src_len)
                    : ZSTD_decompress(dst, dst_len, src, src_len);
    if (ZSTD_isError(rc) || rc != dst_len) return -1;
    return 0;
}
#else
typedef void *(*fn_zstd_create_dctx)(void);
typedef size_t (*fn_zstd_free_dctx)(void *);
typedef size_t (*fn_zstd_decompress_dctx)(void *, void *, size_t, const void *, size_t);
typedef size_t (*fn_zstd_decompress)(void *, size_t, const void *, size_t);
typedef unsigned (*fn_zstd_is_error)(size_t);

static struct {
    void *dl;
    fn_zstd_create_dctx create_dctx;
    fn_zstd_free_dctx free_dctx;
    fn_zstd_decompress_dctx decompress_dctx;
    fn_zstd_decompress decompress;
    fn_zstd_is_error is_error;
} g_zstd;

static int zstd_init_backend(void) {
    const char *names[] = {"libzstd.so.1", "libzstd.so", NULL};
    for (int i = 0; names[i] != NULL; i++) {
        g_zstd.dl = dlopen(names[i], RTLD_LAZY);
        if (g_zstd.dl) break;
    }
    if (!g_zstd.dl) {
        log_err("cannot dlopen libzstd.so.1: %s", dlerror());
        return -1;
    }
    g_zstd.create_dctx = (fn_zstd_create_dctx)dlsym(g_zstd.dl, "ZSTD_createDCtx");
    g_zstd.free_dctx = (fn_zstd_free_dctx)dlsym(g_zstd.dl, "ZSTD_freeDCtx");
    g_zstd.decompress_dctx = (fn_zstd_decompress_dctx)dlsym(g_zstd.dl, "ZSTD_decompressDCtx");
    g_zstd.decompress = (fn_zstd_decompress)dlsym(g_zstd.dl, "ZSTD_decompress");
    g_zstd.is_error = (fn_zstd_is_error)dlsym(g_zstd.dl, "ZSTD_isError");
    if (!g_zstd.is_error || (!g_zstd.decompress && (!g_zstd.create_dctx || !g_zstd.decompress_dctx))) {
        log_err("libzstd missing required symbols");
        return -1;
    }
    return 0;
}

static void *zstd_dctx_create(void) {
    return g_zstd.create_dctx ? g_zstd.create_dctx() : NULL;
}
static void zstd_dctx_free(void *ctx) {
    if (ctx && g_zstd.free_dctx) g_zstd.free_dctx(ctx);
}
static int zstd_decompress_buf(void *ctx, uint8_t *dst, size_t dst_len, const uint8_t *src, size_t src_len) {
    size_t rc = (ctx && g_zstd.decompress_dctx)
                    ? g_zstd.decompress_dctx(ctx, dst, dst_len, src, src_len)
                    : g_zstd.decompress(dst, dst_len, src, src_len);
    if (g_zstd.is_error(rc) || rc != dst_len) return -1;
    return 0;
}
#endif

static pthread_key_t g_zstd_tls_key;
static pthread_once_t g_zstd_tls_once = PTHREAD_ONCE_INIT;

static void zstd_tls_destroy(void *p) { zstd_dctx_free(p); }
static void zstd_tls_init(void) { pthread_key_create(&g_zstd_tls_key, zstd_tls_destroy); }

static void *get_thread_dctx(void) {
    pthread_once(&g_zstd_tls_once, zstd_tls_init);
    void *ctx = pthread_getspecific(g_zstd_tls_key);
    if (!ctx) {
        ctx = zstd_dctx_create();
        if (ctx) pthread_setspecific(g_zstd_tls_key, ctx);
    }
    return ctx;
}

/* ---------------------------------------------------------------- HTTP Keep-Alive Range Client */

typedef struct {
    char *raw_url;
    char host[256];
    char port_str[16];
    char host_header[280];
    char *target; /* /path?query */
    int is_https;
    struct addrinfo *addrs;
    pthread_mutex_t pool_lock;
    int socks[LAZYFS_HTTP_POOL_SIZE];
    int sock_count;
    int refcnt;
} http_endpoint_t;

static int has_unsafe_ctl(const char *s) {
    if (!s) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return 1;
    }
    return 0;
}

static int parse_http_url(const char *url, http_endpoint_t *ep) {
    memset(ep, 0, sizeof(*ep));
    for (int i = 0; i < LAZYFS_HTTP_POOL_SIZE; i++) ep->socks[i] = -1;
    pthread_mutex_init(&ep->pool_lock, NULL);
    ep->refcnt = 1;

    if (!url || has_unsafe_ctl(url)) return -1;
    ep->raw_url = strdup(url);
    if (!ep->raw_url) return -1;

    const char *p = NULL;
    if (strncmp(url, "http://", 7) == 0) {
        ep->is_https = 0;
        p = url + 7;
        strcpy(ep->port_str, "80");
    } else if (strncmp(url, "https://", 8) == 0) {
        ep->is_https = 1;
        p = url + 8;
        strcpy(ep->port_str, "443");
    } else {
        return -1;
    }

    const char *slash = strchr(p, '/');
    const char *qmark = strchr(p, '?');
    const char *path_start = (slash && qmark) ? (slash < qmark ? slash : qmark) : (slash ? slash : qmark);
    size_t auth_len = path_start ? (size_t)(path_start - p) : strlen(p);
    if (auth_len == 0 || auth_len >= sizeof(ep->host_header)) return -1;

    memcpy(ep->host_header, p, auth_len);
    ep->host_header[auth_len] = '\0';

    if (ep->host_header[0] == '[') {
        const char *rb = strchr(ep->host_header, ']');
        if (!rb) return -1;
        size_t hlen = (size_t)(rb - (ep->host_header + 1));
        if (hlen == 0 || hlen >= sizeof(ep->host)) return -1;
        memcpy(ep->host, ep->host_header + 1, hlen);
        ep->host[hlen] = '\0';
        if (rb[1] == ':') {
            snprintf(ep->port_str, sizeof(ep->port_str), "%s", rb + 2);
        }
    } else {
        const char *colon = strchr(ep->host_header, ':');
        if (colon) {
            size_t hlen = (size_t)(colon - ep->host_header);
            if (hlen == 0 || hlen >= sizeof(ep->host)) return -1;
            memcpy(ep->host, ep->host_header, hlen);
            ep->host[hlen] = '\0';
            snprintf(ep->port_str, sizeof(ep->port_str), "%s", colon + 1);
        } else {
            if (auth_len >= sizeof(ep->host)) return -1;
            memcpy(ep->host, ep->host_header, auth_len + 1);
        }
    }

    if (!path_start) {
        ep->target = strdup("/");
    } else if (path_start[0] == '?') {
        size_t tlen = strlen(path_start) + 2;
        ep->target = malloc(tlen);
        if (ep->target) snprintf(ep->target, tlen, "/%s", path_start);
    } else {
        ep->target = strdup(path_start);
    }
    if (!ep->target) return -1;

    if (!ep->is_https) {
        struct addrinfo hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(ep->host, ep->port_str, &hints, &ep->addrs) != 0) {
            return -1;
        }
    }
    return 0;
}

static void free_http_endpoint(http_endpoint_t *ep) {
    if (!ep) return;
    pthread_mutex_lock(&ep->pool_lock);
    for (int i = 0; i < ep->sock_count; i++) {
        if (ep->socks[i] >= 0) close(ep->socks[i]);
    }
    ep->sock_count = 0;
    pthread_mutex_unlock(&ep->pool_lock);
    pthread_mutex_destroy(&ep->pool_lock);
    if (ep->addrs) freeaddrinfo(ep->addrs);
    free(ep->raw_url);
    free(ep->target);
}

static http_endpoint_t *endpoint_create(const char *url) {
    http_endpoint_t *ep = malloc(sizeof(http_endpoint_t));
    if (!ep) return NULL;
    if (parse_http_url(url, ep) != 0) {
        free_http_endpoint(ep);
        free(ep);
        return NULL;
    }
    return ep;
}

static http_endpoint_t *endpoint_retain(http_endpoint_t *ep) {
    if (ep) __atomic_add_fetch(&ep->refcnt, 1, __ATOMIC_RELAXED);
    return ep;
}

static void endpoint_release(http_endpoint_t *ep) {
    if (!ep) return;
    if (__atomic_sub_fetch(&ep->refcnt, 1, __ATOMIC_ACQ_REL) == 0) {
        free_http_endpoint(ep);
        free(ep);
    }
}

static void endpoint_drain_pool(http_endpoint_t *ep) {
    if (!ep) return;
    pthread_mutex_lock(&ep->pool_lock);
    for (int i = 0; i < ep->sock_count; i++) {
        if (ep->socks[i] >= 0) close(ep->socks[i]);
        ep->socks[i] = -1;
    }
    ep->sock_count = 0;
    pthread_mutex_unlock(&ep->pool_lock);
}

static int connect_endpoint_sock(http_endpoint_t *ep) {
    for (struct addrinfo *ai = ep->addrs; ai != NULL; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {.tv_sec = 30, .tv_usec = 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            return fd;
        }
        close(fd);
    }
    return -1;
}

static int acquire_endpoint_sock(http_endpoint_t *ep, int *was_reused) {
    pthread_mutex_lock(&ep->pool_lock);
    if (ep->sock_count > 0) {
        int fd = ep->socks[--ep->sock_count];
        pthread_mutex_unlock(&ep->pool_lock);
        *was_reused = 1;
        return fd;
    }
    pthread_mutex_unlock(&ep->pool_lock);
    *was_reused = 0;
    return connect_endpoint_sock(ep);
}

static void release_endpoint_sock(http_endpoint_t *ep, int fd, int keep_alive) {
    if (fd < 0) return;
    if (!keep_alive) {
        close(fd);
        return;
    }
    pthread_mutex_lock(&ep->pool_lock);
    if (ep->sock_count < LAZYFS_HTTP_POOL_SIZE) {
        ep->socks[ep->sock_count++] = fd;
        fd = -1;
    }
    pthread_mutex_unlock(&ep->pool_lock);
    if (fd >= 0) close(fd);
}

static int write_full(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int write_curl_cfg_kv(FILE *f, const char *key, const char *val) {
    if (!val || has_unsafe_ctl(val)) return -1;
    if (fprintf(f, "%s = \"", key) < 0) return -1;
    for (const char *p = val; *p; p++) {
        if (*p == '\\' || *p == '"') {
            if (fputc('\\', f) == EOF) return -1;
        }
        if (fputc((unsigned char)*p, f) == EOF) return -1;
    }
    if (fprintf(f, "\"\n") < 0) return -1;
    return 0;
}

static int read_fd_into(int fd, uint8_t **bufp, size_t *lenp, size_t *capp, size_t max_bytes) {
    if (*lenp >= *capp) {
        if (*capp >= max_bytes) return -1;
        size_t ncap = (*capp) * 2;
        if (ncap > max_bytes) ncap = max_bytes;
        if (ncap == *capp) return -1;
        uint8_t *nb = realloc(*bufp, ncap + 1);
        if (!nb) return -1;
        *bufp = nb;
        *capp = ncap;
    }
    ssize_t n = read(fd, *bufp + *lenp, *capp - *lenp);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return 1;
        return -1;
    }
    if (n == 0) return 0; /* EOF */
    *lenp += (size_t)n;
    (*bufp)[*lenp] = '\0';
    return 1;
}

static int parse_curl_headers(
    char *hdr_buf,
    size_t hdr_len,
    int *out_status,
    int *out_has_cr,
    uint64_t *out_r_start,
    uint64_t *out_total_sz
) {
    size_t off = 0;
    int last_status = 0;
    int last_has_cr = 0;
    uint64_t last_r_start = 0, last_total_sz = 0;

    while (off < hdr_len) {
        while (off < hdr_len && (hdr_buf[off] == '\r' || hdr_buf[off] == '\n')) off++;
        if (off >= hdr_len) break;
        char *hend = memmem(hdr_buf + off, hdr_len - off, "\r\n\r\n", 4);
        size_t sep = 4;
        if (!hend) {
            hend = memmem(hdr_buf + off, hdr_len - off, "\n\n", 2);
            sep = 2;
        }
        size_t hbytes = hend ? (size_t)(hend - (hdr_buf + off)) : (hdr_len - off);
        char *hdr = malloc(hbytes + 1);
        if (!hdr) return -1;
        memcpy(hdr, hdr_buf + off, hbytes);
        hdr[hbytes] = '\0';

        char *save = NULL;
        char *first = strtok_r(hdr, "\r\n", &save);
        int st = 0;
        if (first && strncasecmp(first, "HTTP/", 5) == 0) {
            const char *sp = strchr(first, ' ');
            if (sp) st = atoi(sp + 1);
        }
        int cur_has_cr = 0;
        uint64_t cur_r_start = 0, cur_total_sz = 0;
        for (char *ln = strtok_r(NULL, "\r\n", &save); ln != NULL; ln = strtok_r(NULL, "\r\n", &save)) {
            if (strncasecmp(ln, "content-range:", 14) == 0) {
                const char *v = ln + 14;
                while (*v == ' ' || *v == '\t') v++;
                if (strncasecmp(v, "bytes ", 6) == 0) {
                    v += 6;
                    char *dash = NULL;
                    uint64_t rs = strtoull(v, &dash, 10);
                    const char *sl = strchr(v, '/');
                    if (dash && *dash == '-' && sl) {
                        cur_r_start = rs;
                        cur_has_cr = 1;
                        if (sl[1] && sl[1] != '*') {
                            cur_total_sz = strtoull(sl + 1, NULL, 10);
                        }
                    }
                }
            }
        }
        free(hdr);
        if (st > 0 && !(st >= 100 && st < 200)) {
            int is_proxy_connect = (st == 200 && first && strcasestr(first, "Connection established") != NULL);
            if (!is_proxy_connect) {
                last_status = st;
                last_has_cr = cur_has_cr;
                last_r_start = cur_r_start;
                last_total_sz = cur_total_sz;
            }
        }
        off += hbytes + (hend ? sep : 0);
    }

    *out_status = last_status;
    *out_has_cr = last_has_cr;
    *out_r_start = last_r_start;
    *out_total_sz = last_total_sz;
    return last_status > 0 ? 0 : -1;
}

static int fetch_https_curl_ex(
    const char *url,
    const char *range_spec,
    const char *extra_header,
    uint8_t **out_buf,
    size_t *out_len,
    uint64_t *out_r_start,
    uint64_t *out_total_size,
    int *out_status
) {
    if (out_status) *out_status = 0;
    if (!url || has_unsafe_ctl(url)) return -1;

    int in_pipe[2] = {-1, -1};
    int body_pipe[2] = {-1, -1};
    int hdr_pipe[2] = {-1, -1};
    if (pipe2(in_pipe, O_CLOEXEC) != 0) return -1;
    if (pipe2(body_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        close(in_pipe[0]); close(in_pipe[1]);
        return -1;
    }
    if (pipe2(hdr_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        close(in_pipe[0]); close(in_pipe[1]);
        close(body_pipe[0]); close(body_pipe[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_pipe[0]); close(in_pipe[1]);
        close(body_pipe[0]); close(body_pipe[1]);
        close(hdr_pipe[0]); close(hdr_pipe[1]);
        return -1;
    }
    if (pid == 0) {
        close(in_pipe[1]);
        close(body_pipe[0]);
        close(hdr_pipe[0]);
        dup2(in_pipe[0], STDIN_FILENO);
        close(in_pipe[0]);
        dup2(body_pipe[1], STDOUT_FILENO);
        close(body_pipe[1]);
        fcntl(STDOUT_FILENO, F_SETFL, 0);
        fcntl(STDIN_FILENO, F_SETFL, 0);
        int hfd = hdr_pipe[1];
        if (hfd <= STDERR_FILENO) {
            hfd = fcntl(hdr_pipe[1], F_DUPFD, STDERR_FILENO + 1);
            close(hdr_pipe[1]);
            if (hfd < 0) _exit(127);
        } else {
            fcntl(hfd, F_SETFD, 0);
        }
        fcntl(hfd, F_SETFL, 0);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
        char hpath[64];
        if (access("/proc/self/fd", X_OK) == 0) {
            snprintf(hpath, sizeof(hpath), "/proc/self/fd/%d", hfd);
        } else {
            snprintf(hpath, sizeof(hpath), "/dev/fd/%d", hfd);
        }
        if (extra_header && *extra_header) {
            execlp("curl", "curl", "-sS",
                   "--connect-timeout", "5", "--max-time", "30",
                   "--dump-header", hpath,
                   "--config", "-", (char *)NULL);
        } else {
            execlp("curl", "curl", "-sS", "-L",
                   "--connect-timeout", "5", "--max-time", "30",
                   "--dump-header", hpath,
                   "--config", "-", (char *)NULL);
        }
        _exit(127);
    }

    close(in_pipe[0]);
    close(body_pipe[1]);
    close(hdr_pipe[1]);

    /* Write curl config over stdin pipe (never expose presigned URLs in argv). */
    FILE *cfg_f = fdopen(in_pipe[1], "w");
    int cfg_ok = 1;
    if (!cfg_f) {
        close(in_pipe[1]);
        cfg_ok = 0;
    } else {
        if (write_curl_cfg_kv(cfg_f, "url", url) != 0) cfg_ok = 0;
        if (cfg_ok && range_spec && *range_spec) {
            const char *r_arg = strncmp(range_spec, "bytes=", 6) == 0 ? range_spec + 6 : range_spec;
            if (write_curl_cfg_kv(cfg_f, "range", r_arg) != 0) cfg_ok = 0;
        }
        if (cfg_ok && extra_header && *extra_header) {
            if (write_curl_cfg_kv(cfg_f, "header", extra_header) != 0) cfg_ok = 0;
        }
        if (fclose(cfg_f) != 0) cfg_ok = 0;
    }
    if (!cfg_ok) {
        close(body_pipe[0]);
        close(hdr_pipe[0]);
        kill(pid, SIGKILL);
        waitpid_eintr(pid, NULL);
        return -1;
    }

    size_t bcap = 65536, blen = 0;
    uint8_t *bbuf = malloc(bcap + 1);
    size_t hcap = 8192, hlen = 0;
    uint8_t *hbuf = malloc(hcap + 1);
    if (!bbuf || !hbuf) {
        free(bbuf);
        free(hbuf);
        close(body_pipe[0]);
        close(hdr_pipe[0]);
        kill(pid, SIGKILL);
        waitpid_eintr(pid, NULL);
        return -1;
    }
    bbuf[0] = '\0';
    hbuf[0] = '\0';

    int body_open = 1, hdr_open = 1, read_err = 0;
    while ((body_open || hdr_open) && !read_err) {
        struct pollfd pfds[2];
        nfds_t nfds = 0;
        int idx_body = -1, idx_hdr = -1;
        if (body_open) {
            idx_body = (int)nfds;
            pfds[nfds].fd = body_pipe[0];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (hdr_open) {
            idx_hdr = (int)nfds;
            pfds[nfds].fd = hdr_pipe[0];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        int pr = poll(pfds, nfds, 35000);
        if (pr < 0) {
            if (errno == EINTR) continue;
            read_err = 1;
            break;
        }
        if (pr == 0) {
            read_err = 1;
            break;
        }
        if (idx_body >= 0 && (pfds[idx_body].revents & (POLLIN | POLLHUP | POLLERR))) {
            int rr = read_fd_into(body_pipe[0], &bbuf, &blen, &bcap, (size_t)LAZYFS_MAX_HTTP_BODY);
            if (rr == 0) body_open = 0;
            else if (rr < 0) read_err = 1;
        }
        if (!read_err && idx_hdr >= 0 && (pfds[idx_hdr].revents & (POLLIN | POLLHUP | POLLERR))) {
            int rr = read_fd_into(hdr_pipe[0], &hbuf, &hlen, &hcap, 1024U * 1024U);
            if (rr == 0) hdr_open = 0;
            else if (rr < 0) read_err = 1;
        }
    }

    close(body_pipe[0]);
    close(hdr_pipe[0]);
    if (read_err) {
        kill(pid, SIGKILL);
        waitpid_eintr(pid, NULL);
        free(bbuf);
        free(hbuf);
        return -1;
    }

    int status = 0;
    if (waitpid_eintr(pid, &status) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        free(bbuf);
        free(hbuf);
        return -1;
    }

    int http_status = 0, has_cr = 0;
    uint64_t r_start = 0, total_sz = 0;
    if (parse_curl_headers((char *)hbuf, hlen, &http_status, &has_cr, &r_start, &total_sz) != 0) {
        free(bbuf);
        free(hbuf);
        return -1;
    }
    free(hbuf);
    if (out_status) *out_status = http_status;
    if (http_status != 200 && http_status != 206) {
        free(bbuf);
        return -1;
    }
    if (!has_cr && http_status == 200) {
        r_start = 0;
        total_sz = blen;
    }
    if (out_r_start) *out_r_start = r_start;
    if (out_total_size) *out_total_size = total_sz;
    *out_buf = bbuf;
    *out_len = blen;
    return 0;
}

static int decode_chunked_response(
    int fd,
    const uint8_t *initial,
    size_t initial_len,
    uint8_t **out_buf,
    size_t *out_len
) {
    size_t rcap = initial_len > 8192 ? initial_len : 8192;
    uint8_t *rbuf = malloc(rcap + 1);
    if (!rbuf) return -1;
    size_t rlen = initial_len;
    if (initial_len > 0) memcpy(rbuf, initial, initial_len);
    rbuf[rlen] = '\0';

    size_t dcap = 4096, dlen = 0;
    uint8_t *dbuf = malloc(dcap);
    if (!dbuf) { free(rbuf); return -1; }

    size_t pos = 0;
    for (;;) {
        uint8_t *eol = NULL;
        while ((eol = memmem(rbuf + pos, rlen - pos, "\r\n", 2)) == NULL) {
            if (rlen - pos >= 128U) {
                if (pos > 0) {
                    memmove(rbuf, rbuf + pos, rlen - pos);
                    rlen -= pos;
                    pos = 0;
                }
                if (rlen >= 8192U) { free(rbuf); free(dbuf); return -1; }
            }
            if (rlen == rcap) {
                if (rcap >= 16U * 1024U * 1024U) { free(rbuf); free(dbuf); return -1; }
                rcap *= 2;
                uint8_t *nr = realloc(rbuf, rcap + 1);
                if (!nr) { free(rbuf); free(dbuf); return -1; }
                rbuf = nr;
            }
            ssize_t n = recv(fd, rbuf + rlen, rcap - rlen, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                free(rbuf); free(dbuf); return -1;
            }
            if (n == 0) { free(rbuf); free(dbuf); return -1; }
            rlen += (size_t)n;
            rbuf[rlen] = '\0';
        }
        *eol = '\0';
        const char *lstr = (const char *)(rbuf + pos);
        if (!isxdigit((unsigned char)lstr[0])) { free(rbuf); free(dbuf); return -1; }
        errno = 0;
        char *endptr = NULL;
        unsigned long long raw_clen = strtoull(lstr, &endptr, 16);
        if (errno != 0 || endptr == lstr ||
            (*endptr != '\0' && *endptr != ';' && *endptr != ' ' && *endptr != '\t')) {
            free(rbuf); free(dbuf); return -1;
        }
        pos = (size_t)(eol - rbuf) + 2;

        if (raw_clen == 0) {
            /* Consume trailer lines until empty line terminated by CRLF */
            for (;;) {
                while ((eol = memmem(rbuf + pos, rlen - pos, "\r\n", 2)) == NULL) {
                    if (rlen == rcap) {
                        if (pos > 0) {
                            memmove(rbuf, rbuf + pos, rlen - pos);
                            rlen -= pos;
                            pos = 0;
                        } else if (rcap >= 65536U) {
                            free(rbuf); free(dbuf); return -1;
                        } else {
                            rcap *= 2;
                            uint8_t *nr = realloc(rbuf, rcap + 1);
                            if (!nr) { free(rbuf); free(dbuf); return -1; }
                            rbuf = nr;
                        }
                    }
                    ssize_t n = recv(fd, rbuf + rlen, rcap - rlen, 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        free(rbuf); free(dbuf); return -1;
                    }
                    if (n == 0) { free(rbuf); free(dbuf); return -1; }
                    rlen += (size_t)n;
                    rbuf[rlen] = '\0';
                }
                size_t tlen = (size_t)(eol - (rbuf + pos));
                pos = (size_t)(eol - rbuf) + 2;
                if (tlen == 0) break;
            }
            free(rbuf);
            *out_buf = dbuf;
            *out_len = dlen;
            return 0;
        }

        if (raw_clen > LAZYFS_MAX_HTTP_BODY - dlen) {
            free(rbuf); free(dbuf); return -1;
        }
        size_t clen = (size_t)raw_clen;
        size_t need_more = clen + 2;
        if (dlen + clen > dcap) {
            size_t ndcap = dcap;
            while (ndcap < dlen + clen) {
                if (ndcap >= (size_t)LAZYFS_MAX_HTTP_BODY) { free(rbuf); free(dbuf); return -1; }
                ndcap *= 2;
            }
            if (ndcap < dlen + clen) ndcap = dlen + clen;
            uint8_t *nd = realloc(dbuf, ndcap);
            if (!nd) { free(rbuf); free(dbuf); return -1; }
            dbuf = nd;
            dcap = ndcap;
        }

        /* Compact consumed bytes before reading chunk data */
        if (pos > 0) {
            if (rlen > pos) memmove(rbuf, rbuf + pos, rlen - pos);
            rlen -= pos;
            pos = 0;
        }
        if (need_more > rcap) {
            if (need_more > (size_t)LAZYFS_MAX_HTTP_BODY + 2) { free(rbuf); free(dbuf); return -1; }
            uint8_t *nr = realloc(rbuf, need_more + 1);
            if (!nr) { free(rbuf); free(dbuf); return -1; }
            rbuf = nr;
            rcap = need_more;
        }
        while (rlen < need_more) {
            ssize_t n = recv(fd, rbuf + rlen, rcap - rlen, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                free(rbuf); free(dbuf); return -1;
            }
            if (n == 0) { free(rbuf); free(dbuf); return -1; }
            rlen += (size_t)n;
        }
        if (rbuf[clen] != '\r' || rbuf[clen + 1] != '\n') {
            free(rbuf); free(dbuf); return -1;
        }
        memcpy(dbuf + dlen, rbuf, clen);
        dlen += clen;
        pos = need_more;
        rbuf[rlen] = '\0';
    }
}

static int fetch_http_range_once(
    http_endpoint_t *ep,
    const char *range_spec,
    const char *extra_header,
    uint8_t **out_buf,
    size_t *out_len,
    uint64_t *out_r_start,
    uint64_t *out_total_size,
    int *out_status,
    int *allow_retry
) {
    *allow_retry = 0;
    if (out_status) *out_status = 0;
    if (ep->is_https) {
        int st = 0;
        int rc = fetch_https_curl_ex(ep->raw_url, range_spec, extra_header, out_buf, out_len, out_r_start, out_total_size, &st);
        if (out_status) *out_status = st;
        if (rc != 0) {
            if (st >= 500 && st <= 504) *allow_retry = 1;
            return -1;
        }
        return 0;
    }

    int reused = 0;
    int fd = acquire_endpoint_sock(ep, &reused);
    if (fd < 0) return -1;

    size_t req_cap = 32768;
    char *req = malloc(req_cap);
    if (!req) {
        close(fd);
        return -1;
    }
    int rlen = 0;
    if (range_spec && *range_spec && extra_header && *extra_header) {
        rlen = snprintf(
            req, req_cap,
            "GET %s HTTP/1.1\r\nHost: %s\r\nRange: %s\r\n%s\r\nConnection: keep-alive\r\n\r\n",
            ep->target, ep->host_header, range_spec, extra_header);
    } else if (range_spec && *range_spec) {
        rlen = snprintf(
            req, req_cap,
            "GET %s HTTP/1.1\r\nHost: %s\r\nRange: %s\r\nConnection: keep-alive\r\n\r\n",
            ep->target, ep->host_header, range_spec);
    } else if (extra_header && *extra_header) {
        rlen = snprintf(
            req, req_cap,
            "GET %s HTTP/1.1\r\nHost: %s\r\n%s\r\nConnection: keep-alive\r\n\r\n",
            ep->target, ep->host_header, extra_header);
    } else {
        rlen = snprintf(
            req, req_cap,
            "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n",
            ep->target, ep->host_header);
    }
    if (rlen <= 0 || (size_t)rlen >= req_cap) {
        free(req);
        close(fd);
        return -1;
    }
    int wr_rc = write_full(fd, req, (size_t)rlen);
    free(req);
    if (wr_rc != 0) {
        close(fd);
        *allow_retry = reused;
        return -1;
    }

    size_t hcap = 8192, hlen = 0;
    char *hbuf = malloc(hcap + 1);
    if (!hbuf) {
        close(fd);
        return -1;
    }
    char *hdr_end = NULL;
    while (!hdr_end) {
        if (hlen >= 65536) {
            free(hbuf);
            close(fd);
            return -1;
        }
        if (hlen == hcap) {
            hcap *= 2;
            char *nh = realloc(hbuf, hcap + 1);
            if (!nh) {
                free(hbuf);
                close(fd);
                return -1;
            }
            hbuf = nh;
        }
        ssize_t n = recv(fd, hbuf + hlen, hcap - hlen, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (hlen == 0 && reused) *allow_retry = 1;
            free(hbuf);
            close(fd);
            return -1;
        }
        if (n == 0) {
            if (hlen == 0 && reused) *allow_retry = 1;
            free(hbuf);
            close(fd);
            return -1;
        }
        hlen += (size_t)n;
        hbuf[hlen] = '\0';
        hdr_end = strstr(hbuf, "\r\n\r\n");
    }

    size_t hdr_bytes = (size_t)(hdr_end - hbuf) + 4;
    size_t extra_len = hlen - hdr_bytes;

    int status = 0;
    if (sscanf(hbuf, "HTTP/%*d.%*d %d", &status) != 1) {
        free(hbuf);
        close(fd);
        return -1;
    }
    if (out_status) *out_status = status;

    int64_t content_len = -1;
    int conn_close = 0;
    int is_chunked = 0;
    uint64_t cr_start = 0, cr_end = 0, cr_total = 0;
    int has_cr = 0;

    char *line = strstr(hbuf, "\r\n");
    if (line) line += 2;
    while (line && line < hdr_end) {
        char *eol = strstr(line, "\r\n");
        if (!eol) break;
        *eol = '\0';
        char *colon = strchr(line, ':');
        if (colon) {
            *colon = '\0';
            char *val = colon + 1;
            while (*val == ' ' || *val == '\t') val++;
            if (strcasecmp(line, "Content-Length") == 0) {
                content_len = strtoll(val, NULL, 10);
            } else if (strcasecmp(line, "Connection") == 0) {
                if (strcasestr(val, "close") != NULL) conn_close = 1;
            } else if (strcasecmp(line, "Transfer-Encoding") == 0) {
                if (strcasestr(val, "chunked") != NULL) is_chunked = 1;
            } else if (strcasecmp(line, "Content-Range") == 0) {
                if (sscanf(val, "bytes %llu-%llu/%llu",
                           (unsigned long long *)&cr_start,
                           (unsigned long long *)&cr_end,
                           (unsigned long long *)&cr_total) == 3) {
                    has_cr = 1;
                }
            }
        }
        line = eol + 2;
    }

    if (status != 200 && status != 206) {
        free(hbuf);
        close(fd);
        if (status >= 500 && status <= 504) *allow_retry = 1;
        return -1;
    }
    if (has_cr) {
        if (out_r_start) *out_r_start = cr_start;
        if (out_total_size) *out_total_size = cr_total;
    }

    if (is_chunked) {
        uint8_t *decoded = NULL;
        size_t dlen = 0;
        int dec_rc = decode_chunked_response(fd, (const uint8_t *)(hbuf + hdr_bytes), extra_len, &decoded, &dlen);
        free(hbuf);
        close(fd);
        if (dec_rc != 0) return -1;
        if (!has_cr && status == 200) {
            if (out_r_start) *out_r_start = 0;
            if (out_total_size) *out_total_size = dlen;
        }
        *out_buf = decoded;
        *out_len = dlen;
        return 0;
    }

    if (content_len < 0 || (uint64_t)content_len > LAZYFS_MAX_HTTP_BODY) {
        free(hbuf);
        close(fd);
        return -1;
    }
    size_t need = (size_t)content_len;
    if (extra_len > need) conn_close = 1;
    uint8_t *body = malloc(need ? need : 1);
    if (!body) {
        free(hbuf);
        close(fd);
        return -1;
    }
    size_t got = extra_len < need ? extra_len : need;
    if (got > 0) memcpy(body, hbuf + hdr_bytes, got);
    free(hbuf);

    while (got < need) {
        ssize_t n = recv(fd, body + got, need - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(body);
            close(fd);
            return -1;
        }
        if (n == 0) {
            free(body);
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }

    release_endpoint_sock(ep, fd, !conn_close);
    if (!has_cr && status == 200) {
        if (out_r_start) *out_r_start = 0;
        if (out_total_size) *out_total_size = need;
    }
    *out_buf = body;
    *out_len = need;
    return 0;
}

static int fetch_http_range(
    http_endpoint_t *ep,
    const char *range_spec,
    uint8_t **out_buf,
    size_t *out_len,
    uint64_t *out_r_start,
    uint64_t *out_total_size,
    int *out_status
) {
    if (out_status) *out_status = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        int status = 0, allow_retry = 0;
        if (fetch_http_range_once(ep, range_spec, NULL, out_buf, out_len, out_r_start, out_total_size, &status, &allow_retry) == 0) {
            if (out_status) *out_status = status;
            return 0;
        }
        if (out_status) *out_status = status;
        if (status >= 400 && status < 500) break;
        if (!allow_retry && attempt >= 1) break;
    }
    return -1;
}

/* ---------------------------------------------------------------- Image Metadata & Cache */

typedef struct {
    uint8_t *data;
    uint32_t len;
    uint32_t chunk_idx;
    uint32_t refcnt;
    int valid;
    int lru_prev;
    int lru_next;
    int hash_next;
} cache_slot_t;

typedef struct inflight_group {
    uint32_t base_chunk;
    uint32_t count;
    int done;
    int *ok;
    int refcnt;
    struct inflight_group *next;
} inflight_group_t;

typedef struct {
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
} prefix_attr_t;

typedef struct {
    uint32_t prefix_depth;
    char **prefix_names;
    prefix_attr_t *prefix_attrs;

    int local_fd;
    pthread_mutex_t ep_lock;
    pthread_mutex_t refresh_lock;
    uint64_t ep_gen;
    http_endpoint_t *primary_ep;
    http_endpoint_t *fallback_ep;
    char *refresh_url;
    char *refresh_token_file;
    char *config_file;
    char *prefix_stat_root;

    uint64_t file_size;
    uint32_t chunk_size;
    uint32_t flags;
    uint32_t inode_count;
    uint32_t dentry_count;
    uint32_t xattr_count;
    uint32_t extent_count;
    uint32_t chunk_count;
    uint32_t str_size;
    uint32_t xval_size;
    uint64_t total_logical_bytes;

    uint8_t *toc_buf;
    const sbximg_inode_t *inodes;
    const sbximg_dentry_t *dentries;
    const sbximg_xattr_t *xattrs;
    const sbximg_extent_t *extents;
    const sbximg_chunk_t *chunks;
    const char *strings;
    const uint8_t *xvals;

    /* Bounded LRU Chunk Cache */
    uint32_t cache_slots;
    uint32_t readahead_chunks;
    pthread_mutex_t cache_lock;
    pthread_cond_t cache_cond;
    cache_slot_t *slots;
    int *hash_buckets;
    uint32_t hash_mask;
    int lru_head;
    int lru_tail;
    inflight_group_t *inflight;

    int fuse_fd;
    int stop;
    int reload_req;
    uint32_t exited_workers;
    uint32_t workers;
    pthread_mutex_t stats_lock;
    uint64_t toc_rtts;
    uint64_t toc_bytes;
} lazyfs_t;

static void acquire_endpoints(lazyfs_t *fs, http_endpoint_t **out_p, http_endpoint_t **out_f, uint64_t *out_gen) {
    pthread_mutex_lock(&fs->ep_lock);
    *out_p = endpoint_retain(fs->primary_ep);
    *out_f = endpoint_retain(fs->fallback_ep);
    if (out_gen) *out_gen = fs->ep_gen;
    pthread_mutex_unlock(&fs->ep_lock);
}

static int json_extract_string(const char *json, size_t len, const char *key, char *out, size_t out_cap) {
    if (!json || !key || !out || out_cap == 0) return -1;
    size_t klen = strlen(key);
    for (size_t i = 0; i + klen + 2 < len; i++) {
        if (json[i] != '"') continue;
        size_t prev = i;
        while (prev > 0 && (json[prev - 1] == ' ' || json[prev - 1] == '\t' || json[prev - 1] == '\r' || json[prev - 1] == '\n')) {
            prev--;
        }
        if (prev == 0 || (json[prev - 1] != '{' && json[prev - 1] != ',')) continue;
        if (memcmp(json + i + 1, key, klen) != 0 || json[i + 1 + klen] != '"') continue;
        size_t j = i + 2 + klen;
        while (j < len && (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n')) j++;
        if (j >= len || json[j] != ':') continue;
        j++;
        while (j < len && (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n')) j++;
        if (j >= len || json[j] != '"') continue;
        j++;
        size_t o = 0;
        while (j < len && json[j] != '"') {
            unsigned char ch = (unsigned char)json[j++];
            if (ch == '\\' && j < len) {
                char esc = json[j++];
                switch (esc) {
                case '"': ch = '"'; break;
                case '\\': ch = '\\'; break;
                case '/': ch = '/'; break;
                case 'n': ch = '\n'; break;
                case 'r': ch = '\r'; break;
                case 't': ch = '\t'; break;
                case 'u':
                    if (j + 4 <= len) {
                        unsigned int code = 0;
                        int valid = 1;
                        for (int h = 0; h < 4; h++) {
                            char c = json[j + h];
                            code <<= 4;
                            if (c >= '0' && c <= '9') code |= (unsigned int)(c - '0');
                            else if (c >= 'a' && c <= 'f') code |= (unsigned int)(c - 'a' + 10);
                            else if (c >= 'A' && c <= 'F') code |= (unsigned int)(c - 'A' + 10);
                            else { valid = 0; break; }
                        }
                        if (valid && code > 0 && code < 0x80) {
                            j += 4;
                            ch = (unsigned char)code;
                            break;
                        }
                    }
                    return -1;
                default:
                    ch = (unsigned char)esc;
                    break;
                }
            }
            if (o + 1 >= out_cap) return -1;
            out[o++] = (char)ch;
        }
        if (j < len && json[j] == '"') {
            out[o] = '\0';
            return 0;
        }
        return -1;
    }
    return -1;
}

typedef struct {
    char *url;
    char *fallback_url;
    char *refresh_url;
    char *refresh_token_file;
    char *config_file;
    char *prefix;
    char *prefix_stat_root;
    uint32_t toc_hint;
    uint32_t cache_mb;
    uint32_t readahead;
    uint32_t workers;
} lazyfs_cfg_t;

static void free_lazyfs_cfg(lazyfs_cfg_t *cfg) {
    free(cfg->url);
    free(cfg->fallback_url);
    free(cfg->refresh_url);
    free(cfg->refresh_token_file);
    free(cfg->config_file);
    free(cfg->prefix);
    free(cfg->prefix_stat_root);
}

static int apply_cfg_line(const char *k, const char *v, lazyfs_cfg_t *cfg) {
    if (strcmp(k, "url") == 0) { free(cfg->url); cfg->url = strdup(v); }
    else if (strcmp(k, "fallback_url") == 0) { free(cfg->fallback_url); cfg->fallback_url = strdup(v); }
    else if (strcmp(k, "refresh_url") == 0) { free(cfg->refresh_url); cfg->refresh_url = strdup(v); }
    else if (strcmp(k, "refresh_token_file") == 0) { free(cfg->refresh_token_file); cfg->refresh_token_file = strdup(v); }
    else if (strcmp(k, "config_file") == 0) { free(cfg->config_file); cfg->config_file = strdup(v); }
    else if (strcmp(k, "prefix") == 0) { free(cfg->prefix); cfg->prefix = strdup(v); }
    else if (strcmp(k, "prefix_stat_root") == 0) { free(cfg->prefix_stat_root); cfg->prefix_stat_root = strdup(v); }
    else if (strcmp(k, "toc_hint") == 0) cfg->toc_hint = (uint32_t)strtoul(v, NULL, 10);
    else if (strcmp(k, "cache_mb") == 0) cfg->cache_mb = (uint32_t)strtoul(v, NULL, 10);
    else if (strcmp(k, "readahead_chunks") == 0) cfg->readahead = (uint32_t)strtoul(v, NULL, 10);
    else if (strcmp(k, "workers") == 0) cfg->workers = (uint32_t)strtoul(v, NULL, 10);
    return 0;
}

static int load_kv_from_fd(int fd, lazyfs_cfg_t *cfg) {
    size_t cap = 8192, len = 0;
    char *buf = malloc(cap + 1);
    if (!buf) return -1;
    for (;;) {
        if (len == cap) {
            if (cap >= 1024U * 1024U) { free(buf); return -1; }
            cap *= 2;
            char *nb = realloc(buf, cap + 1);
            if (!nb) { free(buf); return -1; }
            buf = nb;
        }
        ssize_t n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            return -1;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    buf[len] = '\0';

    char *save = NULL;
    for (char *ln = strtok_r(buf, "\n", &save); ln != NULL; ln = strtok_r(NULL, "\n", &save)) {
        size_t ll = strlen(ln);
        if (ll > 0 && ln[ll - 1] == '\r') ln[ll - 1] = '\0';
        if (!*ln || ln[0] == '#') continue;
        char *eq = strchr(ln, '=');
        if (!eq) continue;
        *eq = '\0';
        apply_cfg_line(ln, eq + 1, cfg);
    }
    free(buf);
    return 0;
}

static int load_kv_from_file(const char *path, lazyfs_cfg_t *cfg) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = load_kv_from_fd(fd, cfg);
    close(fd);
    return rc;
}

static int read_trimmed_token(const char *path, char *out, size_t out_cap) {
    if (!path || !*path || !out || out_cap == 0) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, out_cap - 1);
    close(fd);
    if (n <= 0) return -1;
    out[n] = '\0';
    size_t len = strlen(out);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r' || out[len - 1] == ' ' || out[len - 1] == '\t')) {
        out[--len] = '\0';
    }
    return len > 0 ? 0 : -1;
}

static int refresh_endpoints(lazyfs_t *fs, uint64_t expected_gen, int force) {
    pthread_mutex_lock(&fs->refresh_lock);
    pthread_mutex_lock(&fs->ep_lock);
    uint64_t cur_gen = fs->ep_gen;
    pthread_mutex_unlock(&fs->ep_lock);
    if (!force && cur_gen != expected_gen) {
        pthread_mutex_unlock(&fs->refresh_lock);
        return 0;
    }
    __atomic_store_n(&fs->reload_req, 0, __ATOMIC_RELEASE);

    char *new_primary_url = NULL;
    char *new_fallback_url = NULL;

    if (fs->refresh_url && fs->refresh_url[0]) {
        char *tok = malloc(4096);
        char *hdr = malloc(4200);
        const char *hdr_ptr = NULL;
        if (tok && hdr && fs->refresh_token_file && fs->refresh_token_file[0]) {
            if (read_trimmed_token(fs->refresh_token_file, tok, 4096) == 0 && !has_unsafe_ctl(tok)) {
                snprintf(hdr, 4200, "X-Sbx-Snapshot-Token: %s", tok);
                hdr_ptr = hdr;
            }
        }
        http_endpoint_t *rep = endpoint_create(fs->refresh_url);
        if (rep) {
            uint8_t *jbuf = NULL;
            size_t jlen = 0;
            int st = 0, retry = 0;
            if (fetch_http_range_once(rep, NULL, hdr_ptr, &jbuf, &jlen, NULL, NULL, &st, &retry) == 0 && st == 200 && jbuf) {
                char *u_pt = malloc(32768);
                char *u_cache = malloc(32768);
                char *u_s3 = malloc(32768);
                int has_pt = u_pt && (json_extract_string((const char *)jbuf, jlen, "pullThroughUrl", u_pt, 32768) == 0 && u_pt[0]);
                int has_cache = u_cache && (json_extract_string((const char *)jbuf, jlen, "cacheUrl", u_cache, 32768) == 0 && u_cache[0]);
                int has_s3 = u_s3 && (json_extract_string((const char *)jbuf, jlen, "url", u_s3, 32768) == 0 && u_s3[0]);
                if (has_pt) {
                    new_primary_url = strdup(u_pt);
                    if (has_s3 && strcmp(u_s3, u_pt) != 0) new_fallback_url = strdup(u_s3);
                } else if (has_cache) {
                    new_primary_url = strdup(u_cache);
                    if (has_s3 && strcmp(u_s3, u_cache) != 0) new_fallback_url = strdup(u_s3);
                } else if (has_s3) {
                    new_primary_url = strdup(u_s3);
                }
                free(u_pt);
                free(u_cache);
                free(u_s3);
            }
            free(jbuf);
            endpoint_release(rep);
        }
        free(tok);
        free(hdr);
    }
    if (!new_primary_url && fs->config_file && fs->config_file[0]) {
        lazyfs_cfg_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        if (load_kv_from_file(fs->config_file, &cfg) == 0 && cfg.url && cfg.url[0]) {
            new_primary_url = cfg.url;
            cfg.url = NULL;
            if (cfg.fallback_url && cfg.fallback_url[0]) {
                new_fallback_url = cfg.fallback_url;
                cfg.fallback_url = NULL;
            }
        }
        free_lazyfs_cfg(&cfg);
    }

    if (!new_primary_url) {
        free(new_fallback_url);
        pthread_mutex_unlock(&fs->refresh_lock);
        return -1;
    }

    http_endpoint_t *np = endpoint_create(new_primary_url);
    http_endpoint_t *nf = (new_fallback_url && *new_fallback_url) ? endpoint_create(new_fallback_url) : NULL;
    free(new_primary_url);
    free(new_fallback_url);
    if (!np) {
        if (nf) endpoint_release(nf);
        pthread_mutex_unlock(&fs->refresh_lock);
        return -1;
    }

    pthread_mutex_lock(&fs->ep_lock);
    http_endpoint_t *old_p = fs->primary_ep;
    http_endpoint_t *old_f = fs->fallback_ep;
    fs->primary_ep = np;
    fs->fallback_ep = nf;
    fs->ep_gen++;
    pthread_mutex_unlock(&fs->ep_lock);

    if (old_p) { endpoint_drain_pool(old_p); endpoint_release(old_p); }
    if (old_f) { endpoint_drain_pool(old_f); endpoint_release(old_f); }
    pthread_mutex_unlock(&fs->refresh_lock);
    return 0;
}

static int fetch_span_bytes(lazyfs_t *fs, uint64_t offset, size_t len, uint8_t **out_buf) {
    if (len == 0) return -1;
    if (offset > UINT64_MAX - (uint64_t)(len - 1)) return -1;

    if (fs->local_fd >= 0) {
        uint8_t *buf = malloc(len);
        if (!buf) return -1;
        size_t got = 0;
        while (got < len) {
            ssize_t n = pread(fs->local_fd, buf + got, len - got, (off_t)(offset + got));
            if (n < 0) {
                if (errno == EINTR) continue;
                free(buf);
                return -1;
            }
            if (n == 0) {
                free(buf);
                return -1;
            }
            got += (size_t)n;
        }
        *out_buf = buf;
        return 0;
    }

    char rspec[64];
    snprintf(rspec, sizeof(rspec), "bytes=%llu-%llu",
             (unsigned long long)offset, (unsigned long long)(offset + len - 1));

    for (int rtry = 0; rtry < 2; rtry++) {
        if (rtry == 0 && __atomic_load_n(&fs->reload_req, __ATOMIC_ACQUIRE)) {
            uint64_t g = 0;
            pthread_mutex_lock(&fs->ep_lock); g = fs->ep_gen; pthread_mutex_unlock(&fs->ep_lock);
            (void)refresh_endpoints(fs, g, 1);
        }
        http_endpoint_t *p = NULL, *f = NULL;
        uint64_t seen_gen = 0;
        acquire_endpoints(fs, &p, &f, &seen_gen);

        uint8_t *buf = NULL;
        size_t got = 0;
        uint64_t rs = 0;
        int st1 = 0, st2 = 0;
        int ok = 0;
        if (p && fetch_http_range(p, rspec, &buf, &got, &rs, NULL, &st1) == 0 &&
            got == len && ((st1 == 206 && rs == offset) || (st1 == 200 && offset == 0))) {
            ok = 1;
        } else {
            free(buf);
            buf = NULL;
            got = 0;
            rs = 0;
            if (f && fetch_http_range(f, rspec, &buf, &got, &rs, NULL, &st2) == 0 &&
                got == len && ((st2 == 206 && rs == offset) || (st2 == 200 && offset == 0))) {
                ok = 1;
            } else {
                free(buf);
                buf = NULL;
            }
        }
        endpoint_release(p);
        endpoint_release(f);
        if (ok) {
            *out_buf = buf;
            return 0;
        }
        if (rtry == 0 && (st1 == 401 || st1 == 403 || st2 == 401 || st2 == 403)) {
            if (refresh_endpoints(fs, seen_gen, 0) == 0) continue;
        }
        break;
    }
    return -1;
}

static int fetch_suffix_bytes(lazyfs_t *fs, size_t hint, uint8_t **out_buf, size_t *out_len, uint64_t *out_file_size) {
    if (hint == 0) return -1;
    if (fs->local_fd >= 0) {
        struct stat st;
        if (fstat(fs->local_fd, &st) != 0) return -1;
        uint64_t fsz = (uint64_t)st.st_size;
        size_t take = (fsz < hint) ? (size_t)fsz : hint;
        uint8_t *buf = NULL;
        if (fetch_span_bytes(fs, fsz - take, take, &buf) != 0) return -1;
        *out_buf = buf;
        *out_len = take;
        *out_file_size = fsz;
        return 0;
    }

    char rspec[64];
    snprintf(rspec, sizeof(rspec), "bytes=-%zu", hint);
    for (int rtry = 0; rtry < 2; rtry++) {
        http_endpoint_t *p = NULL, *f = NULL;
        uint64_t seen_gen = 0;
        acquire_endpoints(fs, &p, &f, &seen_gen);

        uint8_t *buf = NULL;
        size_t got = 0;
        uint64_t rs = 0, total = 0;
        int st1 = 0, st2 = 0;
        int ok = 0;
        if (p && fetch_http_range(p, rspec, &buf, &got, &rs, &total, &st1) == 0 &&
            got >= sizeof(sbximg_footer_t) && ((st1 == 206 && total >= got && rs + got == total) || (st1 == 200 && rs == 0))) {
            ok = 1;
        } else {
            free(buf);
            buf = NULL;
            got = 0;
            rs = 0;
            total = 0;
            if (f && fetch_http_range(f, rspec, &buf, &got, &rs, &total, &st2) == 0 &&
                got >= sizeof(sbximg_footer_t) && ((st2 == 206 && total >= got && rs + got == total) || (st2 == 200 && rs == 0))) {
                ok = 1;
            } else {
                free(buf);
                buf = NULL;
            }
        }
        endpoint_release(p);
        endpoint_release(f);
        if (ok) {
            *out_buf = buf;
            *out_len = got;
            *out_file_size = total ? total : (rs + got);
            return 0;
        }
        if (rtry == 0 && (st1 == 401 || st1 == 403 || st2 == 401 || st2 == 403)) {
            if (refresh_endpoints(fs, seen_gen, 0) == 0) continue;
        }
        break;
    }
    return -1;
}

static int load_toc(lazyfs_t *fs, uint32_t toc_hint) {
    uint8_t *suffix = NULL;
    size_t slen = 0;
    uint64_t fsz = 0;
    if (fetch_suffix_bytes(fs, toc_hint, &suffix, &slen, &fsz) != 0) {
        log_err("failed to fetch SBXIMG1 suffix");
        return -1;
    }
    fs->toc_rtts = 1;
    fs->toc_bytes = slen;
    if (slen < sizeof(sbximg_footer_t)) {
        free(suffix);
        log_err("suffix smaller than footer");
        return -1;
    }

    sbximg_footer_t ftr_val;
    memcpy(&ftr_val, suffix + slen - sizeof(sbximg_footer_t), sizeof(ftr_val));
    const sbximg_footer_t *ftr = &ftr_val;
    if (memcmp(ftr->magic, SBXIMG_MAGIC, SBXIMG_MAGIC_LEN) != 0 || ftr->version != SBXIMG_VERSION) {
        free(suffix);
        log_err("invalid SBXIMG1 footer magic or version");
        return -1;
    }
    if (calc_crc32((const uint8_t *)ftr, 52) != ftr->footer_crc32) {
        free(suffix);
        log_err("SBXIMG1 footer CRC32 mismatch");
        return -1;
    }
    if (ftr->toc_offset > UINT64_MAX - sizeof(sbximg_footer_t) ||
        ftr->toc_comp_size > UINT64_MAX - ftr->toc_offset - sizeof(sbximg_footer_t)) {
        free(suffix);
        log_err("SBXIMG1 footer offset overflow");
        return -1;
    }
    uint64_t expected_fsz = ftr->toc_offset + ftr->toc_comp_size + sizeof(sbximg_footer_t);
    if (fsz != 0 && expected_fsz != fsz) {
        free(suffix);
        log_err("SBXIMG1 file size mismatch");
        return -1;
    }
    if (slen > expected_fsz) {
        free(suffix);
        log_err("SBXIMG1 suffix exceeds expected file size");
        return -1;
    }
    if (ftr->toc_offset < sizeof(sbximg_header_t) ||
        ftr->chunk_size < 512U || ftr->chunk_size > (16U * 1024U * 1024U) ||
        ftr->inode_count == 0 || ftr->toc_comp_size == 0 ||
        ftr->toc_comp_size > (256ULL * 1024ULL * 1024ULL) ||
        ftr->toc_raw_size < sizeof(sbximg_toc_hdr_t) ||
        ftr->toc_raw_size > (512ULL * 1024ULL * 1024ULL)) {
        free(suffix);
        log_err("SBXIMG1 footer dimensions out of range");
        return -1;
    }

    fs->file_size = expected_fsz;
    fs->chunk_size = ftr->chunk_size;
    fs->flags = ftr->flags;
    fs->inode_count = ftr->inode_count;
    fs->chunk_count = ftr->chunk_count;

    uint64_t suffix_start = expected_fsz - slen;
    uint8_t *toc_comp = NULL;
    if (ftr->toc_offset >= suffix_start) {
        uint64_t rel = ftr->toc_offset - suffix_start;
        if (rel > slen || ftr->toc_comp_size > slen - rel) {
            free(suffix);
            return -1;
        }
        toc_comp = malloc((size_t)ftr->toc_comp_size);
        if (!toc_comp) { free(suffix); return -1; }
        memcpy(toc_comp, suffix + rel, (size_t)ftr->toc_comp_size);
        free(suffix);
    } else {
        uint64_t missing_u64 = suffix_start - ftr->toc_offset;
        if (missing_u64 > ftr->toc_comp_size || missing_u64 > (uint64_t)SIZE_MAX) {
            free(suffix);
            return -1;
        }
        size_t missing = (size_t)missing_u64;
        uint8_t *prefix = NULL;
        if (fetch_span_bytes(fs, ftr->toc_offset, missing, &prefix) != 0) {
            free(suffix);
            log_err("failed to fetch TOC prefix span");
            return -1;
        }
        fs->toc_rtts += 1;
        fs->toc_bytes += missing;
        toc_comp = malloc((size_t)ftr->toc_comp_size);
        if (!toc_comp) { free(prefix); free(suffix); return -1; }
        memcpy(toc_comp, prefix, missing);
        size_t tail_need = (size_t)ftr->toc_comp_size - missing;
        if (tail_need > slen) {
            free(prefix); free(suffix); free(toc_comp);
            return -1;
        }
        memcpy(toc_comp + missing, suffix, tail_need);
        free(prefix);
        free(suffix);
    }

    uint8_t sha[32];
    sha256_calc(toc_comp, (size_t)ftr->toc_comp_size, sha);
    uint64_t sha_lo = 0;
    memcpy(&sha_lo, sha, 8);
    if (sha_lo != ftr->toc_sha256_lo) {
        free(toc_comp);
        log_err("SBXIMG1 TOC SHA-256 mismatch");
        return -1;
    }

    if (fs->flags & SBXIMG_FLAG_TOC_ZSTD) {
        fs->toc_buf = malloc((size_t)ftr->toc_raw_size);
        if (!fs->toc_buf) { free(toc_comp); return -1; }
        void *dctx = get_thread_dctx();
        if (zstd_decompress_buf(dctx, fs->toc_buf, (size_t)ftr->toc_raw_size, toc_comp, (size_t)ftr->toc_comp_size) != 0) {
            free(toc_comp);
            free(fs->toc_buf);
            fs->toc_buf = NULL;
            log_err("failed to Zstd-decompress SBXIMG1 TOC");
            return -1;
        }
        free(toc_comp);
    } else {
        if (ftr->toc_comp_size != ftr->toc_raw_size) {
            free(toc_comp);
            return -1;
        }
        fs->toc_buf = toc_comp;
    }

    if (ftr->toc_raw_size < sizeof(sbximg_toc_hdr_t)) return -1;
    const sbximg_toc_hdr_t *th = (const sbximg_toc_hdr_t *)fs->toc_buf;
    if (th->toc_magic != SBXIMG_TOC_MAGIC || th->inode_count != fs->inode_count || th->chunk_count != fs->chunk_count) {
        log_err("invalid SBXIMG1 TOC header");
        return -1;
    }

    fs->dentry_count = th->dentry_count;
    fs->xattr_count = th->xattr_count;
    fs->extent_count = th->extent_count;
    fs->str_size = th->string_table_size;
    fs->xval_size = th->xattr_value_table_size;
    fs->total_logical_bytes = th->total_logical_bytes;

    uint64_t expected_toc_sz = sizeof(sbximg_toc_hdr_t);
    uint64_t toc_terms[7] = {
        (uint64_t)fs->inode_count * sizeof(sbximg_inode_t),
        (uint64_t)fs->dentry_count * sizeof(sbximg_dentry_t),
        (uint64_t)fs->xattr_count * sizeof(sbximg_xattr_t),
        (uint64_t)fs->extent_count * sizeof(sbximg_extent_t),
        (uint64_t)fs->chunk_count * sizeof(sbximg_chunk_t),
        (uint64_t)fs->str_size,
        (uint64_t)fs->xval_size,
    };
    for (int ti = 0; ti < 7; ti++) {
        if (toc_terms[ti] > ftr->toc_raw_size - expected_toc_sz) {
            log_err("TOC table sizes overflow");
            return -1;
        }
        expected_toc_sz += toc_terms[ti];
    }
    if (expected_toc_sz != ftr->toc_raw_size) {
        log_err("TOC table sizes mismatch");
        return -1;
    }

    const uint8_t *ptr = fs->toc_buf + sizeof(sbximg_toc_hdr_t);
    fs->inodes = (const sbximg_inode_t *)ptr; ptr += (size_t)fs->inode_count * sizeof(sbximg_inode_t);
    fs->dentries = (const sbximg_dentry_t *)ptr; ptr += (size_t)fs->dentry_count * sizeof(sbximg_dentry_t);
    fs->xattrs = (const sbximg_xattr_t *)ptr; ptr += (size_t)fs->xattr_count * sizeof(sbximg_xattr_t);
    fs->extents = (const sbximg_extent_t *)ptr; ptr += (size_t)fs->extent_count * sizeof(sbximg_extent_t);
    fs->chunks = (const sbximg_chunk_t *)ptr; ptr += (size_t)fs->chunk_count * sizeof(sbximg_chunk_t);
    fs->strings = (const char *)ptr; ptr += fs->str_size;
    fs->xvals = ptr;

    if (!S_ISDIR(fs->inodes[0].mode)) {
        log_err("SBXIMG1 inode 1 must be a directory");
        return -1;
    }

    /* Strict bounds validation */
    for (uint32_t i = 0; i < fs->inode_count; i++) {
        const sbximg_inode_t *ino = &fs->inodes[i];
        if ((uint64_t)ino->first_xattr + ino->xattr_count > fs->xattr_count) return -1;
        if (S_ISDIR(ino->mode)) {
            if ((uint64_t)ino->first_child + ino->child_count > fs->dentry_count) return -1;
        } else if (S_ISREG(ino->mode)) {
            if ((uint64_t)ino->first_child + ino->child_count > fs->extent_count) return -1;
        } else if (S_ISLNK(ino->mode)) {
            if ((uint64_t)ino->first_child + ino->child_count > fs->str_size) return -1;
        }
    }
    for (uint32_t i = 0; i < fs->dentry_count; i++) {
        const sbximg_dentry_t *d = &fs->dentries[i];
        if (d->child_ino == 0 || d->child_ino > fs->inode_count) return -1;
        if (d->name_len == 0 || (uint64_t)d->name_off + d->name_len > fs->str_size) return -1;
        const char *dn = fs->strings + d->name_off;
        if (memchr(dn, '/', d->name_len) != NULL || memchr(dn, '\0', d->name_len) != NULL) return -1;
        if ((d->name_len == 1 && dn[0] == '.') || (d->name_len == 2 && dn[0] == '.' && dn[1] == '.')) return -1;
    }
    /* Acyclic directory graph check from root inode 1 */
    uint8_t *dir_vis = calloc(fs->inode_count, 1);
    uint32_t *dir_stk = malloc((size_t)fs->inode_count * sizeof(uint32_t));
    if (!dir_vis || !dir_stk) {
        free(dir_vis);
        free(dir_stk);
        return -1;
    }
    size_t sp = 0;
    dir_vis[0] = 1;
    dir_stk[sp++] = 0;
    while (sp > 0) {
        uint32_t cur_idx = dir_stk[--sp];
        const sbximg_inode_t *cur = &fs->inodes[cur_idx];
        const sbximg_dentry_t *prev_d = NULL;
        for (uint32_t di = 0; di < cur->child_count; di++) {
            const sbximg_dentry_t *cd = &fs->dentries[cur->first_child + di];
            if (prev_d != NULL) {
                size_t mlen = prev_d->name_len < cd->name_len ? prev_d->name_len : cd->name_len;
                int cmp = memcmp(fs->strings + prev_d->name_off, fs->strings + cd->name_off, mlen);
                if (cmp > 0 || (cmp == 0 && prev_d->name_len >= cd->name_len)) {
                    free(dir_vis);
                    free(dir_stk);
                    return -1;
                }
            }
            prev_d = cd;
            uint32_t cidx = cd->child_ino - 1;
            if (S_ISDIR(fs->inodes[cidx].mode)) {
                if (dir_vis[cidx]) {
                    free(dir_vis);
                    free(dir_stk);
                    return -1;
                }
                dir_vis[cidx] = 1;
                dir_stk[sp++] = cidx;
            }
        }
    }
    free(dir_vis);
    free(dir_stk);

    for (uint32_t i = 0; i < fs->xattr_count; i++) {
        const sbximg_xattr_t *x = &fs->xattrs[i];
        if ((uint64_t)x->name_off + x->name_len > fs->str_size) return -1;
        if ((uint64_t)x->val_off + x->val_len > fs->xval_size) return -1;
    }
    for (uint32_t i = 0; i < fs->chunk_count; i++) {
        const sbximg_chunk_t *c = &fs->chunks[i];
        if (c->file_offset < sizeof(sbximg_header_t) ||
            c->file_offset > ftr->toc_offset ||
            c->comp_size > ftr->toc_offset - c->file_offset ||
            c->raw_size > fs->chunk_size) return -1;
    }
    for (uint32_t i = 0; i < fs->extent_count; i++) {
        const sbximg_extent_t *e = &fs->extents[i];
        if (e->chunk_idx != SBXIMG_CHUNK_IDX_ZERO) {
            if (e->chunk_idx >= fs->chunk_count) return -1;
            const sbximg_chunk_t *c = &fs->chunks[e->chunk_idx];
            if ((uint64_t)e->in_chunk_off > c->raw_size || e->length > c->raw_size - e->in_chunk_off) return -1;
        }
    }
    return 0;
}

/* ---------------------------------------------------------------- LRU Chunk Cache */

static int cache_init(lazyfs_t *fs, uint32_t cache_mb) {
    uint64_t total = (uint64_t)cache_mb * 1024ULL * 1024ULL;
    uint32_t n = (uint32_t)(total / fs->chunk_size);
    if (n < 16) n = 16;
    if (n > 65536) n = 65536;
    fs->cache_slots = n;

    uint32_t b = 1;
    while (b < n * 2) b <<= 1;
    fs->hash_mask = b - 1;

    pthread_mutex_init(&fs->cache_lock, NULL);
    pthread_cond_init(&fs->cache_cond, NULL);
    fs->slots = calloc(n, sizeof(cache_slot_t));
    fs->hash_buckets = malloc(b * sizeof(int));
    if (!fs->slots || !fs->hash_buckets) return -1;
    for (uint32_t i = 0; i < b; i++) fs->hash_buckets[i] = -1;
    for (uint32_t i = 0; i < n; i++) {
        fs->slots[i].lru_prev = (int)i - 1;
        fs->slots[i].lru_next = (i + 1 < n) ? (int)(i + 1) : -1;
        fs->slots[i].hash_next = -1;
    }
    fs->lru_head = 0;
    fs->lru_tail = (int)(n - 1);
    return 0;
}

static void cache_destroy(lazyfs_t *fs) {
    if (fs->slots) {
        for (uint32_t i = 0; i < fs->cache_slots; i++) free(fs->slots[i].data);
        free(fs->slots);
    }
    free(fs->hash_buckets);
    pthread_mutex_destroy(&fs->cache_lock);
    pthread_cond_destroy(&fs->cache_cond);
}

static void lru_move_head(lazyfs_t *fs, int idx) {
    if (fs->lru_head == idx) return;
    cache_slot_t *s = &fs->slots[idx];
    if (s->lru_prev >= 0) fs->slots[s->lru_prev].lru_next = s->lru_next;
    if (s->lru_next >= 0) fs->slots[s->lru_next].lru_prev = s->lru_prev;
    if (fs->lru_tail == idx) fs->lru_tail = s->lru_prev;
    s->lru_prev = -1;
    s->lru_next = fs->lru_head;
    if (fs->lru_head >= 0) fs->slots[fs->lru_head].lru_prev = idx;
    fs->lru_head = idx;
    if (fs->lru_tail < 0) fs->lru_tail = idx;
}

static int cache_lookup_locked(lazyfs_t *fs, uint32_t chunk_idx) {
    uint32_t h = (chunk_idx * 2654435761U) & fs->hash_mask;
    int idx = fs->hash_buckets[h];
    while (idx >= 0) {
        if (fs->slots[idx].valid && fs->slots[idx].chunk_idx == chunk_idx) return idx;
        idx = fs->slots[idx].hash_next;
    }
    return -1;
}

static void cache_hash_remove_locked(lazyfs_t *fs, int idx) {
    cache_slot_t *s = &fs->slots[idx];
    if (!s->valid) return;
    uint32_t h = (s->chunk_idx * 2654435761U) & fs->hash_mask;
    int *pp = &fs->hash_buckets[h];
    while (*pp >= 0) {
        if (*pp == idx) {
            *pp = s->hash_next;
            s->hash_next = -1;
            s->valid = 0;
            return;
        }
        pp = &fs->slots[*pp].hash_next;
    }
    s->valid = 0;
}

static int cache_pick_victim_locked(lazyfs_t *fs) {
    int idx = fs->lru_tail;
    while (idx >= 0) {
        if (fs->slots[idx].refcnt == 0) return idx;
        idx = fs->slots[idx].lru_prev;
    }
    return -1;
}

static int cache_insert_locked(lazyfs_t *fs, uint32_t chunk_idx, uint8_t *raw, uint32_t raw_len, int pin_ref) {
    int existing = cache_lookup_locked(fs, chunk_idx);
    if (existing >= 0) {
        free(raw);
        if (pin_ref) fs->slots[existing].refcnt++;
        lru_move_head(fs, existing);
        return existing;
    }
    int slot = cache_pick_victim_locked(fs);
    if (slot < 0) {
        free(raw);
        return -1;
    }
    cache_hash_remove_locked(fs, slot);
    free(fs->slots[slot].data);
    fs->slots[slot].data = raw;
    fs->slots[slot].len = raw_len;
    fs->slots[slot].chunk_idx = chunk_idx;
    fs->slots[slot].valid = 1;
    fs->slots[slot].refcnt = pin_ref ? 1U : 0U;
    uint32_t h = (chunk_idx * 2654435761U) & fs->hash_mask;
    fs->slots[slot].hash_next = fs->hash_buckets[h];
    fs->hash_buckets[h] = slot;
    lru_move_head(fs, slot);
    return slot;
}

static inflight_group_t *find_inflight_locked(lazyfs_t *fs, uint32_t chunk_idx) {
    for (inflight_group_t *it = fs->inflight; it != NULL; it = it->next) {
        if (chunk_idx >= it->base_chunk && chunk_idx < it->base_chunk + it->count) return it;
    }
    return NULL;
}

static void inflight_group_release_locked(inflight_group_t *g) {
    if (!g) return;
    g->refcnt--;
    if (g->refcnt == 0) {
        free(g->ok);
        free(g);
    }
}

static int cache_get_chunk(lazyfs_t *fs, uint32_t chunk_idx, int *out_slot) {
    for (;;) {
        pthread_mutex_lock(&fs->cache_lock);
        int idx = cache_lookup_locked(fs, chunk_idx);
        if (idx >= 0) {
            fs->slots[idx].refcnt++;
            lru_move_head(fs, idx);
            pthread_mutex_unlock(&fs->cache_lock);
            *out_slot = idx;
            return 0;
        }
        inflight_group_t *inf = find_inflight_locked(fs, chunk_idx);
        if (inf != NULL) {
            inf->refcnt++;
            while (!inf->done && !__atomic_load_n(&fs->stop, __ATOMIC_ACQUIRE)) {
                pthread_cond_wait(&fs->cache_cond, &fs->cache_lock);
            }
            int done = inf->done;
            int ok = done ? inf->ok[chunk_idx - inf->base_chunk] : 0;
            inflight_group_release_locked(inf);
            pthread_mutex_unlock(&fs->cache_lock);
            if (!done || !ok) return -EIO;
            continue;
        }

        /* Leader: claim chunk_idx + contiguous uncached readahead neighbors */
        uint32_t ra_max = fs->readahead_chunks ? fs->readahead_chunks : 1U;
        uint32_t count = 1;
        uint64_t span_start = fs->chunks[chunk_idx].file_offset;
        uint64_t span_end = span_start + fs->chunks[chunk_idx].comp_size;
        while (count < ra_max && (chunk_idx + count) < fs->chunk_count) {
            uint32_t nxt = chunk_idx + count;
            const sbximg_chunk_t *nc = &fs->chunks[nxt];
            if (nc->file_offset != span_end) break;
            if ((nc->file_offset + nc->comp_size - span_start) > LAZYFS_COALESCE_SPAN) break;
            if (cache_lookup_locked(fs, nxt) >= 0 || find_inflight_locked(fs, nxt) != NULL) break;
            span_end += nc->comp_size;
            count++;
        }

        inflight_group_t *grp = calloc(1, sizeof(inflight_group_t));
        int *ok_arr = calloc(count, sizeof(int));
        if (!grp || !ok_arr) {
            free(ok_arr);
            free(grp);
            pthread_mutex_unlock(&fs->cache_lock);
            return -ENOMEM;
        }
        grp->base_chunk = chunk_idx;
        grp->count = count;
        grp->done = 0;
        grp->ok = ok_arr;
        grp->refcnt = 1;
        grp->next = fs->inflight;
        fs->inflight = grp;
        pthread_mutex_unlock(&fs->cache_lock);

        uint8_t *span_buf = NULL;
        size_t span_len = (size_t)(span_end - span_start);
        int fetch_ok = (fetch_span_bytes(fs, span_start, span_len, &span_buf) == 0);

        uint8_t **decoded = calloc(count, sizeof(uint8_t *));
        uint32_t *dec_lens = calloc(count, sizeof(uint32_t));
        int *dec_ok = calloc(count, sizeof(int));
        if (fetch_ok && decoded && dec_lens && dec_ok) {
            void *dctx = get_thread_dctx();
            int verify_crc = (fs->flags & SBXIMG_FLAG_CHUNK_CRC32) != 0;
            for (uint32_t i = 0; i < count; i++) {
                const sbximg_chunk_t *c = &fs->chunks[chunk_idx + i];
                const uint8_t *src = span_buf + (size_t)(c->file_offset - span_start);
                uint8_t *raw = malloc(c->raw_size ? c->raw_size : 1);
                if (!raw) continue;
                int ok = 1;
                if (c->flags & SBXIMG_CHUNK_FLAG_ZSTD) {
                    if (zstd_decompress_buf(dctx, raw, c->raw_size, src, c->comp_size) != 0) ok = 0;
                } else {
                    if (c->comp_size != c->raw_size) ok = 0;
                    else memcpy(raw, src, c->raw_size);
                }
                if (ok && verify_crc && calc_crc32(raw, c->raw_size) != c->crc32) ok = 0;
                if (ok) {
                    decoded[i] = raw;
                    dec_lens[i] = c->raw_size;
                    dec_ok[i] = 1;
                } else {
                    free(raw);
                }
            }
        }
        free(span_buf);

        pthread_mutex_lock(&fs->cache_lock);
        int target_slot = -1;
        int target_ok = 0;
        for (uint32_t i = 0; i < count; i++) {
            int inserted = -1;
            if (dec_ok && dec_ok[i] && decoded[i]) {
                int pin = (i == 0) ? 1 : 0;
                inserted = cache_insert_locked(fs, chunk_idx + i, decoded[i], dec_lens[i], pin);
                if (i == 0 && inserted >= 0) {
                    target_slot = inserted;
                    target_ok = 1;
                }
            }
            grp->ok[i] = (dec_ok && dec_ok[i] && inserted >= 0) ? 1 : 0;
        }
        inflight_group_t **pp = &fs->inflight;
        while (*pp) {
            if (*pp == grp) {
                *pp = grp->next;
                break;
            }
            pp = &(*pp)->next;
        }
        grp->done = 1;
        pthread_cond_broadcast(&fs->cache_cond);
        inflight_group_release_locked(grp);
        pthread_mutex_unlock(&fs->cache_lock);

        free(decoded);
        free(dec_lens);
        free(dec_ok);

        if (!target_ok) return -EIO;
        *out_slot = target_slot;
        return 0;
    }
}

static void cache_put_chunk(lazyfs_t *fs, int slot) {
    if (slot < 0) return;
    pthread_mutex_lock(&fs->cache_lock);
    if (fs->slots[slot].refcnt > 0) fs->slots[slot].refcnt--;
    pthread_mutex_unlock(&fs->cache_lock);
}

/* ---------------------------------------------------------------- Virtual + Image Inode Helpers */

static uint32_t fnv1a_mem(const char *s, size_t len) {
    uint32_t h = 0x811c9dc5U;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)s[i];
        h *= 0x01000193U;
    }
    return h;
}

static void fill_fuse_attr(const lazyfs_t *fs, uint64_t nodeid, struct fuse_attr *a) {
    memset(a, 0, sizeof(*a));
    a->ino = nodeid;
    a->blksize = fs->chunk_size;
    if (nodeid <= fs->prefix_depth) {
        if (fs->prefix_attrs && nodeid >= 1) {
            const prefix_attr_t *pa = &fs->prefix_attrs[nodeid - 1];
            a->mode = pa->mode ? pa->mode : (S_IFDIR | 0755);
            a->uid = pa->uid;
            a->gid = pa->gid;
        } else {
            a->mode = S_IFDIR | 0755;
        }
        a->nlink = 3;
        return;
    }
    const sbximg_inode_t *ino = &fs->inodes[nodeid - fs->prefix_depth - 1];
    a->size = ino->size;
    a->blocks = (ino->size + 511ULL) / 512ULL;
    int64_t sec = ino->mtime_ns / 1000000000LL;
    int64_t rem = ino->mtime_ns % 1000000000LL;
    if (rem < 0) {
        sec -= 1;
        rem += 1000000000LL;
    }
    a->atime = a->mtime = a->ctime = (uint64_t)sec;
    a->atimensec = a->mtimensec = a->ctimensec = (uint32_t)rem;
    a->mode = ino->mode;
    a->nlink = ino->nlink;
    a->uid = ino->uid;
    a->gid = ino->gid;
    if (S_ISCHR(ino->mode) || S_ISBLK(ino->mode)) {
        dev_t dev = ino->rdev ? makedev((ino->rdev >> 20) & 0xFFFU, ino->rdev & 0xFFFFFU) : 0;
        a->rdev = (uint32_t)dev;
    }
}

static void fill_fuse_entry(const lazyfs_t *fs, uint64_t nodeid, struct fuse_entry_out *e) {
    memset(e, 0, sizeof(*e));
    e->nodeid = nodeid;
    e->generation = 1;
    e->entry_valid = LAZYFS_VALID_SECS;
    e->attr_valid = LAZYFS_VALID_SECS;
    fill_fuse_attr(fs, nodeid, &e->attr);
}

static int lookup_child(const lazyfs_t *fs, uint64_t parent_nodeid, const char *name, size_t nlen, uint64_t *out_child) {
    if (parent_nodeid == 0 || parent_nodeid > fs->prefix_depth + fs->inode_count) return -ENOENT;
    if (parent_nodeid <= fs->prefix_depth) {
        const char *seg = fs->prefix_names[parent_nodeid - 1];
        if (strlen(seg) == nlen && memcmp(seg, name, nlen) == 0) {
            *out_child = parent_nodeid + 1;
            return 0;
        }
        return -ENOENT;
    }

    const sbximg_inode_t *p = &fs->inodes[parent_nodeid - fs->prefix_depth - 1];
    if (!S_ISDIR(p->mode)) return -ENOTDIR;
    if (p->child_count == 0) return -ENOENT;

    uint32_t lo = p->first_child;
    uint32_t hi = p->first_child + p->child_count;
    uint32_t want_hash = fnv1a_mem(name, nlen);
    (void)want_hash;

    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        const sbximg_dentry_t *d = &fs->dentries[mid];
        const char *dname = fs->strings + d->name_off;
        size_t minlen = nlen < d->name_len ? nlen : d->name_len;
        int cmp = memcmp(name, dname, minlen);
        if (cmp == 0) {
            if (nlen == d->name_len) {
                *out_child = (uint64_t)d->child_ino + fs->prefix_depth;
                return 0;
            }
            cmp = (nlen < d->name_len) ? -1 : 1;
        }
        if (cmp < 0) hi = mid;
        else lo = mid + 1;
    }
    return -ENOENT;
}

/* ---------------------------------------------------------------- FUSE Reply & Opcode Handlers */

static void fuse_reply(int fd, uint64_t unique, int32_t err, const void *payload, size_t plen) {
    struct fuse_out_header oh = {
        .len = (uint32_t)(sizeof(oh) + plen),
        .error = err,
        .unique = unique,
    };
    struct iovec iov[2] = {
        {.iov_base = &oh, .iov_len = sizeof(oh)},
        {.iov_base = (void *)payload, .iov_len = plen},
    };
    int iovcnt = (payload && plen > 0) ? 2 : 1;
    for (;;) {
        ssize_t n = writev(fd, iov, iovcnt);
        if (n < 0 && errno == EINTR) continue;
        break;
    }
}

static void handle_fuse_request(lazyfs_t *fs, const uint8_t *req_buf, ssize_t req_len) {
    if (req_len < (ssize_t)sizeof(struct fuse_in_header)) return;
    const struct fuse_in_header *ih = (const struct fuse_in_header *)req_buf;
    const uint8_t *body = req_buf + sizeof(*ih);
    size_t body_len = (size_t)req_len - sizeof(*ih);

    switch (ih->opcode) {
    case FUSE_INIT: {
        if (body_len < sizeof(uint32_t) * 4) {
            fuse_reply(fs->fuse_fd, ih->unique, -EPROTO, NULL, 0);
            return;
        }
        const struct fuse_init_in *in = (const struct fuse_init_in *)body;
        struct fuse_init_out out;
        memset(&out, 0, sizeof(out));
        out.major = FUSE_KERNEL_VERSION;
        out.minor = in->minor < LAZYFS_FUSE_MINOR ? in->minor : LAZYFS_FUSE_MINOR;
        out.max_readahead = LAZYFS_MAX_READ;
        uint32_t wanted = FUSE_ASYNC_READ | FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO |
                          FUSE_PARALLEL_DIROPS | FUSE_MAX_PAGES | FUSE_CACHE_SYMLINKS;
        out.flags = in->flags & wanted;
        out.max_background = 32;
        out.congestion_threshold = 24;
        out.max_write = LAZYFS_MAX_READ;
        out.time_gran = 1;
        out.max_pages = LAZYFS_MAX_READ / 4096U;
        fuse_reply(fs->fuse_fd, ih->unique, 0, &out, sizeof(out));
        return;
    }
    case FUSE_DESTROY:
        fuse_reply(fs->fuse_fd, ih->unique, 0, NULL, 0);
        __atomic_store_n(&fs->stop, 1, __ATOMIC_RELEASE);
        return;
    case FUSE_FORGET:
    case FUSE_BATCH_FORGET:
        return; /* No reply on forget */

    case FUSE_LOOKUP: {
        const char *name = (const char *)body;
        size_t nlen = strnlen(name, body_len);
        uint64_t child = 0;
        int rc = lookup_child(fs, ih->nodeid, name, nlen, &child);
        if (rc != 0) {
            fuse_reply(fs->fuse_fd, ih->unique, rc, NULL, 0);
            return;
        }
        struct fuse_entry_out eo;
        fill_fuse_entry(fs, child, &eo);
        fuse_reply(fs->fuse_fd, ih->unique, 0, &eo, sizeof(eo));
        return;
    }
    case FUSE_GETATTR: {
        if (ih->nodeid == 0 || ih->nodeid > fs->prefix_depth + fs->inode_count) {
            fuse_reply(fs->fuse_fd, ih->unique, -ENOENT, NULL, 0);
            return;
        }
        struct fuse_attr_out ao;
        memset(&ao, 0, sizeof(ao));
        ao.attr_valid = LAZYFS_VALID_SECS;
        fill_fuse_attr(fs, ih->nodeid, &ao.attr);
        fuse_reply(fs->fuse_fd, ih->unique, 0, &ao, sizeof(ao));
        return;
    }
    case FUSE_READLINK: {
        if (ih->nodeid <= fs->prefix_depth || ih->nodeid > fs->prefix_depth + fs->inode_count) {
            fuse_reply(fs->fuse_fd, ih->unique, -EINVAL, NULL, 0);
            return;
        }
        const sbximg_inode_t *ino = &fs->inodes[ih->nodeid - fs->prefix_depth - 1];
        if (!S_ISLNK(ino->mode)) {
            fuse_reply(fs->fuse_fd, ih->unique, -EINVAL, NULL, 0);
            return;
        }
        fuse_reply(fs->fuse_fd, ih->unique, 0, fs->strings + ino->first_child, ino->child_count);
        return;
    }
    case FUSE_OPEN: {
        if (ih->nodeid <= fs->prefix_depth || ih->nodeid > fs->prefix_depth + fs->inode_count) {
            fuse_reply(fs->fuse_fd, ih->unique, -EISDIR, NULL, 0);
            return;
        }
        const struct fuse_open_in *oi = (const struct fuse_open_in *)body;
        if (body_len >= sizeof(*oi) && (oi->flags & O_ACCMODE) != O_RDONLY) {
            fuse_reply(fs->fuse_fd, ih->unique, -EROFS, NULL, 0);
            return;
        }
        struct fuse_open_out oo = {.fh = ih->nodeid, .open_flags = FOPEN_KEEP_CACHE};
        fuse_reply(fs->fuse_fd, ih->unique, 0, &oo, sizeof(oo));
        return;
    }
    case FUSE_RELEASE:
    case FUSE_FLUSH:
    case FUSE_RELEASEDIR:
        fuse_reply(fs->fuse_fd, ih->unique, 0, NULL, 0);
        return;

    case FUSE_OPENDIR: {
        if (ih->nodeid == 0 || ih->nodeid > fs->prefix_depth + fs->inode_count) {
            fuse_reply(fs->fuse_fd, ih->unique, -ENOENT, NULL, 0);
            return;
        }
        struct fuse_open_out oo = {.fh = ih->nodeid, .open_flags = FOPEN_KEEP_CACHE | FOPEN_CACHE_DIR};
        fuse_reply(fs->fuse_fd, ih->unique, 0, &oo, sizeof(oo));
        return;
    }
    case FUSE_READDIR:
    case FUSE_READDIRPLUS: {
        if (body_len < sizeof(struct fuse_read_in) || ih->nodeid == 0 || ih->nodeid > fs->prefix_depth + fs->inode_count) {
            fuse_reply(fs->fuse_fd, ih->unique, -EINVAL, NULL, 0);
            return;
        }
        const struct fuse_read_in *ri = (const struct fuse_read_in *)body;
        int is_plus = (ih->opcode == FUSE_READDIRPLUS);
        uint32_t buf_cap = ri->size;
        if (buf_cap > LAZYFS_READ_BUF_SIZE) buf_cap = LAZYFS_READ_BUF_SIZE;
        uint8_t *out = calloc(1, buf_cap ? buf_cap : 1);
        if (!out) {
            fuse_reply(fs->fuse_fd, ih->unique, -ENOMEM, NULL, 0);
            return;
        }

        uint32_t child_cnt = 0;
        const sbximg_inode_t *p_ino = NULL;
        if (ih->nodeid <= fs->prefix_depth) {
            child_cnt = 1;
        } else {
            p_ino = &fs->inodes[ih->nodeid - fs->prefix_depth - 1];
            if (!S_ISDIR(p_ino->mode)) {
                free(out);
                fuse_reply(fs->fuse_fd, ih->unique, -ENOTDIR, NULL, 0);
                return;
            }
            child_cnt = p_ino->child_count;
        }

        uint64_t off = ri->offset;
        size_t used = 0;
        uint64_t total_entries = 2ULL + child_cnt;
        while (off < total_entries) {
            const char *ename = NULL;
            uint32_t namelen = 0;
            uint32_t dtype = DT_DIR;
            uint64_t c_ino = ih->nodeid;
            int emit_entry = 1;

            if (off == 0) {
                ename = ".";
                namelen = 1;
                c_ino = ih->nodeid;
                emit_entry = 0;
            } else if (off == 1) {
                ename = "..";
                namelen = 2;
                c_ino = (ih->nodeid > 1 && ih->nodeid <= fs->prefix_depth + 1) ? (ih->nodeid - 1) : ih->nodeid;
                emit_entry = 0;
            } else if (ih->nodeid <= fs->prefix_depth) {
                ename = fs->prefix_names[ih->nodeid - 1];
                namelen = (uint32_t)strlen(ename);
                c_ino = ih->nodeid + 1;
                dtype = DT_DIR;
            } else {
                const sbximg_dentry_t *d = &fs->dentries[p_ino->first_child + (uint32_t)(off - 2)];
                ename = fs->strings + d->name_off;
                namelen = d->name_len;
                c_ino = (uint64_t)d->child_ino + fs->prefix_depth;
                dtype = d->dtype;
            }

            size_t rec_sz = is_plus
                ? FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + namelen)
                : FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + namelen);
            if (used + rec_sz > buf_cap) break;

            if (is_plus) {
                struct fuse_direntplus *dp = (struct fuse_direntplus *)(out + used);
                if (emit_entry) {
                    fill_fuse_entry(fs, c_ino, &dp->entry_out);
                } else {
                    memset(&dp->entry_out, 0, sizeof(dp->entry_out));
                }
                dp->dirent.ino = c_ino;
                dp->dirent.off = off + 1;
                dp->dirent.namelen = namelen;
                dp->dirent.type = dtype;
                memcpy(dp->dirent.name, ename, namelen);
            } else {
                struct fuse_dirent *de = (struct fuse_dirent *)(out + used);
                de->ino = c_ino;
                de->off = off + 1;
                de->namelen = namelen;
                de->type = dtype;
                memcpy(de->name, ename, namelen);
            }
            used += rec_sz;
            off++;
        }

        fuse_reply(fs->fuse_fd, ih->unique, 0, out, used);
        free(out);
        return;
    }
    case FUSE_READ: {
        if (body_len < sizeof(struct fuse_read_in) || ih->nodeid <= fs->prefix_depth ||
            ih->nodeid > fs->prefix_depth + fs->inode_count) {
            fuse_reply(fs->fuse_fd, ih->unique, -EINVAL, NULL, 0);
            return;
        }
        const struct fuse_read_in *ri = (const struct fuse_read_in *)body;
        const sbximg_inode_t *ino = &fs->inodes[ih->nodeid - fs->prefix_depth - 1];
        if (!S_ISREG(ino->mode)) {
            fuse_reply(fs->fuse_fd, ih->unique, -EINVAL, NULL, 0);
            return;
        }
        if (ri->offset >= ino->size || ri->size == 0) {
            fuse_reply(fs->fuse_fd, ih->unique, 0, NULL, 0);
            return;
        }
        uint64_t avail = ino->size - ri->offset;
        size_t to_read = (avail < ri->size) ? (size_t)avail : ri->size;
        uint8_t *out = malloc(to_read);
        if (!out) {
            fuse_reply(fs->fuse_fd, ih->unique, -ENOMEM, NULL, 0);
            return;
        }

        uint64_t ext_q = (ino->size <= fs->chunk_size) ? 0ULL : (ri->offset / fs->chunk_size);
        uint32_t ext_idx = (ext_q > (uint64_t)ino->child_count) ? ino->child_count : (uint32_t)ext_q;
        uint64_t ext_base = (ino->size <= fs->chunk_size) ? 0ULL : (ext_q * fs->chunk_size);
        size_t copied = 0;

        while (copied < to_read) {
            if (ext_idx >= ino->child_count) {
                memset(out + copied, 0, to_read - copied);
                copied = to_read;
                break;
            }
            const sbximg_extent_t *ext = &fs->extents[ino->first_child + ext_idx];
            if (ext->length == 0) {
                memset(out + copied, 0, to_read - copied);
                copied = to_read;
                break;
            }
            uint64_t cur_off = ri->offset + copied;
            uint64_t in_ext_u64 = (cur_off >= ext_base) ? (cur_off - ext_base) : 0ULL;
            size_t in_ext_off = (in_ext_u64 <= (uint64_t)SIZE_MAX) ? (size_t)in_ext_u64 : (size_t)ext->length;
            size_t rem_ext = (in_ext_off < ext->length) ? (ext->length - in_ext_off) : 0;
            size_t take = (to_read - copied < rem_ext) ? (to_read - copied) : rem_ext;
            if (take > 0) {
                if (ext->chunk_idx == SBXIMG_CHUNK_IDX_ZERO) {
                    memset(out + copied, 0, take);
                } else {
                    int slot = -1;
                    int crc = cache_get_chunk(fs, ext->chunk_idx, &slot);
                    if (crc != 0) {
                        free(out);
                        fuse_reply(fs->fuse_fd, ih->unique, crc, NULL, 0);
                        return;
                    }
                    const uint8_t *cdata = fs->slots[slot].data;
                    uint64_t copy_from_u64 = (uint64_t)ext->in_chunk_off + (uint64_t)in_ext_off;
                    if (copy_from_u64 > fs->slots[slot].len || take > fs->slots[slot].len - (size_t)copy_from_u64) {
                        cache_put_chunk(fs, slot);
                        free(out);
                        fuse_reply(fs->fuse_fd, ih->unique, -EIO, NULL, 0);
                        return;
                    }
                    memcpy(out + copied, cdata + (size_t)copy_from_u64, take);
                    cache_put_chunk(fs, slot);
                }
                copied += take;
            }
            ext_base += ext->length;
            ext_idx++;
        }

        fuse_reply(fs->fuse_fd, ih->unique, 0, out, copied);
        free(out);
        return;
    }
    case FUSE_GETXATTR: {
        if (body_len < sizeof(struct fuse_getxattr_in) || ih->nodeid == 0 ||
            ih->nodeid > fs->prefix_depth + fs->inode_count) {
            fuse_reply(fs->fuse_fd, ih->unique, -ENODATA, NULL, 0);
            return;
        }
        if (ih->nodeid <= fs->prefix_depth) {
            fuse_reply(fs->fuse_fd, ih->unique, -ENODATA, NULL, 0);
            return;
        }
        const struct fuse_getxattr_in *gi = (const struct fuse_getxattr_in *)body;
        const char *xname = (const char *)(body + sizeof(*gi));
        size_t xname_len = strnlen(xname, body_len - sizeof(*gi));
        const sbximg_inode_t *ino = &fs->inodes[ih->nodeid - fs->prefix_depth - 1];

        const uint8_t *val = NULL;
        uint32_t vlen = 0;
        for (uint32_t i = 0; i < ino->xattr_count; i++) {
            const sbximg_xattr_t *x = &fs->xattrs[ino->first_xattr + i];
            if (x->name_len == xname_len && memcmp(fs->strings + x->name_off, xname, xname_len) == 0) {
                val = fs->xvals + x->val_off;
                vlen = x->val_len;
                break;
            }
        }
        if (!val && (ino->flags & SBXIMG_INODE_FLAG_OPAQUE) &&
            xname_len == 22 && memcmp(xname, "trusted.overlay.opaque", 22) == 0) {
            val = (const uint8_t *)"y";
            vlen = 1;
        }
        if (!val) {
            fuse_reply(fs->fuse_fd, ih->unique, -ENODATA, NULL, 0);
            return;
        }
        if (gi->size == 0) {
            struct fuse_getxattr_out go = {.size = vlen};
            fuse_reply(fs->fuse_fd, ih->unique, 0, &go, sizeof(go));
            return;
        }
        if (gi->size < vlen) {
            fuse_reply(fs->fuse_fd, ih->unique, -ERANGE, NULL, 0);
            return;
        }
        fuse_reply(fs->fuse_fd, ih->unique, 0, val, vlen);
        return;
    }
    case FUSE_LISTXATTR: {
        if (body_len < sizeof(struct fuse_getxattr_in) || ih->nodeid == 0 ||
            ih->nodeid > fs->prefix_depth + fs->inode_count) {
            fuse_reply(fs->fuse_fd, ih->unique, -EINVAL, NULL, 0);
            return;
        }
        const struct fuse_getxattr_in *gi = (const struct fuse_getxattr_in *)body;
        if (ih->nodeid <= fs->prefix_depth) {
            if (gi->size == 0) {
                struct fuse_getxattr_out go = {.size = 0};
                fuse_reply(fs->fuse_fd, ih->unique, 0, &go, sizeof(go));
            } else {
                fuse_reply(fs->fuse_fd, ih->unique, 0, NULL, 0);
            }
            return;
        }
        const sbximg_inode_t *ino = &fs->inodes[ih->nodeid - fs->prefix_depth - 1];
        size_t need = 0;
        int has_opaque_entry = 0;
        for (uint32_t i = 0; i < ino->xattr_count; i++) {
            const sbximg_xattr_t *x = &fs->xattrs[ino->first_xattr + i];
            need += (size_t)x->name_len + 1;
            if (x->name_len == 22 && memcmp(fs->strings + x->name_off, "trusted.overlay.opaque", 22) == 0) {
                has_opaque_entry = 1;
            }
        }
        int synth_opaque = (!has_opaque_entry && (ino->flags & SBXIMG_INODE_FLAG_OPAQUE));
        if (synth_opaque) need += 23;
        if (gi->size == 0) {
            struct fuse_getxattr_out go = {.size = (uint32_t)need};
            fuse_reply(fs->fuse_fd, ih->unique, 0, &go, sizeof(go));
            return;
        }
        if (gi->size < need) {
            fuse_reply(fs->fuse_fd, ih->unique, -ERANGE, NULL, 0);
            return;
        }
        if (need == 0) {
            fuse_reply(fs->fuse_fd, ih->unique, 0, NULL, 0);
            return;
        }
        char *lbuf = malloc(need);
        if (!lbuf) {
            fuse_reply(fs->fuse_fd, ih->unique, -ENOMEM, NULL, 0);
            return;
        }
        size_t pos = 0;
        for (uint32_t i = 0; i < ino->xattr_count; i++) {
            const sbximg_xattr_t *x = &fs->xattrs[ino->first_xattr + i];
            memcpy(lbuf + pos, fs->strings + x->name_off, x->name_len);
            pos += x->name_len;
            lbuf[pos++] = '\0';
        }
        if (synth_opaque) {
            memcpy(lbuf + pos, "trusted.overlay.opaque", 23);
        }
        fuse_reply(fs->fuse_fd, ih->unique, 0, lbuf, need);
        free(lbuf);
        return;
    }
    case FUSE_STATFS: {
        struct fuse_statfs_out so;
        memset(&so, 0, sizeof(so));
        so.st.bsize = fs->chunk_size;
        so.st.frsize = fs->chunk_size;
        so.st.blocks = (fs->total_logical_bytes + fs->chunk_size - 1) / fs->chunk_size;
        so.st.files = fs->inode_count + fs->prefix_depth;
        so.st.namelen = 255;
        fuse_reply(fs->fuse_fd, ih->unique, 0, &so, sizeof(so));
        return;
    }
    case FUSE_ACCESS:
        fuse_reply(fs->fuse_fd, ih->unique, 0, NULL, 0);
        return;

    case FUSE_SETATTR:
    case FUSE_SYMLINK:
    case FUSE_MKNOD:
    case FUSE_MKDIR:
    case FUSE_UNLINK:
    case FUSE_RMDIR:
    case FUSE_RENAME:
    case FUSE_RENAME2:
    case FUSE_LINK:
    case FUSE_WRITE:
    case FUSE_CREATE:
    case FUSE_SETXATTR:
    case FUSE_REMOVEXATTR:
        fuse_reply(fs->fuse_fd, ih->unique, -EROFS, NULL, 0);
        return;

    default:
        fuse_reply(fs->fuse_fd, ih->unique, -ENOSYS, NULL, 0);
        return;
    }
}

static int g_sig_pipe[2] = {-1, -1};
static lazyfs_t *g_sig_fs = NULL;

static void handle_term_sig(int sig) {
    (void)sig;
    if (g_sig_fs) __atomic_store_n(&g_sig_fs->stop, 1, __ATOMIC_RELEASE);
    if (g_sig_pipe[1] >= 0) {
        char b = 'T';
        (void)write(g_sig_pipe[1], &b, 1);
    }
}

static void handle_hup_sig(int sig) {
    (void)sig;
    if (g_sig_fs) __atomic_store_n(&g_sig_fs->reload_req, 1, __ATOMIC_RELEASE);
}

static void handle_usr1_sig(int sig) {
    (void)sig;
}

typedef struct {
    lazyfs_t *fs;
    int done;
    pthread_t tid;
} worker_ctx_t;

static void *worker_loop(void *arg) {
    worker_ctx_t *wctx = (worker_ctx_t *)arg;
    lazyfs_t *fs = wctx->fs;
    uint8_t *buf = malloc(LAZYFS_READ_BUF_SIZE);
    if (buf) {
        while (!__atomic_load_n(&fs->stop, __ATOMIC_ACQUIRE)) {
            ssize_t n = read(fs->fuse_fd, buf, LAZYFS_READ_BUF_SIZE);
            if (n < 0) {
                if (errno == EINTR) {
                    if (__atomic_load_n(&fs->stop, __ATOMIC_ACQUIRE)) break;
                    continue;
                }
                if (errno == EAGAIN || errno == ENOENT) continue;
                break;
            }
            if (n == 0) break;
            handle_fuse_request(fs, buf, n);
        }
        free(buf);
    }
    __atomic_store_n(&wctx->done, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&fs->exited_workers, 1, __ATOMIC_ACQ_REL);
    if (g_sig_pipe[1] >= 0) {
        char b = 'E';
        (void)write(g_sig_pipe[1], &b, 1);
    }
    return NULL;
}

/* ---------------------------------------------------------------- Prefix & CLI */

static void resolve_prefix_attrs(const char *stat_root, lazyfs_t *fs) {
    if (fs->prefix_depth == 0) return;
    fs->prefix_attrs = calloc(fs->prefix_depth, sizeof(prefix_attr_t));
    if (!fs->prefix_attrs) return;
    for (uint32_t i = 0; i < fs->prefix_depth; i++) {
        fs->prefix_attrs[i].mode = S_IFDIR | 0755;
        fs->prefix_attrs[i].uid = 0;
        fs->prefix_attrs[i].gid = 0;
    }

    const char *roots_raw = (stat_root && *stat_root) ? stat_root : "/";
    for (uint32_t i = 0; i < fs->prefix_depth; i++) {
        char rel[PATH_MAX];
        rel[0] = '\0';
        size_t rpos = 0;
        for (uint32_t j = 0; j < i; j++) {
            int n = snprintf(rel + rpos, sizeof(rel) - rpos, "/%s", fs->prefix_names[j]);
            if (n < 0 || (size_t)n >= sizeof(rel) - rpos) { rpos = 0; rel[0] = '\0'; break; }
            rpos += (size_t)n;
        }
        char *rcopy = strdup(roots_raw);
        if (!rcopy) break;
        char *save = NULL;
        for (char *root = strtok_r(rcopy, ":", &save); root != NULL; root = strtok_r(NULL, ":", &save)) {
            if (!*root) continue;
            char cand[PATH_MAX];
            size_t rlen = strlen(root);
            while (rlen > 1 && root[rlen - 1] == '/') rlen--;
            if (rlen == 1 && root[0] == '/') {
                snprintf(cand, sizeof(cand), "%s", rel[0] ? rel : "/");
            } else {
                size_t rel_len = strlen(rel);
                if (rlen >= sizeof(cand) || rel_len >= sizeof(cand) - rlen) continue;
                memcpy(cand, root, rlen);
                memcpy(cand + rlen, rel, rel_len + 1);
            }
            struct stat st;
            if (lstat(cand, &st) == 0 && S_ISDIR(st.st_mode)) {
                fs->prefix_attrs[i].mode = S_IFDIR | (uint32_t)(st.st_mode & 07777);
                fs->prefix_attrs[i].uid = st.st_uid;
                fs->prefix_attrs[i].gid = st.st_gid;
                break;
            }
        }
        free(rcopy);
    }
}

static int parse_prefix(const char *raw, const char *stat_root, lazyfs_t *fs) {
    if (!raw || !*raw || strcmp(raw, "/") == 0) return 0;
    char *copy = strdup(raw);
    if (!copy) return -1;
    uint32_t cap = 8, cnt = 0;
    char **segs = calloc(cap, sizeof(char *));
    if (!segs) { free(copy); return -1; }

    char *save = NULL;
    for (char *tok = strtok_r(copy, "/", &save); tok != NULL; tok = strtok_r(NULL, "/", &save)) {
        if (strcmp(tok, ".") == 0 || *tok == '\0') continue;
        if (strcmp(tok, "..") == 0) {
            for (uint32_t i = 0; i < cnt; i++) free(segs[i]);
            free(segs);
            free(copy);
            return -1;
        }
        if (cnt == cap) {
            cap *= 2;
            char **ns = realloc(segs, cap * sizeof(char *));
            if (!ns) {
                for (uint32_t i = 0; i < cnt; i++) free(segs[i]);
                free(segs);
                free(copy);
                return -1;
            }
            segs = ns;
        }
        segs[cnt++] = strdup(tok);
    }
    free(copy);
    fs->prefix_depth = cnt;
    fs->prefix_names = segs;
    resolve_prefix_attrs(stat_root, fs);
    return 0;
}

static void write_pid_file(const char *path) {
    if (!path || !*path) return;
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        char buf[32];
        int n = snprintf(buf, sizeof(buf), "%ld\n", (long)getpid());
        if (n > 0) (void)write(fd, buf, (size_t)n);
        close(fd);
    }
}

static void cleanup_lazyfs(lazyfs_t *fs) {
    cache_destroy(fs);
    free(fs->toc_buf);
    fs->toc_buf = NULL;
    if (fs->local_fd >= 0) { close(fs->local_fd); fs->local_fd = -1; }
    endpoint_release(fs->primary_ep); fs->primary_ep = NULL;
    endpoint_release(fs->fallback_ep); fs->fallback_ep = NULL;
    free(fs->refresh_url); fs->refresh_url = NULL;
    free(fs->refresh_token_file); fs->refresh_token_file = NULL;
    free(fs->config_file); fs->config_file = NULL;
    free(fs->prefix_stat_root); fs->prefix_stat_root = NULL;
    if (fs->prefix_names) {
        for (uint32_t i = 0; i < fs->prefix_depth; i++) free(fs->prefix_names[i]);
        free(fs->prefix_names);
        fs->prefix_names = NULL;
    }
    free(fs->prefix_attrs); fs->prefix_attrs = NULL;
    pthread_mutex_destroy(&fs->ep_lock);
    pthread_mutex_destroy(&fs->refresh_lock);
}

static int run_mount_daemon(lazyfs_t *fs, const char *mountpoint, const char *pid_file, int ready_wfd, uint64_t t0) {
    if (ready_wfd >= 0 && ready_wfd <= STDERR_FILENO) {
        int nfd = fcntl(ready_wfd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        close(ready_wfd);
        ready_wfd = nfd;
    }
    if (load_toc(fs, (uint32_t)(fs->toc_bytes ? fs->toc_bytes : LAZYFS_DEFAULT_TOC_HINT)) != 0) {
        if (ready_wfd >= 0) dprintf(ready_wfd, "ERR failed loading SBXIMG1 TOC\n");
        return 1;
    }
    if (cache_init(fs, fs->cache_slots ? fs->cache_slots : LAZYFS_DEFAULT_CACHE_MB) != 0) {
        if (ready_wfd >= 0) dprintf(ready_wfd, "ERR failed initializing chunk cache\n");
        return 1;
    }

    if (pipe2(g_sig_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        if (ready_wfd >= 0) dprintf(ready_wfd, "ERR pipe2: %s\n", strerror(errno));
        return 1;
    }
    g_sig_fs = fs;

    struct sigaction sa_term, sa_hup, sa_usr1;
    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = handle_term_sig;
    sigemptyset(&sa_term.sa_mask);
    sigaction(SIGTERM, &sa_term, NULL);
    sigaction(SIGINT, &sa_term, NULL);

    memset(&sa_hup, 0, sizeof(sa_hup));
    sa_hup.sa_handler = handle_hup_sig;
    sa_hup.sa_flags = SA_RESTART;
    sigemptyset(&sa_hup.sa_mask);
    sigaction(SIGHUP, &sa_hup, NULL);

    memset(&sa_usr1, 0, sizeof(sa_usr1));
    sa_usr1.sa_handler = handle_usr1_sig;
    sigemptyset(&sa_usr1.sa_mask);
    sigaction(SIGUSR1, &sa_usr1, NULL);

    fs->fuse_fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (fs->fuse_fd < 0) {
        if (ready_wfd >= 0) dprintf(ready_wfd, "ERR open(/dev/fuse): %s\n", strerror(errno));
        close(g_sig_pipe[0]); close(g_sig_pipe[1]);
        g_sig_pipe[0] = g_sig_pipe[1] = -1;
        return 1;
    }

    char mopts[256];
    snprintf(mopts, sizeof(mopts),
             "fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,default_permissions,max_read=%u",
             fs->fuse_fd, LAZYFS_MAX_READ);
    if (mount("sbx-lazyfs", mountpoint, "fuse.sbx-lazyfs", MS_RDONLY | MS_NOSUID, mopts) != 0) {
        int e = errno;
        if (ready_wfd >= 0) dprintf(ready_wfd, "ERR mount(%s): %s\n", mountpoint, strerror(e));
        close(fs->fuse_fd); fs->fuse_fd = -1;
        close(g_sig_pipe[0]); close(g_sig_pipe[1]);
        g_sig_pipe[0] = g_sig_pipe[1] = -1;
        return 1;
    }

    if (ready_wfd >= 0) {
        /* Daemonize cleanly before spawning worker threads so stdio/cwd/session changes never race workers. */
        write_pid_file(pid_file);
        setsid();
        if ((!fs->config_file || fs->config_file[0] == '/') &&
            (!fs->refresh_token_file || fs->refresh_token_file[0] == '/')) {
            (void)chdir("/");
        }
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
    }

    uint32_t nw = fs->workers ? fs->workers : LAZYFS_DEFAULT_WORKERS;
    if (nw > LAZYFS_MAX_WORKERS) nw = LAZYFS_MAX_WORKERS;
    worker_ctx_t *wctxs = calloc(nw, sizeof(worker_ctx_t));
    if (!wctxs) {
        if (pid_file) unlink(pid_file);
        if (ready_wfd >= 0) { dprintf(ready_wfd, "ERR OOM allocating worker contexts\n"); close(ready_wfd); }
        umount2(mountpoint, MNT_DETACH);
        close(fs->fuse_fd); fs->fuse_fd = -1;
        close(g_sig_pipe[0]); close(g_sig_pipe[1]);
        g_sig_pipe[0] = g_sig_pipe[1] = -1;
        return 1;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    (void)pthread_attr_setstacksize(&attr, 512U * 1024U);
    uint32_t created_nw = 0;
    int create_failed = 0;
    for (uint32_t i = 0; i < nw; i++) {
        wctxs[i].fs = fs;
        wctxs[i].done = 0;
        if (pthread_create(&wctxs[i].tid, &attr, worker_loop, &wctxs[i]) != 0) {
            create_failed = 1;
            break;
        }
        created_nw++;
    }
    pthread_attr_destroy(&attr);

    if (create_failed) {
        __atomic_store_n(&fs->stop, 1, __ATOMIC_RELEASE);
        pthread_mutex_lock(&fs->cache_lock);
        pthread_cond_broadcast(&fs->cache_cond);
        pthread_mutex_unlock(&fs->cache_lock);
        while (__atomic_load_n(&fs->exited_workers, __ATOMIC_ACQUIRE) < created_nw) {
            for (uint32_t i = 0; i < created_nw; i++) {
                if (!__atomic_load_n(&wctxs[i].done, __ATOMIC_ACQUIRE)) pthread_kill(wctxs[i].tid, SIGUSR1);
            }
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 10000000L};
            nanosleep(&ts, NULL);
        }
        for (uint32_t i = 0; i < created_nw; i++) pthread_join(wctxs[i].tid, NULL);
        free(wctxs);
        if (pid_file) unlink(pid_file);
        if (ready_wfd >= 0) { dprintf(ready_wfd, "ERR pthread_create failed\n"); close(ready_wfd); }
        umount2(mountpoint, MNT_DETACH);
        close(fs->fuse_fd); fs->fuse_fd = -1;
        close(g_sig_pipe[0]); close(g_sig_pipe[1]);
        g_sig_pipe[0] = g_sig_pipe[1] = -1;
        return 1;
    }

    uint64_t ms = monotonic_ms() - t0;
    if (ready_wfd < 0) write_pid_file(pid_file);
    if (ready_wfd >= 0) {
        dprintf(ready_wfd, "OK toc_rtts=%llu toc_bytes=%llu inodes=%u chunks=%u ms=%llu\n",
                (unsigned long long)fs->toc_rtts,
                (unsigned long long)fs->toc_bytes,
                fs->inode_count,
                fs->chunk_count,
                (unsigned long long)ms);
        close(ready_wfd);
    } else {
        fprintf(stderr, "sbx-timing: phase=lazyfs_mount toc_rtts=%llu toc_bytes=%llu inodes=%u chunks=%u ms=%llu\n",
                (unsigned long long)fs->toc_rtts,
                (unsigned long long)fs->toc_bytes,
                fs->inode_count,
                fs->chunk_count,
                (unsigned long long)ms);
        fflush(stderr);
    }

    /* Coordinator waits on g_sig_pipe for SIGTERM/SIGINT or FUSE_DESTROY/ENODEV exit. */
    while (__atomic_load_n(&fs->exited_workers, __ATOMIC_ACQUIRE) < created_nw) {
        struct pollfd pfd = {.fd = g_sig_pipe[0], .events = POLLIN, .revents = 0};
        int timeout_ms = __atomic_load_n(&fs->stop, __ATOMIC_ACQUIRE) ? 20 : 1000;
        (void)poll(&pfd, 1, timeout_ms);
        char drain[64];
        int saw_event = 0;
        while (read(g_sig_pipe[0], drain, sizeof(drain)) > 0) saw_event = 1;
        if (saw_event || __atomic_load_n(&fs->exited_workers, __ATOMIC_ACQUIRE) > 0) {
            __atomic_store_n(&fs->stop, 1, __ATOMIC_RELEASE);
            pthread_mutex_lock(&fs->cache_lock);
            pthread_cond_broadcast(&fs->cache_cond);
            pthread_mutex_unlock(&fs->cache_lock);
            for (uint32_t i = 0; i < created_nw; i++) {
                if (!__atomic_load_n(&wctxs[i].done, __ATOMIC_ACQUIRE)) {
                    pthread_kill(wctxs[i].tid, SIGUSR1);
                }
            }
        }
    }

    for (uint32_t i = 0; i < created_nw; i++) {
        pthread_join(wctxs[i].tid, NULL);
    }
    free(wctxs);
    close(fs->fuse_fd); fs->fuse_fd = -1;
    close(g_sig_pipe[0]); close(g_sig_pipe[1]);
    g_sig_pipe[0] = g_sig_pipe[1] = -1;
    g_sig_fs = NULL;
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

    lazyfs_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.toc_hint = LAZYFS_DEFAULT_TOC_HINT;
    cfg.cache_mb = LAZYFS_DEFAULT_CACHE_MB;
    cfg.readahead = LAZYFS_DEFAULT_READAHEAD;
    cfg.workers = LAZYFS_DEFAULT_WORKERS;

    const char *local_file = NULL;
    const char *mountpoint = NULL;
    const char *pid_file = NULL;
    int config_fd = -1;
    int foreground = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) { free(cfg.url); cfg.url = strdup(argv[++i]); }
        else if (strcmp(argv[i], "--fallback-url") == 0 && i + 1 < argc) { free(cfg.fallback_url); cfg.fallback_url = strdup(argv[++i]); }
        else if (strcmp(argv[i], "--refresh-url") == 0 && i + 1 < argc) { free(cfg.refresh_url); cfg.refresh_url = strdup(argv[++i]); }
        else if (strcmp(argv[i], "--refresh-token-file") == 0 && i + 1 < argc) { free(cfg.refresh_token_file); cfg.refresh_token_file = strdup(argv[++i]); }
        else if (strcmp(argv[i], "--config-file") == 0 && i + 1 < argc) { free(cfg.config_file); cfg.config_file = strdup(argv[++i]); }
        else if (strcmp(argv[i], "--config-fd") == 0 && i + 1 < argc) config_fd = (int)strtol(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--local-file") == 0 && i + 1 < argc) local_file = argv[++i];
        else if (strcmp(argv[i], "--mount") == 0 && i + 1 < argc) mountpoint = argv[++i];
        else if (strcmp(argv[i], "--prefix") == 0 && i + 1 < argc) { free(cfg.prefix); cfg.prefix = strdup(argv[++i]); }
        else if (strcmp(argv[i], "--prefix-stat-root") == 0 && i + 1 < argc) { free(cfg.prefix_stat_root); cfg.prefix_stat_root = strdup(argv[++i]); }
        else if (strcmp(argv[i], "--pid-file") == 0 && i + 1 < argc) pid_file = argv[++i];
        else if (strcmp(argv[i], "--toc-hint") == 0 && i + 1 < argc) cfg.toc_hint = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--cache-mb") == 0 && i + 1 < argc) cfg.cache_mb = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--readahead-chunks") == 0 && i + 1 < argc) cfg.readahead = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--workers") == 0 && i + 1 < argc) cfg.workers = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--daemon") == 0) foreground = 0;
        else if (strcmp(argv[i], "--foreground") == 0) foreground = 1;
        else {
            log_err("unknown or incomplete option: %s", argv[i]);
            free_lazyfs_cfg(&cfg);
            return 2;
        }
    }

    if (config_fd >= 0) {
        if (load_kv_from_fd(config_fd, &cfg) != 0) {
            close(config_fd);
            log_err("failed reading --config-fd");
            free_lazyfs_cfg(&cfg);
            return 2;
        }
        close(config_fd);
    }
    if (cfg.config_file && *cfg.config_file && (!cfg.url || !*cfg.url)) {
        if (load_kv_from_file(cfg.config_file, &cfg) != 0) {
            log_err("failed reading --config-file %s", cfg.config_file);
            free_lazyfs_cfg(&cfg);
            return 2;
        }
    }

    if (!mountpoint || ((!cfg.url || !*cfg.url) && !local_file)) {
        log_err("usage: sbx-lazyfs (--url URL | --config-fd FD | --config-file PATH | --local-file PATH) --mount DIR [options]");
        free_lazyfs_cfg(&cfg);
        return 2;
    }

    if (zstd_init_backend() != 0) {
        free_lazyfs_cfg(&cfg);
        return 1;
    }

    lazyfs_t fs;
    memset(&fs, 0, sizeof(fs));
    pthread_mutex_init(&fs.ep_lock, NULL);
    pthread_mutex_init(&fs.refresh_lock, NULL);
    fs.local_fd = -1;
    fs.fuse_fd = -1;
    fs.toc_bytes = cfg.toc_hint ? cfg.toc_hint : LAZYFS_DEFAULT_TOC_HINT;
    fs.cache_slots = cfg.cache_mb ? cfg.cache_mb : LAZYFS_DEFAULT_CACHE_MB;
    fs.readahead_chunks = cfg.readahead ? cfg.readahead : 1;
    fs.workers = cfg.workers ? cfg.workers : LAZYFS_DEFAULT_WORKERS;
    if (fs.workers > LAZYFS_MAX_WORKERS) fs.workers = LAZYFS_MAX_WORKERS;
    fs.refresh_url = cfg.refresh_url; cfg.refresh_url = NULL;
    fs.refresh_token_file = cfg.refresh_token_file; cfg.refresh_token_file = NULL;
    fs.config_file = cfg.config_file; cfg.config_file = NULL;
    fs.prefix_stat_root = cfg.prefix_stat_root; cfg.prefix_stat_root = NULL;

    if (parse_prefix(cfg.prefix, fs.prefix_stat_root, &fs) != 0) {
        log_err("invalid --prefix: %s", cfg.prefix);
        free_lazyfs_cfg(&cfg);
        cleanup_lazyfs(&fs);
        return 2;
    }

    if (local_file) {
        fs.local_fd = open(local_file, O_RDONLY | O_CLOEXEC);
        if (fs.local_fd < 0) {
            log_err("cannot open local file %s: %s", local_file, strerror(errno));
            free_lazyfs_cfg(&cfg);
            cleanup_lazyfs(&fs);
            return 1;
        }
    } else {
        fs.primary_ep = endpoint_create(cfg.url);
        if (!fs.primary_ep) {
            log_err("invalid or unresolvable URL");
            free_lazyfs_cfg(&cfg);
            cleanup_lazyfs(&fs);
            return 1;
        }
        if (cfg.fallback_url && *cfg.fallback_url) {
            fs.fallback_ep = endpoint_create(cfg.fallback_url);
        }
    }
    free_lazyfs_cfg(&cfg);

    uint64_t t0 = monotonic_ms();
    if (foreground) {
        int rc = run_mount_daemon(&fs, mountpoint, pid_file, -1, t0);
        cleanup_lazyfs(&fs);
        return rc;
    }

    int ready_pipe[2];
    if (pipe2(ready_pipe, O_CLOEXEC) != 0) {
        log_err("pipe2 failed: %s", strerror(errno));
        cleanup_lazyfs(&fs);
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        log_err("fork failed: %s", strerror(errno));
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        cleanup_lazyfs(&fs);
        return 1;
    }
    if (pid == 0) {
        close(ready_pipe[0]);
        int rc = run_mount_daemon(&fs, mountpoint, pid_file, ready_pipe[1], t0);
        cleanup_lazyfs(&fs);
        return rc;
    }

    close(ready_pipe[1]);
    char status[512];
    ssize_t rn = read(ready_pipe[0], status, sizeof(status) - 1);
    close(ready_pipe[0]);
    if (rn <= 0) {
        int st = 0;
        waitpid_eintr(pid, &st);
        log_err("daemon exited prematurely before mount");
        cleanup_lazyfs(&fs);
        return 1;
    }
    status[rn] = '\0';
    char *nl = strchr(status, '\n');
    if (nl) *nl = '\0';
    if (strncmp(status, "OK ", 3) == 0) {
        fprintf(stderr, "sbx-timing: phase=lazyfs_mount %s\n", status + 3);
        fflush(stderr);
        cleanup_lazyfs(&fs);
        return 0;
    }
    int st = 0;
    waitpid_eintr(pid, &st);
    log_err("%s", strncmp(status, "ERR ", 4) == 0 ? status + 4 : status);
    cleanup_lazyfs(&fs);
    return 1;
}
