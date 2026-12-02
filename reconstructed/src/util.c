#include "util.h"

#include <stdio.h>
#include <string.h>

/* ---- MD5 (RFC 1321), needed for the HWID line the original prints ---- */
typedef struct {
    uint32_t h[4];
    uint64_t len;
    unsigned char buf[64];
    size_t used;
} md5_ctx;

static uint32_t rol32(uint32_t v, unsigned n) { return (v << n) | (v >> (32 - n)); }

static void md5_block(md5_ctx *c, const unsigned char *p) {
    static const uint32_t K[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,
        0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,
        0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,
        0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,
        0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,
        0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,
        0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,
        0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,
        0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
    static const unsigned S[64] = {7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
                                   5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
                                   4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
                                   6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
    uint32_t M[16];
    for (int i = 0; i < 16; ++i) {
        M[i] = (uint32_t)p[i*4] | ((uint32_t)p[i*4+1] << 8) |
               ((uint32_t)p[i*4+2] << 16) | ((uint32_t)p[i*4+3] << 24);
    }
    uint32_t a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3];
    for (int i = 0; i < 64; ++i) {
        uint32_t f;
        int g;
        if (i < 16)      { f = (b & d) | (~b & e); g = i; }
        else if (i < 32) { f = (e & b) | (~e & d); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ d ^ e;          g = (3 * i + 5) % 16; }
        else             { f = d ^ (b | ~e);       g = (7 * i) % 16; }
        uint32_t tmp = e;
        e = d;
        d = b;
        b = b + rol32(a + f + K[i] + M[g], S[i]);
        a = tmp;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += d; c->h[3] += e;
}

static void md5_init(md5_ctx *c) {
    c->h[0] = 0x67452301; c->h[1] = 0xefcdab89;
    c->h[2] = 0x98badcfe; c->h[3] = 0x10325476;
    c->len = 0; c->used = 0;
}

static void md5_update(md5_ctx *c, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    c->len += len;
    while (len) {
        size_t take = 64 - c->used;
        if (take > len) take = len;
        memcpy(c->buf + c->used, p, take);
        c->used += take; p += take; len -= take;
        if (c->used == 64) { md5_block(c, c->buf); c->used = 0; }
    }
}

static void md5_final(md5_ctx *c, unsigned char out[16]) {
    uint64_t bits = c->len * 8;
    unsigned char pad = 0x80;
    md5_update(c, &pad, 1);
    unsigned char zero = 0;
    while (c->used != 56) md5_update(c, &zero, 1);
    unsigned char lenbuf[8];
    for (int i = 0; i < 8; ++i) lenbuf[i] = (unsigned char)(bits >> (8 * i));
    md5_update(c, lenbuf, 8);
    for (int i = 0; i < 4; ++i) {
        out[i*4]   = (unsigned char)(c->h[i]);
        out[i*4+1] = (unsigned char)(c->h[i] >> 8);
        out[i*4+2] = (unsigned char)(c->h[i] >> 16);
        out[i*4+3] = (unsigned char)(c->h[i] >> 24);
    }
}

void util_md5_hex(const void *data, size_t len, char out[33]) {
    md5_ctx c;
    unsigned char d[16];
    md5_init(&c);
    md5_update(&c, data, len);
    md5_final(&c, d);
    for (int i = 0; i < 16; ++i) sprintf(out + i * 2, "%02x", d[i]);
    out[32] = 0;
}

/* ---- filesystem ---- */
void util_join(char *out, size_t n, const char *a, const char *b) {
    if (!b || !*b) { snprintf(out, n, "%s", a); return; }
    size_t la = strlen(a);
    int sep = la && (a[la - 1] == '\\' || a[la - 1] == '/') ? 0 : 1;
    snprintf(out, n, "%s%s%s", a, sep ? "\\" : "", b);
}

void util_exe_dir(char *out, size_t n) {
    GetModuleFileNameA(NULL, out, (DWORD)n);
    char *slash = strrchr(out, '\\');
    if (slash) *slash = 0;
}

void util_expand(const char *in, char *out, size_t n) {
    if (!ExpandEnvironmentStringsA(in, out, (DWORD)n)) snprintf(out, n, "%s", in);
}

int util_exists(const char *path) {
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

int util_read_file(const char *path, unsigned char **data, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return 0; }
    unsigned char *buf = (unsigned char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return 0; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    *data = buf;
    *len = got;
    return 1;
}

int util_write_file(const char *path, const void *data, size_t len) {
    util_mkdirs(path);
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    size_t put = fwrite(data, 1, len, f);
    fclose(f);
    return put == len;
}

int util_copy_file(const char *src, const char *dst) {
    util_mkdirs(dst);
    return CopyFileA(src, dst, FALSE) != 0;
}

/* Creates the parent directories of a file path. */
void util_mkdirs(const char *path) {
    char tmp[MAX_PATH];
    snprintf(tmp, sizeof tmp, "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            char keep = *p;
            *p = 0;
            CreateDirectoryA(tmp, NULL);
            *p = keep;
        }
    }
    char *slash = strrchr(tmp, '\\');
    if (!slash) slash = strrchr(tmp, '/');
    if (slash) {
        *slash = 0;
        CreateDirectoryA(tmp, NULL);
    }
}

uint64_t util_file_size(const char *path) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &d)) return 0;
    return ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}
