#pragma once
#include <stddef.h>
#include <stdint.h>
#include <windows.h>

void util_exe_dir(char *out, size_t n);
void util_expand(const char *in, char *out, size_t n);
int util_read_file(const char *path, unsigned char **data, size_t *len);
int util_write_file(const char *path, const void *data, size_t len);
int util_copy_file(const char *src, const char *dst);
void util_mkdirs(const char *path);
void util_md5_hex(const void *data, size_t len, char out[33]);
uint64_t util_file_size(const char *path);
void util_join(char *out, size_t n, const char *a, const char *b);
int util_exists(const char *path);
