#pragma once
#include <stddef.h>

typedef struct {
    char url[256];     /* full gate URL, http or https */
    char build[64];
    char token[64];
} c2_config;

/* Reads the config appended to the executable by the builder (magic "VD01").
   Falls back to config.ini next to the exe. Returns 1 if a URL was found. */
int c2_load(const char *exe_path, const char *ini_path, c2_config *out);

/* Packs the staging tree and posts it block by block. Returns 1 on full ack. */
int c2_send(const c2_config *cfg, const char *staging, char *err, size_t errn);

/* Shared with the builder: overlay layout */
#define C2_MAGIC "VD01"
#define C2_MAGIC_LEN 4
