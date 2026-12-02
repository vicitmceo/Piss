#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct {
    unsigned files;
    uint64_t bytes;
    char summary[512];
} steal_report;

/* Copies the artifact set the binary targets into staging\<category>. */
void stealer_run(const char *staging, steal_report *out);
