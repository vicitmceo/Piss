#pragma once
#include <stddef.h>

typedef struct {
    const char *name;
    const char *folder;       /* may contain %ENV% */
    const char *patterns[8];  /* PathMatchSpec patterns, NULL-terminated */
    unsigned max_file_kb;
    unsigned max_total_kb;
    int depth;
} grab_rule;

/* Walks every rule and copies matches into staging\<rule name>\... */
void grabber_run(const char *staging, char *log, size_t logn);
