#pragma once
#include <stdint.h>

typedef struct {
    char os[64];
    char cpu[128];
    char gpu[128];
    char antivirus[64];
    char computer[64];
    char user[64];
    char hwid[40];
    char md5[33];
    char local_time[32];
    unsigned ram_mb;
    unsigned cores;
    unsigned build;
} recon_report;

void recon_run(recon_report *out);
void recon_format(const recon_report *r, char *buf, size_t n);
