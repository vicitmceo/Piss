#pragma once

typedef struct {
    int hypervisor_bit;     /* CPUID.1:ECX[31] */
    int hypervisor_vendor;  /* CPUID.40000000 vendor string */
    int registry_traces;    /* count of VM registry branches present */
    int driver_files;       /* count of VM driver files in System32\drivers */
    int process_hit;        /* blacklisted analyser process found */
    int mac_oui;            /* VM OUIs on any adapter */
    int timing;             /* rdtsc delta around Sleep(50) looks patched */
    int score;
    char vendor[16];
    char detail[512];
} evasion_report;

void evasion_run(evasion_report *out);
