#include "evasion.h"

#include <windows.h>

#include <intrin.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <string.h>
#include <tlhelp32.h>

#pragma comment(lib, "iphlpapi.lib")

/* names recovered from the string table (sub_1422B1000 block) */
static const char *k_registry_keys[] = {
    "SOFTWARE\\Oracle\\VirtualBox Guest Additions",
    "SYSTEM\\ControlSet001\\Services\\VBoxVideo",
    "SYSTEM\\ControlSet001\\Services\\VirtIO-FS Service",
    "SYSTEM\\ControlSet001\\Services\\vmci",
    "SYSTEM\\ControlSet001\\Services\\vmhgfs",
    "SYSTEM\\ControlSet001\\Services\\vmmouse",
    "SYSTEM\\ControlSet001\\Services\\VMTools",
    "SYSTEM\\ControlSet001\\Services\\vmusbmouse",
    "SYSTEM\\ControlSet001\\Services\\vm3dmp",
    "HARDWARE\\Description\\System\\BIOS",
    NULL
};

static const char *k_drivers[] = {
    "vmmouse.sys", "vmrawdsk.sys", "vmnetuserif.sys", "vmnetadapter.sys",
    "vmusbmouse.sys", "vmkdb.sys", "VBoxVideo.sys", "vioscsi.sys",
    "vboxdisp.dll", "vboxhook.dll", "vboxmrxnp.dll", "VBoxGuest.sys", NULL
};

static const char *k_processes[] = {
    "x64dbg.exe", "x32dbg.exe", "idaq64.exe", "idaw.exe", "dumpcap.exe",
    "sysanalyzer.exe", "hookexplorer.exe", "joeboxcontrol.exe",
    "httpanalyzerv7.exe", "egui.exe", "TMBMSRV.exe", "TmListen.exe",
    "TmCCSF.exe", "dwengine.exe", "procmon.exe", "wireshark.exe", NULL
};

static const unsigned char k_oui[][3] = {
    {0x00, 0x05, 0x69}, {0x00, 0x0C, 0x29}, {0x00, 0x1C, 0x14},
    {0x00, 0x50, 0x56}, {0x08, 0x00, 0x27}, {0x0A, 0x00, 0x27},
};

static int cpuid_hypervisor(char vendor[16]) {
    int regs[4] = {0};
    __cpuid(regs, 1);
    int bit = (regs[2] >> 31) & 1;
    __cpuid(regs, 0x40000000);
    memset(vendor, 0, 16);
    memcpy(vendor, &regs[1], 4);
    memcpy(vendor + 4, &regs[2], 4);
    memcpy(vendor + 8, &regs[3], 4);
    if (strncmp(vendor, "VMwareVMware", 12) != 0 &&
        strncmp(vendor, "KVMKVMKVM", 8) != 0 &&
        strncmp(vendor, "TCGTCGTCGTCG", 12) != 0 &&
        strncmp(vendor, "Microsoft Hv", 12) != 0) {
        vendor[0] = 0;
    }
    return bit;
}

static int registry_traces(void) {
    int hits = 0;
    for (int i = 0; k_registry_keys[i]; ++i) {
        HKEY k;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, k_registry_keys[i], 0, KEY_READ, &k) == ERROR_SUCCESS) {
            hits++;
            RegCloseKey(k);
        }
    }
    /* SystemBiosVersion text, as the original reads it */
    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\Description\\System", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        char buf[512];
        DWORD cb = sizeof buf, type = 0;
        if (RegQueryValueExA(k, "SystemBiosVersion", NULL, &type, (LPBYTE)buf, &cb) == ERROR_SUCCESS) {
            if (strstr(buf, "VBOX") || strstr(buf, "QEMU") || strstr(buf, "VMware"))
                hits++;
        }
        RegCloseKey(k);
    }
    return hits;
}

static int driver_files(void) {
    char dir[MAX_PATH], path[MAX_PATH];
    GetSystemDirectoryA(dir, MAX_PATH);
    int hits = 0;
    for (int i = 0; k_drivers[i]; ++i) {
        snprintf(path, sizeof path, "%s\\drivers\\%s", dir, k_drivers[i]);
        if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) hits++;
    }
    return hits;
}

static int exe_matches(const wchar_t *w, const char *ascii) {
    char buf[MAX_PATH];
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, buf, sizeof buf, NULL, NULL)) return 0;
    return _stricmp(buf, ascii) == 0;
}

static int process_blacklist(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe = {0};
    pe.dwSize = sizeof pe;
    int hit = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            for (int i = 0; k_processes[i]; ++i) {
                if (exe_matches(pe.szExeFile, k_processes[i])) { hit = 1; break; }
            }
        } while (!hit && Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return hit;
}

static int mac_oui(void) {
    ULONG size = 0;
    GetAdaptersInfo(NULL, &size);
    if (!size) return 0;
    IP_ADAPTER_INFO *buf = (IP_ADAPTER_INFO *)malloc(size);
    if (!buf) return 0;
    int hit = 0;
    if (GetAdaptersInfo(buf, &size) == ERROR_SUCCESS) {
        for (IP_ADAPTER_INFO *a = buf; a && !hit; a = a->Next) {
            for (size_t i = 0; i < sizeof k_oui / sizeof k_oui[0]; ++i) {
                if (memcmp(a->Address, k_oui[i], 3) == 0) { hit = 1; break; }
            }
        }
    }
    free(buf);
    return hit;
}

static int timing_check(void) {
    unsigned __int64 a = __rdtsc();
    Sleep(50);
    unsigned __int64 b = __rdtsc();
    /* a genuine 50 ms sleep is millions of cycles; anything tiny means a hook */
    return (b - a) < 1000000ull;
}

void evasion_run(evasion_report *out) {
    memset(out, 0, sizeof *out);
    out->hypervisor_bit = cpuid_hypervisor(out->vendor);
    out->hypervisor_vendor = out->vendor[0] != 0;
    out->registry_traces = registry_traces();
    out->driver_files = driver_files();
    out->process_hit = process_blacklist();
    out->mac_oui = mac_oui();
    out->timing = timing_check();
    out->score = out->hypervisor_bit + out->hypervisor_vendor +
                 (out->registry_traces > 2) + (out->driver_files > 0) +
                 out->process_hit + out->mac_oui + out->timing;
    snprintf(out->detail, sizeof out->detail,
             "cpuid=%d vendor=%s regs=%d drivers=%d proc=%d mac=%d timing=%d",
             out->hypervisor_bit, out->vendor[0] ? out->vendor : "-",
             out->registry_traces, out->driver_files, out->process_hit,
             out->mac_oui, out->timing);
}
