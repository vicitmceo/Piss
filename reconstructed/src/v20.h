#pragma once

/* Chromium v20 (app-bound keys), ported from the decompiled InteliX:
 * Local State app_bound_encrypted_key -> DPAPI as winlogon -> DPAPI as user ->
 * key blob -> case 1/2/3/32 -> 32-byte AES key.
 * Requires elevation (SeDebugPrivilege + winlogon token); returns 0 otherwise. */
int v20_master_key(const char *local_state_path, unsigned char out[32]);

typedef struct {
    int flag;
    int has_key;
    unsigned char enc_key[32];
    unsigned char iv[12];
    unsigned char ct[32];
    unsigned char tag[16];
} v20_blob;

int v20_load_blob(const char *local_state_path, v20_blob *out);
int v20_com_decrypt(const v20_blob *b, unsigned char out[32]);
int v20_disp_decrypt(const v20_blob *b, unsigned char out[32]);

/* Exercises blob parsing and AES-GCM with a synthetic flag-32 blob. */
int v20_selftest(void);
