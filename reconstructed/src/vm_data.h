#pragma once

#define VM_BLOB_LEN 615
#define VM_KEY_LEN 32

extern const unsigned char g_box_a[256];
extern const unsigned char g_box_b[256];
extern const unsigned char g_box_c[256];
extern const unsigned char g_vm_blobs[8][VM_BLOB_LEN];
extern const unsigned char g_verify_ct_1[12];
extern const unsigned char g_verify_salt_1[8];
extern const unsigned char g_verify_ct_2[8];
extern const unsigned char g_verify_salt_2[8];
