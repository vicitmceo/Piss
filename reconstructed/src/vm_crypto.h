#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t bytes[32];
} vm_key;

/* Recovered bytecode VM: 13 opcodes, two lookup tables, 32 output bytes per
 * 615-byte program. Eight programs -> eight keys. Seeded 0x3B / 159. */
void vm_keygen_all(vm_key out[8]);

/* Recovered stream cipher used for the 198 strings: 16-byte key, 8-byte nonce,
 * dword mixers (FNV-1a prime, golden ratio) folded into a keystream byte. */
void vm_stream_decrypt(const uint8_t *key16, const uint8_t *nonce8,
                       const uint8_t *ct, size_t len, uint8_t *out);

/* nonce = salt ^ key[16..24]; the layout every recovered call site uses. */
void vm_derive_nonce(const uint8_t *salt8, const uint8_t *key32, uint8_t out8[8]);

/* Number of strings the binary decrypts at runtime (recovered call-site count). */
#define VM_STRING_COUNT 198
