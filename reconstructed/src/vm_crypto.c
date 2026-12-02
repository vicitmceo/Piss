#include "vm_crypto.h"

#include "vm_data.h"

static uint8_t ror8(uint8_t v, unsigned n) {
    return (uint8_t)((v >> n) | (v << (8 - n)));
}

static uint32_t ror32(uint32_t v, unsigned n) {
    return (v >> n) | (v << (32 - n));
}

/* Runs one 615-byte program. Unrecognised bytes are no-ops, as in the original
 * interpreter: its switch has no default case. */
static void run_program(const uint8_t *code, size_t len, vm_key *out) {
    uint8_t acc_a = 0x3B;
    uint8_t acc_b = 159;
    size_t pc = 0;
    size_t written = 0;

    while (pc < len && written < VM_KEY_LEN) {
        uint8_t op = code[pc++];
        switch (op) {
        case 0x03: {
            uint8_t imm = code[pc++];
            uint8_t v = (uint8_t)(acc_a ^ imm);
            out->bytes[written++] = v;
            acc_a = (uint8_t)(acc_a ^ v);
            acc_b = (uint8_t)(v ^ ror8(acc_b, 7));
            break;
        }
        case 0x1B:
            acc_a = (uint8_t)~acc_a;
            break;
        case 0x30:
        case 0x6F:
            acc_a = (uint8_t)(acc_a ^ (uint8_t)written);
            break;
        case 0x31:
            acc_a = g_box_b[g_box_a[acc_a]];
            break;
        case 0x36:
            acc_a = (uint8_t)(acc_a * 109u);
            break;
        case 0x6C:
            acc_a = ror8(acc_a, 6);
            break;
        case 0x77:
            /* accumulator C is never read by any opcode; kept for fidelity */
            break;
        case 0x8D: {
            uint8_t imm = code[pc++];
            acc_a = (uint8_t)(acc_a - imm);
            break;
        }
        case 0x9F: {
            uint8_t t = acc_a;
            acc_a = acc_b;
            acc_b = t;
            break;
        }
        case 0xB2: {
            uint8_t imm = code[pc++];
            acc_a = (uint8_t)(acc_a + imm);
            break;
        }
        case 0xCB:
            acc_a = ror8(acc_a, 5);
            break;
        case 0xD5:
            acc_a = (uint8_t)(g_box_b[(uint8_t)(acc_a ^ acc_b)] ^ 0xE5);
            break;
        case 0xE5: {
            uint8_t imm = code[pc++];
            acc_a = (uint8_t)(acc_a ^ imm);
            break;
        }
        default:
            break;
        }
    }
}

void vm_keygen_all(vm_key out[8]) {
    for (size_t i = 0; i < 8; ++i) {
        run_program(g_vm_blobs[i], VM_BLOB_LEN, &out[i]);
    }
}

void vm_stream_decrypt(const uint8_t *key16, const uint8_t *nonce8,
                       const uint8_t *ct, size_t len, uint8_t *out) {
    uint32_t edi = 0xD52E7E83u;
    uint32_t esi = 0x740CE757u;

    for (size_t i = 0; i < 16; ++i) {
        esi = esi + key16[i];
        edi = (uint32_t)((key16[i] ^ edi) * 0x01000193u);
    }

    uint32_t ebx = 0xDA673023u;
    uint32_t r10d = 0x2129E8ABu;
    for (size_t i = 0; i < 8; ++i) {
        ebx ^= nonce8[i];
        r10d = (uint32_t)((r10d ^ ((uint32_t)nonce8[i] << 8)) + 0x9E3779B9u);
    }

    for (size_t k = 0; k < len; ++k) {
        uint32_t eax = esi + edi;
        r10d = ror32(r10d, 0x19);
        uint32_t r8 = eax * 0x21022083u;

        uint32_t diff = esi - 0x687F35BEu;
        ebx = ror32(ebx, 0x18);
        ebx -= 0x01EADC2Fu;

        uint32_t edx = diff;
        edx = (edx >> 16) ^ diff;

        uint32_t low = r10d & 0xFFu;
        r10d &= 0xFFFFFF00u;
        uint32_t ecx = (uint32_t)g_box_c[low] | r10d;

        esi = edx + 0x4C4F192Cu;
        edx -= r8;

        r10d = ecx * 0xA93ED997u;
        edi = edx * 0xECBD86B5u + 0x399D282Eu;

        uint32_t mix = ebx ^ r10d ^ esi ^ edi;
        uint8_t kb = (uint8_t)((mix >> 24) ^ (mix >> 16) ^ (mix >> 8) ^ mix);
        out[k] = (uint8_t)(ct[k] ^ kb);
    }
}

void vm_derive_nonce(const uint8_t *salt8, const uint8_t *key32, uint8_t out8[8]) {
    for (size_t i = 0; i < 8; ++i) {
        out8[i] = (uint8_t)(salt8[i] ^ key32[16 + i]);
    }
}
