import sys
import pefile

def ror1(val, n):
    val &= 0xFF
    return ((val >> n) | (val << (8 - n))) & 0xFF

def ror32(val, n):
    val &= 0xFFFFFFFF
    return ((val >> n) | (val << (32 - n))) & 0xFFFFFFFF

def run_vm(code, box_33420, box_33520):
    acc_A = 0x3B
    acc_B = 159
    acc_C = 0
    pc = 0
    write_idx = 0
    output = bytearray(32)

    while pc < len(code) and write_idx < 32:
        op = code[pc]
        pc += 1

        if op == 0x03:
            imm = code[pc]
            pc += 1
            v3 = (acc_A ^ imm) & 0xFF
            output[write_idx] = v3
            write_idx += 1
            acc_A = (acc_A ^ v3) & 0xFF
            acc_B = (v3 ^ ror1(acc_B, 7)) & 0xFF
        elif op == 0x1B:
            acc_A = (~acc_A) & 0xFF
        elif op in (0x30, 0x6F):
            acc_A = (acc_A ^ write_idx) & 0xFF
        elif op == 0x31:
            acc_A = box_33520[box_33420[acc_A]]
        elif op == 0x36:
            acc_A = (acc_A * 109) & 0xFF
        elif op == 0x6C:
            acc_A = ror1(acc_A, 6)
        elif op == 0x77:
            acc_C = (acc_C ^ acc_A) & 0xFF
        elif op == 0x8D:
            imm = code[pc]
            pc += 1
            acc_A = (acc_A - imm) & 0xFF
        elif op == 0x9F:
            acc_A, acc_B = acc_B, acc_A
        elif op == 0xB2:
            imm = code[pc]
            pc += 1
            acc_A = (acc_A + imm) & 0xFF
        elif op == 0xCB:
            acc_A = ror1(acc_A, 5)
        elif op == 0xD5:
            acc_A = box_33520[(acc_A ^ acc_B) & 0xFF] ^ 0xE5
        elif op == 0xE5:
            imm = code[pc]
            pc += 1
            acc_A = (acc_A ^ imm) & 0xFF

    return bytes(output)

def decrypt_string(key16, nonce8, ciphertext, box_336e0):
    edi = 0xD52E7E83
    esi = 0x740CE757
    for b in key16:
        esi = (esi + b) & 0xFFFFFFFF
        eax = b ^ edi
        edi = (eax * 0x1000193) & 0xFFFFFFFF

    ebx = 0xDA673023
    r10d = 0x2129E8AB
    for b in nonce8:
        ebx ^= b
        eax = (b << 8) & 0xFFFFFFFF
        r10d = ((r10d ^ eax) + 0x9E3779B9) & 0xFFFFFFFF

    out = bytearray(len(ciphertext))
    for k in range(len(ciphertext)):
        eax = (esi + edi) & 0xFFFFFFFF
        r10d = ror32(r10d, 0x19)
        r8d_term = (eax * 0x21022083) & 0xFFFFFFFF

        eax_diff = (esi - 0x687F35BE) & 0xFFFFFFFF
        ebx = ror32(ebx, 0x18)
        ebx = (ebx - 0x01EADC2F) & 0xFFFFFFFF

        edx = eax_diff
        edx = (edx >> 16) ^ eax_diff

        r10b = r10d & 0xFF
        r10d = r10d & 0xFFFFFF00
        ecx_byte = box_336e0[r10b]
        ecx = ecx_byte | r10d

        esi = (edx + 0x4C4F192C) & 0xFFFFFFFF
        edx = (edx - r8d_term) & 0xFFFFFFFF

        r10d = (ecx * 0xA93ED997) & 0xFFFFFFFF
        edi = (edx * 0xECBD86B5 + 0x399D282E) & 0xFFFFFFFF

        r8d = ebx ^ r10d ^ esi ^ edi
        key_byte = ((r8d >> 24) ^ (r8d >> 16) ^ (r8d >> 8) ^ r8d) & 0xFF
        out[k] = ciphertext[k] ^ key_byte

    return bytes(out)

def main():
    target = "unpacked.exe"
    if len(sys.argv) > 1:
        target = sys.argv[1]

    print(f"[*] Loading {target}...")
    pe = pefile.PE(target)
    base = pe.OPTIONAL_HEADER.ImageBase

    def get_data(va, sz):
        return pe.get_data(va - base, sz)

    box_33420 = get_data(0x142333420, 256)
    box_33520 = get_data(0x142333520, 256)
    box_336e0 = get_data(0x1423336E0, 256)

    vm_blobs = [
        ("Key 0", 0x142333950),
        ("Key 1", 0x142333BC0),
        ("Key 2", 0x142333E40),
        ("Key 3", 0x1423340B0),
        ("Key 4", 0x142334320),
        ("Key 5", 0x142334590),
        ("Key 6", 0x142334800),
        ("Key 7", 0x142334A70),
    ]

    keys = []
    print("[*] Running Bytecode VM:")
    for name, va in vm_blobs:
        code = get_data(va, 615)
        k = run_vm(code, box_33420, box_33520)
        keys.append(k)
        print(f"    {name}: {k.hex()}")

    key4 = keys[4]
    salt = get_data(0x142337B28, 8)
    nonce = bytes((salt[i] ^ key4[i + 16]) & 0xFF for i in range(8))
    enc = get_data(0x142337B18, 12)
    dec = decrypt_string(key4[:16], nonce, enc, box_336e0)
    print(f"[*] Verified: {dec.decode('utf-8', errors='replace').rstrip(chr(0))}")

if __name__ == "__main__":
    main()
