# make_v10_fixture.py — builds a Chromium profile whose password is v10-encrypted
# with a DPAPI-protected key, matching what real browsers write on Windows.
import base64
import ctypes
import json
import os
import shutil
import sqlite3
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "testenv")



class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.c_void_p)]


def make_steam_blob(account):
    """DPAPI LocalMachine blob with entropy = account name, as Steam writes it."""
    import ctypes
    from ctypes import wintypes

    crypt32 = ctypes.windll.crypt32
    jwt = b"eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmaXh0dXJlIn0.c2lnbmF0dXJlX2ZpeHR1cmU"
    entropy = account.encode()

    din = _Blob(len(jwt), ctypes.cast(ctypes.create_string_buffer(jwt), ctypes.c_void_p))
    ent = _Blob(len(entropy), ctypes.cast(ctypes.create_string_buffer(entropy), ctypes.c_void_p))
    dout = _Blob(0, None)
    ok = crypt32.CryptProtectData(ctypes.byref(din), None, ctypes.byref(ent), None, None,
                                  0x4, ctypes.byref(dout))  # CRYPTPROTECT_LOCAL_MACHINE
    if not ok:
        raise OSError(ctypes.get_last_error(), "CryptProtectData failed")
    raw = ctypes.string_at(dout.pbData, dout.cbData)
    ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(dout.pbData))
    return raw.hex()


def main():
    shutil.rmtree(FIX, ignore_errors=True)
    os.makedirs(FIX, exist_ok=True)
    ps = subprocess.run(["pwsh", "-NoProfile", "-ExecutionPolicy", "Bypass",
                         "-File", os.path.join(HERE, "make_v10_fixture.ps1"),
                         "-OutDir", FIX],
                        capture_output=True, text=True)
    print("[*] psi:", ps.stdout.strip(), ps.stderr.strip()[:200])
    blob = base64.b64decode(open(os.path.join(FIX, "v10_blob.b64")).read())
    protected = base64.b64decode(open(os.path.join(FIX, "protected.b64")).read())

    ud = os.path.join(FIX, "Local", "Google", "Chrome", "User Data")
    prof = os.path.join(ud, "Default")
    os.makedirs(prof, exist_ok=True)
    os.makedirs(os.path.join(FIX, "Roaming"), exist_ok=True)
    os.makedirs(os.path.join(FIX, "User", "Desktop"), exist_ok=True)
    open(os.path.join(FIX, "User", "Desktop", "notes.txt"), "w").write("fixture document\n")

    # Local State: base64("DPAPI" + dpapi_blob)
    enc_key = base64.b64encode(b"DPAPI" + protected).decode()
    with open(os.path.join(ud, "Local State"), "w", encoding="utf-8") as f:
        json.dump({"os_crypt": {"encrypted_key": enc_key, "audit_enabled": True}}, f)

    con = sqlite3.connect(os.path.join(prof, "Login Data"))
    con.execute("CREATE TABLE logins(origin_url TEXT, username_value TEXT, password_value BLOB)")
    con.execute("INSERT INTO logins VALUES(?,?,?)",
                ("https://v10.example/login", "v10_user", sqlite3.Binary(blob)))
    con.commit()
    con.close()

    # Discord app with the same DPAPI key and an encrypted token in leveldb
    disc = os.path.join(FIX, "Roaming", "discord")
    os.makedirs(os.path.join(disc, "Local Storage", "leveldb"), exist_ok=True)
    shutil.copyfile(os.path.join(ud, "Local State"), os.path.join(disc, "Local State"))
    enc = open(os.path.join(FIX, "discord_enc.b64")).read().strip()
    plain_tok = "mfa." + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6A7b8C9d0E1f2G3h4I5j6K7l8M9n0O"
    with open(os.path.join(disc, "Local Storage", "leveldb", "000003.log"), "w", encoding="utf-8") as f:
        f.write('\x00"dQw4w9WgXcQ:%s"\x00%s\x00' % (enc, plain_tok))

    # Steam: local.vdf with the DPAPI blob and loginusers.vdf with the account
    steam = os.path.join(FIX, "Local", "Steam")
    os.makedirs(os.path.join(steam, "config"), exist_ok=True)
    account = "fixture_user"
    hexblob = make_steam_blob(account)
    with open(os.path.join(steam, "local.vdf"), "w", encoding="utf-8") as f:
        f.write('"MachineUserConfigStore"\n{\n\t"Software"\n\t{\n\t\t"Valve"\n\t\t{\n\t\t\t"Steam"\n\t\t\t{\n\t\t\t\t"ConnectCache"\n\t\t\t\t{\n\t\t\t\t\t"%s"\t\t"%s"\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\n' % (account, hexblob))
    with open(os.path.join(steam, "config", "loginusers.vdf"), "w", encoding="utf-8") as f:
        f.write('"users"\n{\n\t"76561198000000000"\n\t{\n\t\t"AccountName"\t\t"%s"\n\t}\n}\n' % account)

    con = sqlite3.connect(os.path.join(prof, "Cookies"))
    con.execute("CREATE TABLE cookies(host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB)")
    con.execute("INSERT INTO cookies VALUES(?,?,?,?)",
                (".v10.example", "sid", "", sqlite3.Binary(blob)))
    con.commit()
    con.close()
    print("[*] fixture at", FIX)
    return 0


if __name__ == "__main__":
    sys.exit(main())
