# persist_test.py — checks SQLite persistence across restart and real log download.
import io
import json
import os
import subprocess
import sys
import time
import zipfile

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASE = "http://127.0.0.1:8098"


def start():
    p = subprocess.Popen([sys.executable, os.path.join(HERE, "server.py"), "8098"],
                         cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.time()
    while time.time() - t0 < 15:
        try:
            requests.get(BASE + "/api/user", timeout=1)
            return p
        except Exception:
            time.sleep(0.3)
    raise RuntimeError("panel did not start")


def login():
    s = requests.Session()
    r = s.post(BASE + "/api/user", json={"action": "login", "name_account": "admin",
                                         "password": "admin"}, timeout=5)
    assert r.ok, r.text
    return s


def main():
    srv = start()
    try:
        s = login()
        logs = s.post(BASE + "/api/logs/list", json={"action": "list", "per_page": 100},
                      timeout=10).json()
        before = logs["total"]
        last = max(logs["items"], key=lambda x: x["id"])
        print("[*] logs before restart:", before, "last id", last["id"])

        tok = s.post(BASE + "/api/logs/download",
                     json={"action": "get_token", "download_action": "download",
                           "log_id": last["id"]}, timeout=10).json()
        print("[*] download token:", tok["url"])
        r = s.get(BASE + tok["url"], timeout=30)
        z = zipfile.ZipFile(io.BytesIO(r.content))
        names = z.namelist()
        print("[*] archive:", len(r.content), "bytes,", names)
        assert any(n.endswith("_recon.txt") for n in names), "recon missing"
        assert any("Login Data" in n for n in names), "login data missing"
    finally:
        srv.terminate()
        srv.wait(timeout=10)

    srv = start()
    try:
        s = login()
        logs = s.post(BASE + "/api/logs/list", json={"action": "list", "per_page": 100},
                      timeout=10).json()
        print("[*] logs after restart:", logs["total"])
        assert logs["total"] == before, "logs did not persist"
        pw = s.post(BASE + "/api/logs/passwords", json={"action": "list", "log_id": last["id"]},
                    timeout=10).json()
        print("[*] passwords after restart:", pw["total"])
        assert pw["total"] >= 1, "passwords did not persist"
        print("\nPERSIST OK")
        return 0
    finally:
        srv.terminate()


if __name__ == "__main__":
    sys.exit(main())
