#!/usr/bin/env python3
"""RE-KN1012-522A: boot checkpoint with a candidate QEMU binary and watch stability."""
import hashlib
import http.cookiejar
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

LAB = Path.home() / "KN1012-07"
TEN = LAB / "re-kn1012-522a"
CAPS = {
    "510": LAB / "re-kn1012-522" / "checkpoint-before",
    "522": LAB / "re-kn1012-522" / "checkpoint-after",
}

sys.path.insert(0, str(LAB / "kn1012-11c"))
import kn1012_11c_driver as d

d.TEN = TEN


def out(m):
    print(m, flush=True)


class S:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar))

    def raw(self, path, data=None, headers=None, timeout=8, max_bytes=100000):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (d.WEB_PORT, path), data=data, headers=headers or {})
        try:
            with self.op.open(req, timeout=timeout) as r:
                return r.status, dict(r.headers), r.read(max_bytes)
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read(max_bytes)
        except Exception as e:
            return 0, {}, str(e).encode()

    def login(self, u, p):
        st, hd, _ = self.raw("/auth", max_bytes=100)
        if st == 200:
            return True
        if st != 401:
            return False
        realm = d.header_value(hd, "X-NDM-Realm")
        ch = d.header_value(hd, "X-NDM-Challenge")
        md5 = hashlib.md5(("%s:%s:%s" % (u, realm, p)).encode()).hexdigest()
        body = json.dumps({"login": u, "password": hashlib.sha256((ch + md5).encode()).hexdigest()}).encode()
        st2, _, _ = self.raw("/auth", data=body, headers={"Content-Type": "application/json"}, max_bytes=100)
        return st2 == 200


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "522"
    tag = sys.argv[2] if len(sys.argv) > 2 else "fix1"
    observe = int(sys.argv[3]) if len(sys.argv) > 3 else 90
    qemu = os.environ.get("FIX_QEMU", str(LAB / "runtime" / "qemu-system-aarch64"))
    cap = CAPS[which]
    work = TEN / ("work-" + tag)
    run = TEN / ("run-" + tag)
    if run.exists():
        out("BLOCKER run exists")
        return 2
    run.mkdir(parents=True, mode=0o700)
    d.WORK = work
    d.QEMU = Path(qemu)
    flash = work / "nand"; usbdir = work / "usb"
    d.fresh_dir(flash); d.fresh_dir(usbdir)
    shutil.copyfile(cap / "kn1012.mtd0.full.bin", flash / d.NAND_NAME)
    os.chmod(flash / d.NAND_NAME, 0o600)
    usb = usbdir / d.USB_NAME
    shutil.copyfile(cap / "entware-work.ext4.img", usb); os.chmod(usb, 0o600)
    sys.path.insert(0, str(d.REPO))
    from lab.mirror import Mirror
    admin = d.load_admin_creds()
    with Mirror(d.MIRROR) as mp:
        proc, serial, monitor, elog = d.spawn_qemu(run, flash, usb, mp)
        con = None
        try:
            con = d.Console(serial, 300)
            t0 = time.monotonic()
            while time.monotonic() - t0 < 300 and b"system ready" not in bytes(con.buf):
                time.sleep(1)
            tr = time.monotonic()
            out("READY_AT %.1f" % (tr - t0))
            s = S()
            # wait for auth gateway to come up (short timeout)
            time.sleep(6)
            ok = False
            for i in range(30):
                st, hd, _ = s.raw("/auth", max_bytes=100, timeout=1.5)
                if st in (401, 200):
                    ok = True
                    break
                time.sleep(0.5)
            out("AUTH_GATEWAY_UP %s at T+%.1f" % (ok, time.monotonic() - tr))
            logged = s.login(admin["username"], admin["password"]) if ok else False
            out("LOGIN %s at T+%.1f" % (logged, time.monotonic() - tr))
            t_end = time.monotonic() + observe
            last = 0
            while time.monotonic() < t_end:
                now = time.monotonic() - tr
                if now - last >= 10:
                    st, hd, bd = s.raw("/rci/show/version", max_bytes=400, timeout=4)
                    title = ""
                    try:
                        title = json.loads(bd).get("title", "") if st == 200 else ""
                    except Exception:
                        pass
                    out("T+%03ds RCI=%d title=%s ndmf=%s linkdet=%s" % (
                        int(now), st, title,
                        b"ndmf" in bytes(con.buf), b"LinkDetector" in bytes(con.buf)))
                    last = now
                time.sleep(1)
            # final probe
            st, hd, bd = s.raw("/rci/show/version", max_bytes=400, timeout=5)
            out("FINAL_RCI=%d ndmf=%s" % (st, b"ndmf" in bytes(con.buf)))
            out("TEST_DONE")
        except Exception as e:
            out("TEST_ERR %r" % e)
            return 2
        finally:
            try:
                d.scrub_password(run, admin["password"])
            except Exception:
                pass
            d.stop_qemu(proc, monitor)
    return 0


if __name__ == "__main__":
    sys.exit(main())
