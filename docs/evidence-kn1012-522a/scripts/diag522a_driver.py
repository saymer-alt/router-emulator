#!/usr/bin/env python3
"""RE-KN1012-522A: diagnose periodic HTTP/RCI outages in 5.2.2 run."""
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

if __name__ == "__main__":
    which = sys.argv[1]
    tag = sys.argv[2]
    total = int(sys.argv[3]) if len(sys.argv) > 3 else 420

LAB = Path.home() / "KN1012-07"
TEN = LAB / "re-kn1012-522a"
CAPS = {
    "510": LAB / "re-kn1012-522" / "checkpoint-before",
    "522": LAB / "re-kn1012-522" / "checkpoint-after",
}
sys.path.insert(0, str(TEN))
sys.path.insert(0, str(LAB / "kn1012-11c"))
import kn1012_11c_driver as d
import accept522a_driver as acc
import shutil

d.TEN = TEN


def out(m):
    print(m, flush=True)


def probe8080(path="/auth", timeout=3.0):
    t0 = time.monotonic()
    try:
        sock = socket.create_connection(("127.0.0.1", 8080), timeout=timeout)
        t1 = time.monotonic()
        sock.sendall(("GET %s HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n" % path).encode())
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        t2 = time.monotonic()
        sock.close()
        line = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
        return True, t1 - t0, t2 - t1, line
    except Exception as e:
        return False, time.monotonic() - t0, 0.0, repr(e)


def tcpport(port, timeout=2.0):
    t0 = time.monotonic()
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.close()
        return True, time.monotonic() - t0
    except Exception as e:
        return False, time.monotonic() - t0


def main():
    cap = CAPS[which]
    work = TEN / ("work-" + tag)
    run = TEN / ("run-" + tag)
    if run.exists():
        out("BLOCKER run exists")
        return 2
    run.mkdir(parents=True, mode=0o700)
    d.WORK = work
    flash = work / "nand"; usbdir = work / "usb"
    d.fresh_dir(flash); d.fresh_dir(usbdir)
    shutil.copyfile(cap / "kn1012.mtd0.full.bin", flash / d.NAND_NAME)
    os.chmod(flash / d.NAND_NAME, 0o600)
    usb = usbdir / d.USB_NAME
    shutil.copyfile(cap / "entware-work.ext4.img", usb); os.chmod(usb, 0o600)
    admin = d.load_admin_creds()
    lab = d.load_creds()
    sys.path.insert(0, str(d.REPO))
    from lab.mirror import Mirror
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
            s = acc.S()
            for i in range(60):
                st, hd, _ = s.raw("/auth", max_bytes=100, timeout=1.5)
                if st in (401, 200):
                    break
                time.sleep(0.5)
            out("LOGIN %s" % s.login(admin["username"], admin["password"]))
            nd_ssh = d.SSH(admin["password"])
            ent_ssh = d.SSH(lab["password"])
            fails = 0
            last = tr
            next_slow = tr + 30
            next_port = tr + 45
            in_outage = False
            outage_start = 0.0
            n = 0
            while time.monotonic() - tr < total:
                n += 1
                now = time.monotonic() - tr
                ok, tc, trd, info = probe8080("/auth", 3.0)
                if not ok:
                    fails += 1
                    if not in_outage:
                        in_outage = True
                        outage_start = now
                        ctail = bytes(con.buf)[-300:].decode("latin1", "replace").replace("\r", "")
                        out("OUTAGE_START t=%.1f info=%s console_tail=%r" % (now, info, ctail[-200:]))
                        try:
                            rc, blob = ent_ssh.run(d.ENTWARE_SSH, "root", "dmesg | tail -30", timeout=8)
                            txt = blob.decode("latin1", "replace").replace("\r", " ")
                            out("DMESG rc=%d %s" % (rc, txt[-1500:]))
                        except Exception as e:
                            out("DMESG_ERR %r" % e)
                        try:
                            rc, blob = nd_ssh.run(d.KEENETIC_SSH, "admin", "show version", timeout=8)
                            out("NDSSH rc=%d len=%d" % (rc, len(blob)))
                        except Exception as e:
                            out("NDSSH_ERR %r" % e)
                else:
                    if in_outage:
                        in_outage = False
                        out("OUTAGE_END t=%.1f dur=%.1f fails=%d" % (now, now - outage_start, fails))
                    if tc > 0.5 or trd > 0.5:
                        out("SLOW t=%.1f conn=%.2f read=%.2f %s" % (now, tc, trd, info))
                if time.monotonic() >= next_slow:
                    next_slow += 30
                    ok2, c2, r2, line = probe8080("/rci/show/version", 5.0)
                    up = ""
                    try:
                        sc, hd, bd = s.raw("/rci/show/system", timeout=5)
                        up = json.loads(bd).get("uptime", "")
                    except Exception:
                        pass
                    out("CHK t=%.0f rci=%s conn=%.2f read=%.2f up=%s" % (now, ok2, c2, r2, up))
                if time.monotonic() >= next_port:
                    next_port += 60
                    a, ta = tcpport(8022); b, tb = tcpport(2222)
                    out("PORT t=%.0f 8022=%s/%.2f 2222=%s/%.2f" % (now, a, ta, b, tb))
                time.sleep(2)
            out("DIAG_DONE fails=%d total=%d" % (fails, int(time.monotonic() - tr)))
        except Exception as e:
            out("DIAG_ERR %r" % e)
            return 2
        finally:
            try:
                d.scrub_password(run, admin["password"]); d.scrub_password(run, lab["password"])
            except Exception:
                pass
            d.stop_qemu(proc, monitor)
    return 0


if __name__ == "__main__":
    sys.exit(main())
