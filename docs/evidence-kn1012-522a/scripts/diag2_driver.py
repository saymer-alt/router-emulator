#!/usr/bin/env python3
"""RE-KN1012-522A diag2: localise HTTP outage (guest-side vs slirp)."""
import json
import os
import socket
import sys
import time
from pathlib import Path

if __name__ == "__main__":
    which = sys.argv[1]
    tag = sys.argv[2]
    total = int(sys.argv[3]) if len(sys.argv) > 3 else 240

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


def probe(path="/auth", timeout=3.0):
    """Return (phase, conn_s, read_s, info)."""
    t0 = time.monotonic()
    try:
        sock = socket.create_connection(("127.0.0.1", 8080), timeout=timeout)
    except Exception as e:
        return ("connfail", time.monotonic() - t0, 0.0, repr(e))
    t1 = time.monotonic()
    try:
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
        return ("ok", t1 - t0, t2 - t1, line)
    except Exception as e:
        sock.close()
        return ("readfail", t1 - t0, time.monotonic() - t1, repr(e))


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
            ent_ssh = d.SSH(lab["password"])
            rc, blob = ent_ssh.run(d.ENTWARE_SSH, "root", "ls /opt/bin | tr '\\n' ' ' | head -c 600; echo; which wget curl busybox 2>&1", timeout=15)
            out("TOOLS rc=%d %s" % (rc, blob.decode("latin1", "replace")[-700:].replace("\r", "")))
            fails = 0
            stalls = 0
            in_outage = False
            outage_start = 0.0
            while time.monotonic() - tr < total:
                now = time.monotonic() - tr
                phase, tc, trd, info = probe("/auth", 3.0)
                if phase != "ok":
                    fails += 1
                    if not in_outage:
                        in_outage = True
                        outage_start = now
                        out("OUTAGE_START t=%.1f phase=%s conn=%.2f read=%.2f info=%s" % (now, phase, tc, trd, info))
                        # guest-side HTTP probe during outage
                        t1 = time.monotonic()
                        rc, blob = ent_ssh.run(d.ENTWARE_SSH, "root",
                                               "date +%s; wget -T 5 -O /dev/null http://127.0.0.1/auth 2>&1 | tail -2; echo rc=$?; date +%s",
                                               timeout=15)
                        dt = time.monotonic() - t1
                        out("GUEST_WGET rc=%d wall=%.2f %r" % (rc, dt, blob.decode("latin1", "replace")[-300:].replace("\r", " ")))
                    else:
                        out("OUTAGE_PROBE t=%.1f phase=%s conn=%.2f read=%.2f info=%s" % (now, phase, tc, trd, info))
                else:
                    if in_outage:
                        in_outage = False
                        out("OUTAGE_END t=%.1f dur=%.1f fails=%d" % (now, now - outage_start, fails))
                    if tc > 0.5 or trd > 0.5:
                        stalls += 1
                        out("SLOW t=%.1f conn=%.2f read=%.2f %s" % (now, tc, trd, info))
                time.sleep(2)
            out("DIAG2_DONE fails=%d stalls=%d total=%d" % (fails, stalls, int(time.monotonic() - tr)))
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
