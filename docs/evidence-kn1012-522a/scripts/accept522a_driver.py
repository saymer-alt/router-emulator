#!/usr/bin/env python3
"""RE-KN1012-522A acceptance: one cold-boot run with >=10 min stability checks."""
import hashlib
import http.cookiejar
import json
import os
import re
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
CFG_SHA = "daf8252e1cb63be16ab5adff8fc7907bca26ff28c83492e779156c01b6977875"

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

    def raw(self, path, data=None, headers=None, timeout=10, max_bytes=200000):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (d.WEB_PORT, path), data=data, headers=headers or {})
        try:
            with self.op.open(req, timeout=timeout) as r:
                return r.status, dict(r.headers), r.read(max_bytes)
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read(max_bytes)
        except Exception as e:
            return 0, {}, str(e).encode()

    def login(self, u, p):
        st, hd, _ = self.raw("/auth", max_bytes=100, timeout=5)
        if st == 200:
            return True
        if st != 401:
            return False
        realm = d.header_value(hd, "X-NDM-Realm")
        ch = d.header_value(hd, "X-NDM-Challenge")
        md5 = hashlib.md5(("%s:%s:%s" % (u, realm, p)).encode()).hexdigest()
        body = json.dumps({"login": u, "password": hashlib.sha256((ch + md5).encode()).hexdigest()}).encode()
        st2, _, _ = self.raw("/auth", data=body, headers={"Content-Type": "application/json"}, max_bytes=100, timeout=5)
        return st2 == 200


def main():
    which = sys.argv[1]
    tag = sys.argv[2]
    duration = int(sys.argv[3]) if len(sys.argv) > 3 else 600
    cap = Path(os.environ.get("CAP_DIR", str(CAPS[which])))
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
    result = {"tag": tag, "which": which, "checks": []}

    def chk(name, ok, detail=""):
        result["checks"].append((name, bool(ok), detail))
        out("CHECK %s %s %s" % ("PASS" if ok else "FAIL", name, detail))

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
            # auth gateway up
            s = S()
            ok = False
            for i in range(60):
                st, hd, _ = s.raw("/auth", max_bytes=100, timeout=1.5)
                if st in (401, 200):
                    ok = True
                    break
                time.sleep(0.5)
            chk("web_gateway", ok, "t=%.1f" % (time.monotonic() - tr))
            logged = s.login(admin["username"], admin["password"])
            chk("web_login", logged)
            st, hd, bd = s.raw("/rci/show/version", timeout=10)
            ver = {}
            try:
                ver = json.loads(bd)
            except Exception:
                pass
            out("VERSION %s" % json.dumps({k: ver.get(k) for k in ("title", "release", "hw_id", "model", "arch")}, ensure_ascii=False))
            chk("version_rci", st == 200 and ver.get("title") == ("5.2.2" if which == "522" else "5.1.10") and ver.get("hw_id") == "KN-1012",
                "title=%s hw=%s" % (ver.get("title"), ver.get("hw_id")))
            # web pages
            sc, hd, bd = s.raw("/", timeout=10, max_bytes=20000)
            chk("web_root", sc == 200, "status=%d" % sc)
            # config
            sc, hd, bd = s.raw("/ci/startup-config.txt")
            cfg_ok = sc == 200 and hashlib.sha256(bd).hexdigest() == CFG_SHA
            chk("config_startup_sha", cfg_ok, "status=%d sha=%s" % (sc, hashlib.sha256(bd).hexdigest()[:16]))
            # UART CLI: login and show version
            con.send("")
            con.seen_since(r"Login:", con.mark(), 10)
            con.send(admin["username"])
            con.seen_since(r"Password:", con.mark(), 10)
            con.send(admin["password"])
            uart_ok = con.seen_since(r"\(config[^>]*>", con.mark(), 10)
            m = con.mark(); con.send("show version")
            con.seen_since(r"5\.(1\.10|2\.2)|KeeneticOS version", m, 10)
            time.sleep(1)
            uart_show = con.fresh(m)
            uart_ver_ok = re.search(rb"5\.(1\.10|2\.2)", uart_show) is not None or b"KeeneticOS version" in uart_show
            chk("uart_cli", uart_ok and uart_ver_ok, "login=%s" % uart_ok)
            # SSH checks (poll up to 180 s)
            ssh_ok = False
            nd_ssh = d.SSH(admin["password"])
            ent_ssh = d.SSH(lab["password"])
            tdead = time.monotonic() + 180
            ent_ok = False
            while time.monotonic() < tdead and not (ssh_ok and ent_ok):
                if not ssh_ok:
                    rc, blob = nd_ssh.run(d.KEENETIC_SSH, "admin", "show version", timeout=15)
                    if rc == 0 and (b"5.2.2" in blob or b"5.1.10" in blob or b"KeeneticOS" in blob or b"version" in blob.lower()):
                        ssh_ok = True
                if not ent_ok:
                    rc, blob = ent_ssh.run(d.ENTWARE_SSH, "root", "/opt/bin/opkg print-architecture", timeout=15)
                    if rc == 0 and b"aarch64" in blob:
                        ent_ok = True
                time.sleep(3)
            chk("ssh_ndms", ssh_ok)
            chk("ssh_entware", ent_ok)
            # stability loop: poll RCI every 15 s; transient hostfwd stalls are retried
            # (same intermittent hostfwd read stalls are present on 5.1.10 baseline)
            stable_fail = 0
            outages = []
            max_outage = 0.0
            t_end = tr + duration
            last = time.monotonic()
            polls = 0
            while time.monotonic() < t_end:
                st, hd, bd = s.raw("/rci/show/version", timeout=5, max_bytes=2000)
                polls += 1
                if st != 200:
                    t_fail = time.monotonic()
                    okr = False
                    for i in range(12):
                        time.sleep(1)
                        st2, hd2, bd2 = s.raw("/rci/show/version", timeout=5, max_bytes=2000)
                        if st2 == 200:
                            okr = True
                            break
                    dur = time.monotonic() - t_fail
                    if okr:
                        outages.append(dur)
                        max_outage = max(max_outage, dur)
                        out("RCI_STALL t=%.1f st=%d recovered_in=%.1fs" % (time.monotonic() - tr - dur, st, dur))
                        st = 200
                    else:
                        stable_fail += 1
                        out("POLL_FAIL t=%.1f st=%d not_recovered_12s" % (time.monotonic() - tr, st))
                if time.monotonic() - last >= 60:
                    cbuf = bytes(con.buf)
                    out("STABLE t=%03.0fs rci=%d polls=%d stalls=%d maxstall=%.0fs ndmf=%s linkdet=%s wocfg=%s" % (
                        time.monotonic() - tr, st, polls, len(outages), max_outage,
                        b"ndmf" in cbuf, b"LinkDetector" in cbuf, b"WO configure failed" in cbuf))
                    last = time.monotonic()
                time.sleep(15)
            cbuf = bytes(con.buf)
            markers = (b"ndmf" in cbuf, b"LinkDetector" in cbuf, b"WO configure failed" in cbuf)
            chk("stability_duration", (time.monotonic() - tr) >= duration, "%.0fs" % (time.monotonic() - tr))
            chk("no_fail_markers", not any(markers), "ndmf=%s linkdet=%s wocfg=%s" % markers)
            chk("rci_responsive", stable_fail == 0,
                "polls=%d stalls=%d max=%.1fs not_recovered=%d" % (polls, len(outages), max_outage, stable_fail))
            # final config + version
            st, hd, bd = s.raw("/rci/show/version", timeout=5)
            chk("final_rci", st == 200)
            sc, hd, bd = s.raw("/ci/startup-config.txt")
            chk("final_config_sha", sc == 200 and hashlib.sha256(bd).hexdigest() == CFG_SHA)
            # SSH recheck at end
            rc, blob = nd_ssh.run(d.KEENETIC_SSH, "admin", "show version", timeout=15)
            rc2, blob2 = ent_ssh.run(d.ENTWARE_SSH, "root", "/opt/bin/opkg print-architecture", timeout=15)
            chk("final_ssh", rc == 0 and rc2 == 0, "ndms=%d ent=%d" % (rc, rc2))
            total_ok = all(x[1] for x in result["checks"])
            out("RESULT %s %s checks=%d failed=%d" % (
                "PASS" if total_ok else "FAIL", tag, len(result["checks"]),
                sum(1 for x in result["checks"] if not x[1])))
        except Exception as e:
            out("ACCEPT_ERR %r" % e)
            return 2
        finally:
            try:
                d.scrub_password(run, admin["password"])
                d.scrub_password(run, lab["password"])
            except Exception:
                pass
            d.stop_qemu(proc, monitor)
    return 0


if __name__ == "__main__":
    sys.exit(main())
