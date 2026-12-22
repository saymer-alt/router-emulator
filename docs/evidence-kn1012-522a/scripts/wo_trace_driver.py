#!/usr/bin/env python3
"""RE-KN1012-522A: boot checkpoint with MTK_WO_TRACE=1 and capture WO trace."""
import os
import shutil
import sys
import time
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


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "522"
    cap = CAPS[which]
    tag = sys.argv[2] if len(sys.argv) > 2 else ("wo-%s" % which)
    if os.environ.get("FIX_QEMU"):
        d.QEMU = Path(os.environ["FIX_QEMU"])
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
    shutil.copyfile(cap / "entware-work.ext4.img", usb)
    os.chmod(usb, 0o600)
    sys.path.insert(0, str(d.REPO))
    from lab.mirror import Mirror
    os.environ["MTK_WO_TRACE"] = "1"
    with Mirror(d.MIRROR) as mp:
        proc, serial, monitor, elog = d.spawn_qemu(run, flash, usb, mp)
        con = None
        try:
            con = d.Console(serial, 300)
            t0 = time.monotonic()
            while time.monotonic() - t0 < 300 and b"system ready" not in bytes(con.buf):
                time.sleep(1)
            out("READY_AT %.1f" % (time.monotonic() - t0))
            # observe 45 s more for stall markers
            trat = time.monotonic()
            while time.monotonic() - trat < 45 and b"ndmf" not in bytes(con.buf):
                time.sleep(1)
            out("AFTER_OBSERVE %.1f ndmf=%s" % (time.monotonic() - trat, b"ndmf" in bytes(con.buf)))
        finally:
            d.stop_qemu(proc, monitor)
            if con:
                con.sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
