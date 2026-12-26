# Issue #356 — isolated native BusyBox 1.37 → 1.38 laboratory

**Status: EXPERIMENTAL / Draft PR. Do not interpret CI green as actual interrupted-opkg or Keenetic field acceptance.**

## Exact inputs and environment

- Router Emulator QEMU of a *ported* KeeneticOS on an emulated disposable Cudy WR3000P; separate synthetic NAND and EXT4 `/opt`, with throwaway credentials.
- Entware bootstrap `lab/entware.lock.json` pins *real* BusyBox `1.37.0-6` aarch64-3.10, SHA-256 `881b06cecc1c8c6b4a0658d551c2230034ea0a21354fab89ddbce744f3d51e24`.
- New IPK `https://test.entware.net/aarch64-k3.10/busybox_1.38.0-3_aarch64-3.10.ipk` is downloaded into the **ephemeral CI host cache only** and must match immutable SHA-256 `4d69a41404abd5df0aaf55633331d43e28b90b4446ca5b53ae987a9f04b5a381`. Neither host nor guest feed configuration is changed.
- The new package's `postinst` must match SHA-256 `479b2ad3cc2256e1ab537b85d6435282d658d3efdc9813253acafffad6647541`. The installed old `prerm` must match SHA-256 `d9d1c4e7d81a5b46c39f22cded480c75e8b8d2849744a4cb84ca494b1dd407e4` before execution.
- Read-only KAS preflight comes from fixed KAS `2ae4a29121f6c7124895d3ece7cf496c74abad54`. Source not executed on the host, only in the throwaway guest via `/bin/sh`.

## Lab phases

1. Boot native QEMU Entware, validate aarch64, real opkg database, real EXT4 `/opt` and reboot persistence before altering any package.
2. Transfer pin-checked 1.38 IPK and the read-only KAS preflight through authenticated loopback SSH; verify hashes in guest.
3. In a **single persistent native `/bin/sh` session**, run the genuinely installed 1.37 `busybox.prerm`, confirm missing `/opt/bin/sh` and `/opt/bin/chmod`, and check the preflight emits a `FAIL`.
4. Run the genuinely installed 1.37 `busybox.postinst` and verify it restores those paths and preflight returns zero. The script has an emergency `EXIT` trap to try restoring links inside the disposable guest after failures.
5. Execute a **real local-file** `opkg install /opt/lab/busybox-1.38.ipk` in the same throwaway QEMU VM, inside **one persistent `/bin/sh` session together with every post-install observation**: the old 1.37 `prerm` deletes `/opt/bin/sh` and a new SSH exec cannot start until links are restored. The guest script reports which post-install state was actually observed (`NATIVE_UPGRADE_SH_MISSING_REPRODUCED` or `NATIVE_UPGRADE_SH_RESTORED_BY_POSTINST`), verifies opkg reports `1.38.0-3`, then restores the links with the **pinned old 1.37 postinst** copied aside before the install, and only afterwards does the host re-check the inventory and the GNU `grep` digest.

## Static-analysis correction (2026-11-05, real IPK bytes, no execution)

Two baseline assumptions of the previous head were wrong and are fixed here:

- **Foreign GNU grep lives at `/opt/libexec/grep-gnu`, not `/opt/bin/grep`.** Entware `grep 3.12-1` ships only `/opt/libexec/{grep,egrep,fgrep}-gnu` and exposes them via the opkg `Alternatives:` field (`300:/opt/bin/grep:/opt/libexec/grep-gnu`). `/opt/bin/grep` is therefore always a *symlink*, never a regular file; `test ! -L /opt/bin/grep` can never pass and was the exact `phase=foreign-grep-baseline` failure of run 41910981207. The digest now tracks `/opt/libexec/grep-gnu` (real ELF, package-owned).
- **The 1.38.0-3 `postinst` is an OpenWrt-style wrapper, and stock Entware has no `/opt/lib/functions.sh`.** Verified from the real test-feed IPK: `postinst` (SHA-256 `479b2ad3…`) is `#!/bin/sh` + `default_postinst $0 $@` guarded by `[ -s /opt/lib/functions.sh ] || exit 0`; the actual link-restore logic moved to `postinst-pkg` (byte-identical to the 1.37 postinst, SHA-256 `cb8c4963…`). None of the 21 pinned bootstrap packages or the official installer archive contains `functions.sh`, so on stock Entware the wrapper exits 0 **without restoring links**. Consequently the stage no longer asserts that `/opt/bin/sh` is executable after the real opkg install: the disappearance of `/opt/bin/sh` is the phenomenon under research and is observed, recorded, and then recovered with the pinned old postinst — never with a `ln -sf` loop.

## Guest `/bin/sh` finding (native run 41932162970, head `60d0c81`)

After the real old 1.37 `prerm` deletes `/opt/bin/sh`, the ported guest's own `/bin/sh` **stops being able to run script files at all**: invoking it on the preflight prints exactly `Bad interpreter "/opt/bin/sh"` and exits **0** (with rc=0 there is no FAIL detection). The parallel `/opt/bin/busybox sh` invocation of the same script in the same broken state returned the correct rc=1 with the expected FAIL lines. This is the lab-level confirmation of the field phrase `Bad interpreter "/opt/bin/sh"`: on this firmware the system shell itself depends on the Entware shell for script execution. The preflight inside this lab is therefore invoked via the always-present `/opt/bin/busybox` (a KAS-verified POSIX dialect); the *field* consequence — after a broken busybox upgrade even `/bin/sh`-based rescue steps may fail until `/opt/bin/sh` is restored — belongs to the issue #356 rescue-decision-tree notes, not to automatic repair.

## Evidence limits and stop conditions

- Stage `busybox-transition` is strictly **opt-in** and never exercised in ordinary KAS PR/native release gates. A separate research-only workflow invokes it on this Draft PR. The ordinary emulator workflow still executes the established KAS suite.
- Real IPK is verified and executed **only inside the disposable QEMU guest**. No host `/opt`, physical Keenetic, production feed, stable/release branch or user configuration is touched.
- The interrupted phase manually runs the real old maintainer script but **does not interrupt an opkg transaction at an exact internal phase**. The subsequent actual opkg upgrade is a separate *clean* local-IPK operation. Therefore these two steps cannot prove actual interrupted OPKG database recovery.
- Dangling links, clobbered wget-ssl/HTTPS, package-owned custom files and a genuine half-configured OPKG DB still require separate evidence; never call that complete or automatically repair a real router.
- `ENTWARE_BUSYBOX_TRANSITION` is a research-specific check. Unrelated KAS gates remain NOT_TESTED; a successful stage must not be presented as KAS release or hardware PASS.
- If SHA/ABI, package metadata, guest availability or controlled recovery checks differ, the lab fails closed; do not update expected tests to accept unsafe behavior.

## Follow-up

After successful review, define a separate QEMU experiment with a real opkg interruption/forced termination while preserving the package database, plus ownership-preserving manual recovery on a clean disposable snapshot. This requires additional proof and is not implied by this test.


## Recovery-preflight evidence gate (native run 41934514912)

The last nightly research run confirmed authentic Entware boot/reboot, the
actual pinned 1.37 `prerm` deleting /opt applet links, native KAS preflight
failing in that broken state, and recovery script reaching **exit 70**:
the old `postinst` restored executable `sh` and `chmod`, but the
*full read-only preflight* did not exit 0. The exact issue can be a FAIL
or UNKNOWN (for example `opkg-view` formatting); **not yet known**. No
native 1.38 opkg upgrade was run, and this is not PASS.

The next run reports only the restored preflight's exit code and fixed
FAIL/UNKNOWN check IDs. Previous experimental code echoed a segment of the
preflight's diagnostic text, incorrectly assuming it was sanitized. That
echo is removed; arbitrary guest stdout/stderr is never exposed by this
research controller. No accepted check is relaxed: exit 70 stays FAIL
until the actual failing/unknown check is explained with evidence.

## P8-G2 historical preservation, fail-closed prerequisites and future activation (2026-12-26)

### Research question and historical fact boundary

The historical research question is whether a real native AArch64 QEMU guest can reproduce the BusyBox `1.37.0-6 -> 1.38.0-3` transition and the `/opt/bin/sh` disappearance with real maintainer scripts inside a disposable Entware guest. Historical run **42244661660** recorded `ENTWARE_BUSYBOX_TRANSITION=PASS/native_sh_disappearance_reproduced`: real local-IPK opkg upgrade **PASS**, pinned-old-postinst recovery **PASS**, and separately an actual interrupted opkg transaction **NOT_TESTED**. KAS release gates were not qualified by that research; they remain BLOCKED/NOT_TESTED according to their own contracts. Historical PASS is historical evidence and is not automatically a current candidate native AArch64 runtime PASS.

### Exact fixture identities and preservation state

- **Fixture A (recovered exact):** `busybox_1.37.0-6_aarch64-3.10.ipk`, size `332233`, SHA-256 `881b06cecc1c8c6b4a0658d551c2230034ea0a21354fab89ddbce744f3d51e24`; recovered from `https://bin.entware.net/aarch64-k3.10/archive/busybox_1.37.0-6_aarch64-3.10.ipk`. Old `prerm` and `postinst` digests match historical expected values. It is preserved in the existing local workspace CAS at `fixtures/p8-c4-cas/sha256/88/881b06cecc1c8c6b4a0658d551c2230034ea0a21354fab89ddbce744f3d51e24` and in the P8-G1 acceptance archive; it is not committed to Git and is not published.
- **Fixture B (exact unavailable):** expected `busybox_1.38.0-3_aarch64-3.10.ipk`, SHA-256 `4d69a41404abd5df0aaf55633331d43e28b90b4446ca5b53ae987a9f04b5a381`; original `test.entware.net` URL returned 404. The archive variant with the same version has SHA-256 `3c3e4322386768c5b7674db9e43dfd6765b90fc1ae5fadb6705b4ed32e38c5b1` and is classified `SAME_VERSION_DIFFERENT_CONTENT`; it is never substituted for Fixture B.
- Historical research search was bounded and completed in P8-G1; this P8-G2 stage does not repeat fixture search or modify pins.

### Why exact historical replay is currently blocked

Current main `lab/entware.lock.json` pins BusyBox `1.38.0-5`, while the historical scenario expects a stage-specific `1.37.0-6` baseline; the global lock is intentionally unchanged. Both exact Fixture A and Fixture B, a compatible historical baseline/bootstrap, a compatible historical KAS preflight (`ca63bad7c3971d24fb674e8e44ccc3b4f570b106`), guest assets and QEMU/Python prerequisites must be present before a native QEMU start. Because Fixture B exact is unavailable and the current lock differs, exact replay remains **BLOCKED_FIXTURE_B_UNAVAILABLE** / **RUNTIME_READINESS: BLOCKED_HISTORICAL_FIXTURE_UNAVAILABLE**.

### Prerequisite gate and workflow behavior

`lab/busybox_transition_gate.py` performs fail-closed prerequisite checks using existing `lab.gates.Evidence` status/reason labels and the existing `ContentStore`:

- missing Fixture A/B -> `BLOCKED / historical_fixture_unavailable`;
- digest/metadata integrity mismatch, including same-version different-content -> `FAIL / native_file_digest_invalid` (never hidden as BLOCKED);
- wrong historical baseline or incompatible KAS preflight ref -> `BLOCKED / historical_baseline_unavailable`;
- missing KAS preflight file, guest assets, QEMU binary or Python <3.8 -> `BLOCKED / prerequisite_blocked`;
- all prerequisites present -> gate returns ready, while runtime check remains `NOT_TESTED / unattempted` and no runtime PASS is claimed.

`lab/ported_e2e.py` invokes this gate for `--stage busybox-transition` before creating/copying guest state or starting QEMU. `.github/workflows/entware-busybox-native.yml` is opt-in (`workflow_dispatch`) only: an early lightweight `prerequisite-gate` job runs first, uploads machine-readable evidence even when BLOCKED, and the expensive reusable native job runs only when gate output `ready == 'true'`. Ordinary KAS workflows remain unchanged. Host qualification tests do not constitute native AArch64 runtime qualification; current candidate native runtime remains `NOT_TESTED_CURRENT_CANDIDATE`.

### Future activation requirements

Future exact activation requires a separate authorization and all of: exact Fixture A and Fixture B in the local CAS/store with SHA-256 validation, a stage-specific historical bootstrap/lock matching BusyBox `1.37.0-6` (without changing the global lock), compatible historical KAS preflight ref/file, required guest assets and qualified QEMU AArch64 binary, compatible Python runtime, and explicit OWNER/coordinator GO. The existing gate and workflow are designed to remain BLOCKED without them; no mutable-feed fallback or same-version substitution is permitted.

### Deferred future research item

`NATIVE_AARCH64_BUSYBOX_CURRENT_TRANSITION_1_37_0_6_TO_1_38_0_5` — `DEFERRED_NOT_IMPLEMENTED`. Any study of a current transition against the current locked baseline is a separate bounded research design, not an equivalent replay of the historical `1.38.0-3` scenario; no remote issue was created.

### Host vs native runtime qualification

Host qualification covers unit/regression tests, workflow/static validation and prerequisite gate behavior using mocks/synthetic fixtures only. Native AArch64 QEMU execution remains `NOT_TESTED` for this candidate; historical CI evidence remains historical evidence only. A green host suite, a successful prerequisite-handling job, or a non-running/skipped native job must never be presented as native runtime qualification PASS.

## P8-H findings closure (2026-12-26)

### F2 — CAS runtime integration limitation

Existing `ContentStore` is used by the prerequisite gate, but the historical runtime path `fetch_verified()` is **not yet fully migrated to CAS**. The presence of exact fixtures in CAS alone does not establish native runtime readiness: the native scenario still has to consume an exact CAS-verified fixture source and pass the full prerequisite set to the runtime. Host tests, gate PASS, and the presence of fixtures must not be reported as native AArch64 runtime PASS.

### F3 — Future runtime activation requirements

The historical workflow is **not a fully qualified execution path**. Future activation requires all of: exact Fixture A and Fixture B available through SHA-256-verified storage; stage-specific historical bootstrap/lock for BusyBox `1.37.0-6` without changing the global `1.38.0-5` lock; historical KAS preflight compatibility; compatible guest assets; qualified AArch64 QEMU binary; compatible Python runtime; passing all prerequisites to the native runtime; connecting the runtime to the exact verified fixture source; and a separate authorized native AArch64 qualification. Until then, `FUTURE_RUNTIME_ACTIVATION=NOT_QUALIFIED`, and the existing gate/workflow must remain fail-closed (`BLOCKED` or `NOT_TESTED`, never a claimed runtime PASS).

### F4 — GPL fixture publication

Fixture A is recovered and preserved only in the existing local CAS and previous P8-G1 acceptance archive. Its publication readiness remains `BLOCKED_LICENSE_REVIEW` (see `docs/entware-busybox-fixture-license-assessment.md`). The binary package is not published to a release, is not committed to Git, and is not duplicated in the P8-G2 acceptance archive. Private repository status is not treated as an exemption from license obligations.

### Status summary

- `HISTORICAL_SCENARIO_PRESERVED=true`
- `HOST_QUALIFICATION=PASS`
- `EXACT_HISTORICAL_REPLAY=BLOCKED`
- `NATIVE_AARCH64_RUNTIME=NOT_TESTED`
- `FUTURE_RUNTIME_ACTIVATION=NOT_QUALIFIED`
- `CURRENT_TRANSITION_RESEARCH=DEFERRED_NOT_IMPLEMENTED`
- `FIXTURE_A_PUBLICATION_READINESS=BLOCKED_LICENSE_REVIEW`
