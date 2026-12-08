# NDMS 5.2.x — prospective lab qualification
2026-12-08. PLANNED / NOT_TESTED. Reported 5.2.1 (5.02.C.1.0-1) is preview/draft, not evidence of stable availability. Reference archives: https://osvault.netcraze.ru/ and https://osvault.keenetic.ru/ ; release report not independently verified.

## Minimal approach
- Reuse current ARM64/MIPSel profiles, existing 5.1.x evidence, lab gates and test runner. Check whether a legally obtained compatible 5.2.x image and required components actually exist before building anything. Record image digest, target/ABI, QEMU version/profile, KAS commit and baseline. No claim that Ported represents original physical firmware.
- Compare on the same supported profile and configuration: boot/reboot, authorized RCI/API file operations (NDM-4951), authentication/token persistence (NDM-4926), Entware /opt, opkg, BusyBox, TUN, ProxyN, DNS, IPv4/IPv6, Mihomo/MagiTrickle and resource indicators. Reuse existing tests, including negative checks and service ownership. Do not bypass new file restrictions or expose credentials.
- Where components/scenarios are supported, check native SSTP authentication (NDM-4776), SSTP/OpenConnect port and camouflage settings (NDM-4962), WG AllowedIPs (NDM-4842), IPv6 filtering (SYS-1996); IPsec, NextDNS and SNMP are conditional coverage, not new required lab features.
- Missing compatible image/component = BLOCKED or NOT_TESTED. Do not modify upstream QEMU, images or unrelated code merely to obtain a pass; first prove a concrete need. Preserve existing baseline and snapshots. No new heavy build or physical router operation authorized by this document.

Acceptance evidence: exact inputs, commands, JSON/JUnit/logs, PASS/FAIL/BLOCKED/NOT_TESTED per gate, differences from baseline. Emulator PASS is not FIELD PASS. Physical acceptance, firmware migration, merge and release require separate approval.
