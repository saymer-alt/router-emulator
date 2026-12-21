# KN-1012 original KeeneticOS — local lab runbook

Read [agent-contract.json](agent-contract.json) for the machine-readable workflow. This is a documentation and profile snapshot, not a new provisioning framework.

> **Current main context (2026-12-21):** this runbook is a historical snapshot of the 2026-12-15 local KeeneticOS 5.1.10 base lab (`status=DOCUMENTED_LOCAL_ACCEPTANCE_NOT_CI`). The emulator's board preset remains [presets/keenetic-kn-1012.ini](../../presets/keenetic-kn-1012.ini); the included [keenetic-kn-1012.ini](keenetic-kn-1012.ini) is the historical Reset/LED profile snapshot and does not replace it. Later local KeeneticOS 5.2.2 work and its limitations are recorded in [RE-KN1012-522.md](../../docs/RE-KN1012-522.md), [RE-KN1012-522A.md](../../docs/RE-KN1012-522A.md) and [RE-KN1012-522B.md](../../docs/RE-KN1012-522B.md), with evidence under [docs/evidence-kn1012-522a](../../docs/evidence-kn1012-522a/acceptance.md); those reports do not inherit this 5.1.10 runbook's status and are not public CI or physical acceptance.

## Current evidence (2026-12-15)

Local reports KN1012-05A/06/09/10A/11C/12/13 describe a successful boot and factory reset of original KeeneticOS 5.1.10, native management authentication, Entware on external EXT4 with 21 pinned base packages, selected TUN/netfilter runtime gates and cold restoration of a configured NAND + USB pair. The owner completed legal EULA/DPN and country selection in the browser. The cold check used configuration, console and HTTP evidence; the rendered browser page after restore was not independently checked. This is operator-provided local evidence, not a public CI qualification or physical-device acceptance.

## Reuse, don't rebuild

1. Obtain the approved local `IMAGE-USAGE.json` and matching NAND/USB checkpoint. They are **not distributed here**. Verify the pair, QEMU and mirror digests and use fresh writable copies only.
2. Follow the local manifest's existing launch, cold-verification and browser entrypoints. Do not rebuild QEMU, reset, reinstall Entware or repeat already accepted capability tests merely because a new agent starts.
3. Keep the physical-derived image offline. Use the existing isolated network namespace and verified local mirror. No cloud registration or external routing. A factory reset does not establish anonymization.
4. For a new NAND, qualify its provenance, geometry, profile, boot and actual state before any guest changes. Reuse the already verified path where applicable; obtain owner consent for legal and country setup. New firmware needs relevant delta checks.
5. For a new baseline, save native configuration, stop QEMU, save NAND and USB together and prove cold restoration on copies. Never modify previous checkpoints. Do not claim guest-clean shutdown from monitor quit alone.
6. Run assigned application acceptance (KAS, MagiTrickle or MT-C) on disposable copies with pinned inputs. Report failures and untested external functions separately.

The included [profile snapshot](keenetic-kn-1012.ini) preserves the locally boot-tested Reset/LED configuration. It is not a claim that the LAN4 physical mapping, WPS or Wi-Fi radio is validated. [Isolation wrapper](isolated.sh) and [cold scenario](kn1012-cold.json) are historical reusable prep snapshots: their prerequisites and host paths must be supplied by the approved local manifest. The cold scenario only checks boot/HTTP, not Entware or authentication. Its regex JSON escaping is normalized to preserve literal regex backslashes (a previously observed driver pitfall); this exact repository copy has not been rerun. The full local 11C/13 helpers, mirror locks and browser launcher are not bundled in this PR; do not invent missing dependencies or present these snapshots as a turnkey replacement.

For Entware provisioning only when needed: [KAS external storage guide](https://github.com/saymer-alt/keenetic-auto-setup/blob/main/docs/16-entware-external-storage.md). See the JSON contract for the pitfalls, negative checks and expected limits. In particular, legal consent and country are separate from CLI EULA, and HTTP 200 from an SPA shell is not proof of a rendered dashboard.

Never commit images, credentials, actual device identity, raw configuration/logs or local infrastructure information. Public GitHub contains general instructions, the operator's protected local manifest contains image-specific details. Keep virtual and physical acceptance separate.
