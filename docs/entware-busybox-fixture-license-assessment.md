# Fixture A — limited GPL-2.0 documentary assessment

Date: 2026-12-26. Task: RE-MASS-07-P8-G2. Scope: documentary/licensing assessment only; no publication, no new credentials, no immutable release changes.

## Recovered artifact

- File: `busybox_1.37.0-6_aarch64-3.10.ipk`
- Size: `332233` bytes
- SHA-256: `881b06cecc1c8c6b4a0658d551c2230034ea0a21354fab89ddbce744f3d51e24`
- Provenance: official `https://bin.entware.net/aarch64-k3.10/archive/` download, HTTP 200; preserved in local CAS (`fixtures/p8-c4-cas/sha256/88/881b…`) and P8-G1 archive; not in Git.
- Package control declarations: `Package: busybox`, `Version: 1.37.0-6`, `Architecture: aarch64-3.10`, `License: GPL-2.0`, `LicenseFiles: LICENSE archival/libarchive/bz/LICENSE`, `Source: feeds/base/utils/busybox`, `SourceDateEpoch: 1770992563`, `URL: https://busybox.net/`. Maintainer script digests match the historical fixture identity.

## Assessment

- **License family:** Package metadata identifies `GPL-2.0`; BusyBox upstream is generally distributed under GPL-2.0 terms. The metadata does not by itself disambiguate `GPL-2.0-only` versus `GPL-2.0-or-later`, nor enumerate all bundled third-party notices; upstream source and Entware recipe/build provenance must be checked before redistribution.
- **Required notices:** Any redistribution would require the applicable copyright/license notice and complete corresponding license text(s), notice of modifications/patches as applicable, and a valid offer/availability path for corresponding source as required by GPL-2.0. No such publication package has been prepared here.
- **Corresponding source / build provenance:** The IPK contains the binary package and control metadata, not a confirmed corresponding-source archive or Entware recipe/patch series. Exact BusyBox 1.37.0-6 upstream source and Entware build patches/recipe were not established by the available evidence.
- **Missing materials / review:** exact upstream source tarball, Entware recipe and build patches, complete license/notice files, source-offer wording, and an explicit redistribution review are not confirmed. Private repository status is not treated as an exemption from license obligations.
- **Storage/publication decision:** Fixture A remains only in the existing local CAS and previous P8-G1 acceptance archive; it is not duplicated in this P8-G2 archive, not published to a release, and not committed to public Git.
- **Status:** `FIXTURE_A_PUBLICATION_READINESS: BLOCKED_LICENSE_REVIEW`.
