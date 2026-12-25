# Curl/libcurl fixture notices — 2026-12-25 (RE-MASS-07-P8-C6)

This notice accompanies the six approved curl/libcurl fixtures in the lab artifact release `cas-20261225-curl-fixtures`.

## Upstream license and required notice

The four real Entware packages `curl 8.23.0-1` / `libcurl 8.23.0-1` contain unmodified curl/libcurl 8.23.0 binaries. curl and libcurl are licensed under the **curl license** (SPDX identifier: `curl`), an MIT/X-inspired license that is not identical to MIT:

Copyright (c) 1996 - 2026, Daniel Stenberg, <daniel@haxx.se>, and many contributors, see the THANKS file. All rights reserved.

The complete copyright and permission notice is included verbatim in `COPYING.curl-8.23.0.txt` in this directory and must accompany every copy or redistribution of the six fixtures. The curl license permits use, copying, modification and distribution, provided that the copyright notice and permission notice appear in all copies; it does not require source code or patches to be provided.

The Entware IPK archives declare `License: MIT` and `LicenseFiles: COPYING` in their control metadata, but do not contain a license file themselves. This `COPYING.curl-8.23.0.txt` notice is added alongside the unchanged fixture archives to satisfy the upstream notice condition. No approved fixture byte or SHA-256 was changed.

## Synthetic skew models (modified libcurl)

The two synthetic models `libcurl 8.15.0-2` (MIPSel and AArch64) are modified test fixtures derived from the real Entware `libcurl 8.23.0-1` IPKs by `lab/make_curl_skew_model.py`:

- one dynamic symbol name in `.dynstr` is changed from `curl_multi_get_offt` to `curl_multi_get_offu`;
- package control `Version` is changed from `8.23.0-1` to `8.15.0-2`;
- the model is explicitly a synthetic test fixture, not an Entware or upstream curl release.

Modification and distribution are permitted by the curl license provided the copyright and permission notice above accompany the copies. The modification notice is this document; no source code, patch files, or additional licenses are required by the curl license. The curl and Entware names are used only to identify provenance and do not imply endorsement. Separate dynamic runtime dependencies (for example OpenSSL, zlib, libnghttp2, and libc/Entware libraries) are not included in these six fixture archives; if those dependencies are distributed separately, their own licenses apply.

## Provenance and build metadata (RE-MASS-07-P8-C6)

- Official curl 8.23.0 `COPYING`: extracted from `https://curl.se/download/curl-8.23.0.tar.xz` (SHA-256 `8dadd7d2536a314f982ad05a651b713f426bf7d02cc2c76cffb9796f2218e6c5`); COPYING SHA-256 `82f2f4427d6545ee5aaac4f0b80428da6cc8ba41c2cf5da3a03680ec327b9681`.
- Official license page: `https://curl.se/docs/copyright.html` (SPDX identifier `curl`).
- Entware package recipe: `https://github.com/Entware/entware-packages/blob/master/net/curl/Makefile` (`PKG_VERSION:=8.23.0`, `PKG_RELEASE:=1`, `PKG_LICENSE:=MIT`, `PKG_LICENSE_FILES:=COPYING`, `PKG_HASH:=8dadd7d2536a314f982ad05a651b713f426bf7d02cc2c76cffb9796f2218e6c5`), matching the official source archive SHA-256 and the IPK control metadata (`Version: 8.23.0-1`, `SourceName: curl`, `Source: feeds/packages/net/curl`). The recipe itself is GPL-2.0 and is not included in the fixture release; it is cited only as build provenance.
