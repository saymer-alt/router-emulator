# Curl/libcurl fixture refresh — 2026-12-25 (RE-MASS-07-P8-C4)

Historical fixtures from the 2026-11-18 P8-B/C2 runs were unavailable (historical fixtures unavailable per P8-C3). This note records the controlled local refresh authorized by P8-C4. It does not rewrite historical evidence and does not claim byte equivalence to historical fixtures.

## Provenance and versions

Both architectures use real Entware `curl 8.23.0-1` and `libcurl 8.23.0-1` from the official `bin.entware.net` feeds. Packages remain the same version and ABI; their bytes and SHA-256 changed in the feed since the historical pins.

### MIPSel (`mipsel-3.4`, feed `mipselsf-k3.4`)

| Object | Size (bytes) | SHA-256 |
|---|---:|---|
| `curl_8.23.0-1_mipsel-3.4.ipk` | 89,297 | `c574651cac742b5e291a001c7c246e3cdb98a580f210b8bd3874d8868b99be5a` |
| `libcurl_8.23.0-1_mipsel-3.4.ipk` | 333,200 | `d9388bd8c7f74178ed8615c2669f79ce16142de7096ae7a8c587f6a453dc592d` |
| synthetic `libcurl 8.15.0-2` model | 334,456 | `c67002405bc43858b88e2a166b6f1eb029cfd6ea05f78da71df727ceff816f94` |

### AArch64 (`aarch64-3.10`, feed `aarch64-k3.10`)

| Object | Size (bytes) | SHA-256 |
|---|---:|---|
| `curl_8.23.0-1_aarch64-3.10.ipk` | 85,084 | `fbba58f278945d75bb235e21121820eec5b1b1c84f9eae37b8c307e0f034cbbc` |
| `libcurl_8.23.0-1_aarch64-3.10.ipk` | 355,340 | `cdb5f65d1519d591f32fd03a3ab976a3d61d23603cf503692e97292f46f10e95` |
| synthetic `libcurl 8.15.0-2` model | 354,613 | `c4232195a7bd26552c61252b7e89caa5b79a0e7f2f49f0a7dd3d42837b55b363` |

## Preserved historical pins

The 2026-11-18 historical pins remain in historical evidence and reports and are not rewritten by this refresh:

- MIPSel curl `4b821e371d7efae77c35bd4dbd16cffa201db820d99ed8c4b270f77c9ba72fac`, libcurl `f2f5f3cfd08413806c7970305d3aa4f52a3bd828c6d06fc99ac58896eb5510c4`.
- AArch64 curl `0a4763ba37644b4a02c7e8d9e737c91e3efd78d29e7286cf8a07c643e891bf1d`, libcurl `d5d3eca432e020efd92a3dc063bb5c4b2433190ce36680964451b9d76333eec1`.

Synthetic models are deliberately derived from the refreshed real libcurl packages by `lab/make_curl_skew_model.py`; they are test fixtures, not Entware release packages. The model generator checks the refreshed source pins fail-closed.

## Updated active pin consumers

The refresh changes only SHA-256 pin values in these active consumers:

- `lab/curl_qemu_user_smoke.py` — `DATA[arch]["curl"]`, `["libcurl"]`, `["model"]`.
- `lab/make_curl_skew_model.py` — `SOURCE_SHA256`.
- `lab/mt7621/busybox_matrix.py` — `CURL_IPK_SHA`, `LIBCURL_IPK_SHA`, `MODEL_IPK_SHA`, `FOREIGN_LIBCURL_SHA`.
- `lab/curl_aarch64_matrix.py` — `CURL_IPK_SHA`, `LIBCURL_IPK_SHA`, `MODEL_IPK_SHA`, `FOREIGN_LIBCURL_SHA` (the AArch64 system matrix consumes the same curl fixture pins).
- `.github/workflows/entware-curl-fixture.yml` — the `libcurl` matrix SHA for both architectures.

No controller semantics, expected outcomes, error classification, or release gates were changed.

## Deterministic model build

Both synthetic models were generated twice from the refreshed real libcurl IPKs with CPython 3.8.13; each pair was byte-identical and matched the approved model SHA-256 above. Model bytes depend on CPython `tarfile`/`gzip` serialization: on this host CPython 3.11.13 produced deterministic but different bytes (MIPSel `d0ae59eb…`, AArch64 `44787fcd…`) that fail the pinned model check closed. Use CPython 3.8.13 for fixture model generation and qualification.
