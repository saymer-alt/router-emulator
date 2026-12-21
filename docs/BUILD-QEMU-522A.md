# RE-KN1012-522A — требования к сборке QEMU (aarch64, KN-1012)

Сборка выполнялась из `src/qemu` (QEMU v10.1.0, ветка `mt7981`, серия `qemu-patches/*.patch` включая 0066).
Дерево `src/qemu/build2/` (не отслеживается в Git) дало бинарник
`qemu-system-aarch64` sha256 `83f736a42c0bd7be6686d0397a2023b639ff0874a0d9232a2b080ae6eeabb929`
(115 926 752 Б); он же установлен в `runtime/qemu-system-aarch64` (бэкап `runtime/qemu-system-aarch64.orig-a99edcc2`).

## Отличия от «как есть» `build.sh` на тестовом хосте (ROSA, gcc 11.4, glibc 2.33)
- Python: по умолчанию `python3` = 3.8.13; meson 1.5.1 установлен для `/usr/libexec/python3.11` (3.11.13) —
  `--python=/usr/libexec/python3.11` (и `~/.local/bin/meson` из PATH).
- Линковка без `-ldl` падает: `/lib64/libdl.so.2 ... DSO missing from command line` — добавлен `-ldl`.
- libslirp: системный 4.6.1 отвергнут QEMU (`'dhcp=off' needs libslirp 4.7 or newer`); использован
  префикс с libslirp 4.9.7 (как у оригинального runtime) с rpath; `PKG_CONFIG_PATH=<libslirp-prefix>/lib64/pkgconfig`:
  `--extra-ldflags="-ldl -Wl,-rpath,<libslirp-prefix>/lib64"`.
- Цель: `--target-list=aarch64-softmmu` (mipsel не требовался; полная сборка обеих целей — в `build.sh`/CI).

## Использованные аргументы configure
```
--target-list=aarch64-softmmu --enable-slirp --enable-fdt=enabled --disable-docs --disable-werror \
  --python=/usr/libexec/python3.11 \
  --extra-ldflags="-ldl -Wl,-rpath,<libslirp-prefix>/lib64"
```
Плюс `PKG_CONFIG_PATH=<libslirp-prefix>/lib64/pkgconfig`.
-JOBS: около 12 потоков (nproc=12).
