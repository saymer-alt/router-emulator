#!/usr/bin/env bash
set -u
cd /home/leaderpc/KN1012-07
Q=/home/leaderpc/KN1012-07/runtime/qemu-system-aarch64
for tag in a1 a2 a3; do
  echo "=================== 522-$tag $(date -Iseconds) ==================="
  bash prep/isolated.sh env QEMU_BIN=$Q python3 /home/leaderpc/KN1012-07/re-kn1012-522a/accept522a_driver.py 522 $tag 600
  echo "=== 522-$tag rc=$? $(date -Iseconds) ==="
done
echo "=================== reg510 $(date -Iseconds) ==================="
bash prep/isolated.sh env QEMU_BIN=$Q python3 /home/leaderpc/KN1012-07/re-kn1012-522a/accept522a_driver.py 510 r510 600
echo "=== reg510 rc=$? $(date -Iseconds) ==="
echo ACCEPTDB_DONE
