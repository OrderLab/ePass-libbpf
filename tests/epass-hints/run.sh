#!/usr/bin/env bash
# Host test of libbpf's .epass.hints support; loads nothing into a kernel (light-skeleton mode).
#   run.sh BUILD_DIR      BUILD_DIR: a static libbpf build with installed headers (libbpf.a, inst/include);
# needs clang (BPF target), llvm-objcopy and the ePass search driver (EPASS_TUNE, default
# ../../../../core-rs/target/release/epass-tune).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
b=$(realpath "$1")
tune=${EPASS_TUNE:-$here/../../../../core-rs/target/release/epass-tune}
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
cc -O1 -Wall -I"$b/inst/include" -I"$here/../../include/uapi" -o "$t/hints_test" "$here/hints_test.c" \
    "$b/libbpf.a" -lelf -lz -lzstd -lpthread -ldl -lm
arch_inc=/usr/include/$(cc -dumpmachine)
clang -O2 -g -target bpf -mcpu=v3 -I"$arch_inc" -I"$b/inst/include" -I"$here/../../include/uapi" \
    -c "$here/progs.bpf.c" -o "$t/progs.o"
"$t/hints_test" records "$t/progs.o" > "$t/recs.txt"
"$tune" --set-hints "$t/recs.txt" --write-hints "$t/hinted.o" --hints-blob "$t/blob" "$t/progs.o" > /dev/null
echo "records: $(wc -l < "$t/recs.txt")"
"$t/hints_test" check "$t/hinted.o" "$t/recs.txt"
# the same section added with llvm-objcopy instead of the driver's ELF code
llvm-objcopy --add-section .epass.hints="$t/blob" "$t/progs.o" "$t/objcopy.o"
"$t/hints_test" check "$t/objcopy.o" "$t/recs.txt"
# no section, switched off, malformed: no records, the object still opens
"$t/hints_test" none "$t/progs.o"
LIBBPF_EPASS_HINTS=0 "$t/hints_test" none "$t/hinted.o"
cp "$t/blob" "$t/bad"; printf 'XPHT' | dd of="$t/bad" conv=notrunc status=none
llvm-objcopy --add-section .epass.hints="$t/bad" "$t/progs.o" "$t/bad.o"
"$t/hints_test" none "$t/bad.o" 2> "$t/bad.err"
grep -q "ignoring malformed .epass.hints section: bad magic" "$t/bad.err" && echo "PASS: malformed section warned and ignored"
"$t/hints_test" setinsns "$t/hinted.o"
echo "all passed"
