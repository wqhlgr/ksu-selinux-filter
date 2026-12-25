#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT_DIR"

clang --target=aarch64-linux-gnu \
  -O2 -Wall -Wextra \
  -ffreestanding -fno-builtin \
  -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables \
  -ffixed-x18 -mgeneral-regs-only \
  -mbranch-protection=pac-ret+bti \
  -mcmodel=small \
  -c src/selinux_filter.c -o module/selinux_filter.ko

cp -f module/selinux_filter.ko selinux_filter.ko
echo "Built: $ROOT_DIR/module/selinux_filter.ko ($(stat -c%s module/selinux_filter.ko) bytes)"
