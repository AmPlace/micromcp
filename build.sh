#!/bin/sh
# MicroMCP 交叉编译（在 Linux x86-64 环境执行，或用 Docker）
# 目标：WR800 原厂 Linux 3.4.110 / uClibc 0.9.33.2 / armv7l 软浮点
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
TL="$ROOT/derived/refs/toolchain/extracted"
export LD_LIBRARY_PATH="$TL/usr/lib:$LD_LIBRARY_PATH"
chmod +x "$TL/usr/bin/"* 2>/dev/null || true
TC="$TL/usr/bin/arm-buildroot-linux-uclibcgnueabi-gcc-4.9.3"
STRIP="$TL/usr/bin/arm-buildroot-linux-uclibcgnueabi-strip"
mkdir -p "$HERE/out"

echo "[1/3] 交叉编译静态二进制..."
"$TC" -std=c11 -Os -mcpu=cortex-a53 -mtune=cortex-a53 \
      -mfloat-abi=soft -mthumb -static -fno-pie -fno-stack-protector \
      "$HERE/mcp_core.c" "$HERE/wr800_backend.c" "$HERE/main.c" \
      -o "$HERE/out/micromcp-arm-static"

echo "[2/3] strip..."
"$STRIP" --strip-all "$HERE/out/micromcp-arm-static" -o "$HERE/out/micromcp-arm-stripped"

echo "[3/3] 属性核对..."
file "$HERE/out/micromcp-arm-stripped" || true
wc -c "$HERE/out/micromcp-arm-stripped"
echo "OK -> $HERE/out/micromcp-arm-stripped"
