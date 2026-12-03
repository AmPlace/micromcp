#!/bin/sh
# Mac 上一键交叉编译模块化 MicroMCP（colima/Docker，x86_64 容器跑工具链）
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
docker run --rm --platform linux/amd64 -v "$ROOT":/work -w /work ubuntu:18.04 bash -c '
  TL=derived/refs/toolchain/extracted
  export LD_LIBRARY_PATH=$TL/usr/lib:$LD_LIBRARY_PATH
  chmod +x $TL/usr/bin/* 2>/dev/null || true
  TC=$TL/usr/bin/arm-buildroot-linux-uclibcgnueabi-gcc-4.9.3
  STRIP=$TL/usr/bin/arm-buildroot-linux-uclibcgnueabi-strip
  SIZE=$TL/usr/bin/arm-buildroot-linux-uclibcgnueabi-size
  mkdir -p micromcp/out
  $TC -std=c11 -Os -mcpu=cortex-a53 -mtune=cortex-a53 -mfloat-abi=soft -mthumb \
      -static -fno-pie -fno-stack-protector \
      micromcp/mcp_core.c micromcp/wr800_backend.c micromcp/main.c \
      -o micromcp/out/micromcp-arm-static
  $STRIP --strip-all micromcp/out/micromcp-arm-static -o micromcp/out/micromcp-arm-stripped
  echo "=== built (ARM static) ==="
  wc -c micromcp/out/micromcp-arm-stripped
  $SIZE micromcp/out/micromcp-arm-stripped
'
echo "output: micromcp/out/micromcp-arm-stripped"
