# MicroMCP — WR800 本机原生 C 版 MCP Server

在 WR800 原厂 Linux 上**独立运行**的微型 MCP Server，不依赖 PVE/NAS。21 工具（14 设备 + 7 网络/uplink），复用 Python 版 MCP 的能力状态设计。

## 状态

| 项 | 状态 |
|---|---|
| native 编译 + 协议回归 | ✅ 17/17（`test_micromcp.py`）+ 32/32 客户端兼容（`test_client_compat.py`） |
| ARM 交叉编译 | ✅ 静态 67KB（strip 后），ELF32 ARM EABI5 / soft-float / 无 NEEDED |
| qemu-arm 实跑协议 | ✅ initialize / status 等工具在 ARM 环境正确返回 |
| 实机运行权限 | ⏳ 待验证（需一次性 USB 接入切 debug 拿 shell，见 research/10） |
| 原厂 eSIM/热点 | 不影响：不刷机、不改分区、只读 API + 可选写短信 |

## 文件

| 文件 | 作用 |
|---|---|
| `mcp_core.h/.c` | **通用协议层（设备无关，可移植）**：JSON token、JSON-RPC 2.0、工具注册、参数解析、stdio/HTTP 传输 |
| `wr800_backend.h/.c` | **WR800 专属后端**：HTTP 客户端、base64/SHA256/HMAC/UTF-16、21 工具（14 设备+7 网络），通过回调注册到协议层 |
| `main.c` | 组装：命令行解析 + 注册后端工具 + 选择传输 |
| `micromcp_monolithic.c` | 历史单文件版（已验证，保留作参考） |
| `micromcp_native` | macOS native 二进制（协议测试用） |
| `out/micromcp-arm-static` | ARM 静态版（含符号） |
| `out/micromcp-arm-stripped` | ARM 静态版（67KB，部署用） |
| `test_micromcp.py` | native 回归测试（17 项） |
| `test_client_compat.py` | 标准 MCP 客户端兼容性测试（32 项） |
| `build.sh` / `build-docker.sh` | 交叉编译脚本 |
| `../derived/refs/toolchain/` | 交叉编译工具链（arm-buildroot-linux-uclibcgnueabi-gcc-4.9.3） |

## 资源占用

| 指标 | 值 |
|---|---|
| 二进制 | 64KB（strip 静态） |
| 内存 | 固定缓冲约 200KB（MAX_JSON/BODY 32KB × 若干 + token 数组 8KB）；无堆大分配 |
| 线程 | 单线程 |
| 依赖 | 无第三方库；静态链接不依赖设备 uClibc 版本 |
| CPU | 启动一次 base64/HMAC，运行期仅 HTTP 小请求 |
| ARM 静态段 | text 63KB + data 0.8KB + bss 13.8KB（工具链 size 实测） |
| native 空跑 RSS | ~1.75MB（含 macOS dyld/libc 开销，非 ARM 实际值） |
| 栈估算 | 单 token 数组 jtok×512≈10KB；函数串行调用不叠加，总栈 <30KB |

> 200KB 固定缓冲是容量上限，不等于实际占用。ARM 版真实 RSS 需在实机用 `ps`/`/proc/<pid>/status` 测量。

## 与 Python 版 MCP 的关系

工具名、能力状态标记、两段确认令牌机制与 `wr800/mcp_server.py` 一致。差异：
- C 版工具参数当前使用内置默认值（如 sms_list limit=20、mask=none），未做完整 inputSchema 驱动的参数解析——这是下一步增强点。
- C 版 `net_quality` 简化为 TCP connect 探针；Python 版更完整。
- 两者可并存：Python 版跑在 PVE/NAS，C 版跑在设备本机，对外协议相同。

## 部署（拿到 shell 后）

```sh
# 传到设备可写分区
adb push out/micromcp-arm-stripped /mnt/userdata/micromcp
adb shell chmod 755 /mnt/userdata/micromcp
# 本地 MCP（通过 adb shell 交互）
adb shell /mnt/userdata/micromcp --stdio --host 127.0.0.1:80 --password admin
# 或常驻 HTTP（设备本机监听）
adb shell '/mnt/userdata/micromcp --http --bind 0.0.0.0 --port 8082 --token <T> &'
```

注意：常驻进程禁止用 `busybox wget` 抓本机 goahead（会触发看门狗复位，见 research/09/10）。

## 移植到其他低资源设备

设计上已考虑：
- 模块化：协议层与设备层分离，无第三方依赖、固定缓冲——复制到任何 armel/mipsel 交叉工具链即可重编。
- 设备差异集中在 `dev_get`/`dev_post`（HTTP 路径）与工具字段表；换设备主要改这两处。
- 传输层（stdio/HTTP）与协议层（JSON-RPC）在 `mcp_core.*`，与设备无关，可直接复用。
- 换设备只需：实现一个新的 backend（参考 `wr800_backend.c`），在 `main.c` 里注册其工具；协议层零改动。

## 复现测试

```sh
# native
clang -std=c11 -Os mcp_core.c wr800_backend.c main.c -o micromcp_native
python3 test_micromcp.py          # 17 passed
python3 test_client_compat.py     # 32 passed

# ARM（Mac）
sh build-docker.sh                # 需要 colima/Docker
# qemu 实跑见 research/12 记录
```

## 2026-12-05 · actual_uplink 语义修正（离线）

`wr800_health.network.actual_uplink` 改为基于内核路由（`ip route get`，纯查表不发包）+ NAT 字节计数判断 LAN 客户端真实出口，返回 cellular/wifi/mixed/unknown，并新增 `uplink_basis` 依据字段；不再因 ppp_connected 优先命中错报 cellular。不发包、不探测、不轮询、不改 uplink-manager。详见 `wr800-mcp/research/30-actual-uplink语义修复.md`。ARM 100848B / MD5 2b6718c6e5f18d9d57ae19614bd6ee7a（仅本地 out/，未部署）。
