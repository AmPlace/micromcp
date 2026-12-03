# MicroMCP 原生 C 实现与验证记录

- 时间：2026-12-03
- 目标：把 Python MCP Server 的能力搬到 WR800 本机原生运行（不依赖 PVE/NAS）
- 结果：native 17/17 回归通过；ARM 静态版 64KB；qemu-arm 实跑协议通过；实机权限待验证

## 1. 实现

`micromcp/micromcp.c` 单文件，零第三方依赖：
- 极简 JSON token 解析（jsmn 风格，固定 MAX_TOKENS=512，无堆分配）
- base64 编解码、SHA-256、HMAC-SHA256（紧凑实现）
- UTF-16BE hex → UTF-8（含 surrogate pair）、号码脱敏
- 极简 HTTP 客户端（socket GET/POST 到设备 goahead）
- 14 工具（复用 Python 版定义与能力状态标记）
- MCP JSON-RPC 2.0：initialize / tools/list / tools/call / ping / resources/prompts
- 双传输：stdio + HTTP（Bearer token 认证）
- 默认只读；写工具需 `--allow-write`；发短信两段 HMAC 令牌（绑定号码+正文、120s、一次性）

## 2. 验证链

| 阶段 | 方法 | 结果 |
|---|---|---|
| native 编译 | `clang -std=c11 -Os micromcp.c` | ✅ 69KB |
| native 协议回归 | `python3 test_micromcp.py`（对 mock_server） | ✅ 17/17 |
| 交叉编译 | 工具链 arm-buildroot-linux-uclibcgnueabi-gcc-4.9.3（Docker ubuntu18.04 + LD_LIBRARY_PATH 指工具链自带库） | ✅ 静态版 |
| 二进制属性 | file/readelf | ELF32 ARM EABI5, soft-float ABI, statically linked, 无 INTERP/NEEDED |
| strip | arm-...-strip --strip-all | 121KB → 64KB |
| qemu 实跑 | qemu-arm-static 容器内跑 ARM 二进制对 mock | ✅ initialize/status/sms 正确返回 |

## 3. 关键坑与解决

1. **工具链是 Linux x86-64 二进制**：Mac 直接跑不了；用 colima Docker `--platform linux/amd64` + ubuntu18.04。
2. **缺 libmpc.so.3/libmpfr.so.4**：系统 apt 版本不匹配；设 `LD_LIBRARY_PATH=<toolchain>/usr/lib` 用工具链自带库。
3. **/lib64/ld-linux-x86-64.so.2 缺失**：容器内 `ln -sf /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib64/...`。
4. **Python 3.6 无 ThreadingHTTPServer**：qemu 测试时 mock 用 `socketserver.ThreadingMixIn + HTTPServer` 兼容替换。
5. **SHA256 局部变量与参数重名**：压缩函数内 a,b,c,d → a,b,cc,dd。
6. **jparse 未给父节点累加 size**：数组/对象子节点统计缺失导致 sms_list 空；补 `t[parent].size++`。
7. **短信数组元素缺逗号**：`first` 计数逻辑写反；改独立 `shown` 计数。
8. **错误双层包裹 + buffer 自拷贝**：tool_send 错误路径 `wrap_content(payload,...,payload,1)` 源目标同 buffer；改独立 buffer + 单层包裹。
9. **status 字段拼接多余反斜杠**：绕来绕去的 "回退到值" 逻辑；重写为 jstr→appj 干净实现。

## 4. 兼容性结论

- 静态链接 + soft-float + armv7l → **不依赖设备 uClibc 库**，规避工具链 README 自承的"库符号不完全一致可能段错误"风险。
- 64KB 二进制 + ~200KB 固定缓冲 → 适配 22MB 内存 / 3.5MB 可写 userdata。
- 不刷机、不改分区 → 原厂 eSIM/热点保持。

## 5. 待实机验证（用户不在设备旁，只列不执行）

1. 拿到 shell（推荐 GET SysCtlUtil 切 debug → ADB，见 research/10）
2. push 到 `/mnt/userdata/micromcp` + `chmod 755`
3. `--stdio` 交互 verifying initialize/status
4. `--http` 常驻 + token 认证
5. 长稳测试：确认不触发看门狗（禁 busybox wget 抓本机 goahead）

## 6. 下一步增强

- 完整 inputSchema 驱动的参数解析（当前工具用内置默认值）
- net_quality 用更完整的探针（当前 TCP connect 简化版）
- 动态内存优化（当前固定 32KB × N 缓冲，可按需缩小）
- 适配其他设备：改 dev_get/dev_post 路径 + 字段表即可

## 7. 模块化重构（2026-12-03 15:20，本次）

按用户要求"协议层与 WR800 专属功能分离"，从单文件拆为三层：

| 层 | 文件 | 职责 | 可移植性 |
|---|---|---|---|
| 协议层 | `mcp_core.h/.c` | JSON token、JSON-RPC 2.0、工具注册、参数解析、stdio/HTTP | **设备无关**，任何嵌入式 Linux 直接复用 |
| 设备层 | `wr800_backend.h/.c` | HTTP 客户端、base64/SHA256/HMAC/UTF-16、14 工具实现 | WR800 专属，换设备只需新写一个 backend |
| 组装 | `main.c` | CLI 参数 + 注册工具 + 选择传输 | 通用 |

### 完善的能力
- **工具参数解析**：所有工具通过 `mcp_arg_int/bool/str` 真正读取 arguments（limit/unread_only/mask/fields/detail/result_only/target/count/number/message/confirm_token），inputSchema 完整声明参数。
- **标准客户端兼容**：`test_client_compat.py` 32 项全通过——initialize 版本协商（回显客户端版本）、notification 静默（无 id 不响应）、tools/list 结构（name/description/inputSchema/annotations）、tools/call text 合法 JSON、error code -32601、ping。
- **模块化后回归**：单文件版 17/17 仍通过（`test_micromcp.py`）；ARM 静态版 qemu 实跑三段（initialize/tools/list/status）全正确。

### 资源实测
| 指标 | 值 | 来源 |
|---|---|---|
| ARM strip 后 | 67,388 B | wc -c |
| ARM text/data/bss | 63,830 / 796 / 13,780 B | arm-...-size |
| native 空跑 RSS | ~1.75MB（含 macOS dyld/libc，非 ARM 实际） | /usr/bin/time -l |
| 栈估算 | token 数组 jtok×512≈10KB；串行不叠加，<30KB | 代码分析 |

> 200KB 固定缓冲是容量上限，不等于实际占用；ARM 真实 RSS 需实机 `ps`/`/proc/<pid>/status` 测。

### 编译注意
工具链是 Linux x86-64 二进制 + 自带 libmpc.so.3/libmpfr.so.4 + 需 /lib64 loader 符号链接 → 用 colima Docker `--platform linux/amd64` + ubuntu18.04 + `LD_LIBRARY_PATH=<toolchain>/usr/lib` 跑通（build-docker.sh 已封装）。

### 模块化的代价
67KB vs 单文件 64KB（+3KB），换来协议层可移植与设备层可替换——符合"发展成通用嵌入式 AI 设备接入框架"的目标。
