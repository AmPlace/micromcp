# WR800 运行权限获取 — 完整风险评估（执行前必读）

- 时间：2026-12-03 15:45
- 状态：**纯静态分析 + 实机只读检查，未执行任何写操作**
- 目的：让你读完再决定是否授权写操作

---

## 0. 一句话现状

设备在线、仍是你固件版本、USB 在 user 模式无 ADB。静态分析确认了免登录的写入口（`SysCtlUtil`），但**所有写操作都还没发**。下面是每条路径的真实影响和失败模式。

---

## 1. 共同前提（已确认的事实）

| 事实 | 来源 | 等级 |
|---|---|---|
| 当前 USB = 19D2:1557 user 模式，无 ADB、无串口 | 实机只读 | 实机验证 |
| `SET_DEVICE_MODE` POST 不在 93 项命令表 → 全 failure | 反汇编 + 实测 | 静态+实机 |
| `SysCtlUtil&action=System_MODE` 是免登录 GET 写入口 | 反汇编 0xfbb4，在登录检查之前 | 静态分析 |
| 该 handler 写 `usb_modetype` NV + `amt_set_bootmode` + `nv_commit` | 反汇编 fcn.00010a8c | 静态分析 |
| `bootmode` 由 cmdline 决定；AMT 由 NV `test_flag` 触发 | rc:109-140 + libamt.so | 静态分析 |
| 同芯片 f32pro 切 debug 后 ADB 无鉴权 root | Cloud370/f32pro 公开案例 | 公开佐证（非本机） |
| 公开 V1.1 的 SET_DEVICE_MODE 法不适用于本机 V1.2 | sswifi tutorial/37 原文 | 公开佐证 |

---

## 2. 路径 A：切 debug 模式 → ADB

### 操作
```
GET  /reqproc/proc_get?goformId=SysCtlUtil&action=System_MODE&debug_enable=1
POST /reqproc/proc_post  goformId=REBOOT_DEVICE
```

### 实际影响
- **写 NV**：`usb_modetype` 从 `user` → `debug`（持久，重启后仍生效）
- **重启**：设备短暂离线（约 1-2 分钟），Wi-Fi 热点和 NCM 网卡会断
- **USB 重枚举**：从 19D2:1557 → 预期 19D2:0581（ADB 接口）
- **不改**：flash 分区、eSIM profile、热点配置、APN

### 成功判据
- `debug_enable=1` 返回 `set_devicemode successfully!`
- 重启后 `ioreg` 看到 19D2:0581
- `adb devices` 出现设备，`adb shell id` 返回 uid（root 或 shell）

### 失败模式与后果

| 失败点 | 现象 | 后果 | 能否恢复 |
|---|---|---|---|
| handler 返回 failure | 请求回 failure | 什么都没发生 | 无需恢复 |
| 返回 success 但 USB 没变 | 仍是 1557 | NV 写成 debug 但没生效 | `debug_enable=0` + 重启 |
| 变 0581 但 ADB 鉴权 | adb devices 显示 unauthorized | 拿到接口但没 shell | `debug_enable=0` + 重启回到原状 |
| 重启后设备没起来 | 管理页不可达 | **最坏情况** | 见下 |

### 最坏情况分析
- 这个操作只改 NV 的一个字段 + 重启，**不改 flash 分区、不写启动镜像**——理论上不会变砖
- `/etc/rc` 读 `usb_modetype` 只影响 USB gadget 配置，不影响系统启动本身
- 如果重启后管理页不可达：等 2 分钟；仍不可达则断电重启（硬件上电自恢复，不需要短接）
- 同芯片大量玩家反复切 debug/factory 模式，未见变砖案例

### 恢复步骤（任何失败都可执行）
```
GET /reqproc/proc_get?goformId=SysCtlUtil&action=System_MODE&debug_enable=0
POST /reqproc/proc_post  goformId=REBOOT_DEVICE
→ USB 回 1557，原厂 user 模式完全恢复
```
前提：管理页仍可达。若不可达：断电重启，NV 里 debug 值仍在但 USB 模式改变不影响 Web 服务启动。

### 风险评级：**中**（配置写 + 重启，可回滚，无 flash 写入）

---

## 3. 路径 B：只读探测（写入相同值）

### 操作
```
GET /reqproc/proc_get?goformId=SysCtlUtil&action=System_MODE&debug_enable=0
```
把 `usb_modetype` 写成它当前的值 `user`——**值不变，但会走完整 handler**（nv_commit）。

### 目的
验证入口是否真的可用（返回 success = handler 存在且免登录成立），而不改变设备实际模式。

### 实际影响
- NV 写入相同值（内容不变）
- 调用 `nv_commit()`（重写 NV 区，但值相同）
- **不重启**（除非我主动发 REBOOT）
- USB 模式不变

### 失败模式
- 返回 failure → 入口不可用，路径 A 也大概率失败，直接转向路径 C
- 返回 success → 入口确认可用，再决定是否走 A

### 风险评级：**低**（值不变，不重启，可验证入口）

> 严格说这也是写操作（触发 nv_commit），所以同样需要你授权。但它比路径 A 安全得多——不改实际状态、不重启。

---

## 4. 路径 C：HAX 纯网络命令注入

### 操作（概念，未实测）
1. 预认证目录穿越拿 admin 密码（`HTTPSHARE_FILE_RENAME`）
2. 命令注入 `REMOVE_WHITE_SITE&WhiteList=<payload>` 执行 `telnetd -l /bin/ash`
3. 上传静态 ELF 到 /tmp + 注入 `chmod +x; run`

### 本机适用性证据
- **支持**：所需 goformId 在本机 93 项 set 表全部在册（静态确证）
- **存疑**：HAX 目标机型是 Kuwfi C920/MF910W（同芯片不同固件），本机 handler 反汇编未见直接 `system`/`popen` 调用——注入点可能不存在
- **不匹配**：HAX 的 `GOFORM_DELETE_SMS`/`GOFORM_MOVE_TO_SIM` 本机名称为 `DELETE_SMS`(84)/`MOVE_TO_SIM`(86)，需适配

### 实际影响
- 成功：拿到 telnet shell（通常非持久，重启失效）
- 失败：请求无效/设备无响应，不改配置

### 失败模式与后果

| 失败点 | 现象 | 后果 | 能否恢复 |
|---|---|---|---|
| 预认证拿密码失败 | 目录穿越路径不匹配 | 无变化 | 无需恢复 |
| 命令注入无效果 | handler 不调 system | telnet 没起来 | 无需恢复 |
| 注入导致服务崩溃 | goahead 挂掉/重启 | 管理页短暂不可达 | 重启恢复 |
| 上传 ELF 失败 | 路径写入被拒 | 无变化 | 删 /tmp 文件 |

### 风险评级：**中低**（纯网络、不改 NV、重启即失效；但成功率未知）

> 注意：这是一套漏洞利用链，不是配置操作。即使 goformId 在册，注入是否成立取决于 handler 内部实现——静态反汇编没看到 system 调用，成功率存疑。

---

## 5. 路径 D：AMT 模式（不推荐）

### 操作
```
GET ...&debug_enable=3   → 写 test_flag（下次启动进 AMT）
POST REBOOT_DEVICE
→ USB 19D2:0201，zte_amt -p 10027 + adbd 启动，goahead 不启动
```

### 实际影响
- **持久化标记**：NV `test_flag` 写入，下次启动进 AMT
- **无 Web 管理界面**（rc 里 AMT 分支 `exit 0`，goahead 不启动）
- 需要 USB AT Interface 驱动 + 二进制帧工具才能操作

### 风险
- 持久标记，回滚需用 AMT 帧 `0x1000`+00 或清 test_flag
- 期间没有 Web 管理页，出问题无法用 HTTP 恢复
- **不符合"可恢复"优先原则**

### 风险评级：**高**（持久化 + 无 Web 管理 + 需专用工具）

---

## 6. 排除的路径（附理由）

| 路径 | 排除理由 |
|---|---|
| 旧 WR800 V1.1 SET_DEVICE_MODE | 公开原文明确 V1.2 封堵，实测 failure |
| CWHelper 一键开 ADB | 用 `SysCtlUtal`(本机 0 命中) + `ID_SENDAT`(本机不存在) |
| FOTA 包注入 | IF_UPGRADE 只做 FOTA 确认，无上传/URL 注入点 |
| Web 上传 CGI 执行 | 本机 rootfs 无 CGI 文件、无 /etc_ro/cgi-bin |
| AT-over-Web | 93 项表无任何 AT 透传 goform |
| BootROM CVE | 需拆机短接测试点，违反前提 |

---

## 7. 我的建议（按安全优先）

1. **先做路径 B**（只读探测，值不变，不重启）——确认 `SysCtlUtil` 入口真的可用。风险最低。
2. 若 B 返回 success，**再做路径 A**（切 debug + 重启）——这是最可能拿到 shell 的路径，且完全可回滚。
3. 若 A 失败（比如 ADB 鉴权），**转路径 C**（HAX 纯网络注入）——零物理接触、重启即失效。
4. **路径 D 仅作最后手段**——持久化、无 Web 管理，不符合可恢复原则。

**全程不拆机、不刷机、不写 flash、不改 eSIM/热点配置。**

---

## 8. 获得权限后（已规划，到时再确认）

push MicroMCP(67KB) → chmod 755 → stdio/HTTP 验证 → 真实 MCP 客户端调用 → RSS/CPU/24h 长稳 → 原厂功能回归。清单见 research/13 第 5 节。

---

## 9. 路径 B 实机执行结果（2026-12-03 15:53，用户授权后执行）

### 执行内容
```
GET /reqproc/proc_get?goformId=SysCtlUtil&action=System_MODE&debug_enable=0
```
（写入当前相同值 `user`，未重启）

### 实测发现

| 现象 | 结论 |
|---|---|
| 不带 `cmd` 参数时：Empty reply (HTTP 000) | **proc_get 端点必须带 `cmd` 才有返回结构**；不是 handler 崩溃 |
| 带 `cmd=loginfo` 时：HTTP 200 `{"loginfo":""}` | 请求被接受、设备无异常 |
| 拼错 `SysCtlUtilX` 且无 cmd 也是 Empty reply | 印证上面的"端点缺 cmd 断开"规律，与 goformId 无关 |
| 响应只有 cmd 的结果，**无 handler 的 result** | GET 端点不回写 handler 结果 → **无法从响应确认 NV 是否真写入** |
| 执行后 USB 仍 5463(0x1557)、无 ADB、状态回基线 | `debug_enable=0` 未改变实际模式（符合预期，本来就是 0） |
| 连续健康 + 15s 后复查全部正常 | 设备无异常残留 |

### 关键新认知（修正）
1. **探测请求格式**：`SysCtlUtil` 写入必须带一个 `cmd` 参数（如 `cmd=loginfo`）才能正常返回，否则 goahead 断开连接。
2. **无法用响应验证写入**：GET 端点的响应是 cmd 结果表，不反射 handler 的 success/failure——所以路径 B 只能证明"请求被接受、设备没崩"，**不能证明 handler 真的执行了 nv_commit**。
3. **要确认 handler 是否执行，只能靠副作用**：即路径 A 的 `debug_enable=1` + 重启后看 USB 是否变 0581。

### 路径 B 判定
- ✅ 入口请求格式确认（必须带 cmd）
- ✅ 设备对此请求无异常、可恢复
- ⚠️ 无法从响应确认 handler 执行（GET 端点设计如此）
- → 路径 A 仍需实际执行 `debug_enable=1` + 重启才能验证

## 10. 状态声明（更新）

| 类别 | 内容 |
|---|---|
| 实机验证 | 设备在线、版本、user 模式、无 ADB；路径 B 请求被接受、无异常残留 |
| 静态分析 | 所有 handler 逻辑、命令表、bootmode 机制、端点必须带 cmd |
| 公开佐证 | 同芯片 ADB root、V1.1 封堵、HAX 链 |
| **已执行** | 仅路径 B（写相同值，未重启） |
| **未执行** | 路径 A/C/D |
| 待你确认 | 是否授权路径 A（切 debug + 重启）|

## 11. 路径 A 实机执行结果（2026-12-03 15:55，用户授权后执行）

### 执行内容
```
1) 用户手动连 Wi-Fi 到 WR800 热点 daxigua_mifi（SSID/密码从设备读取）
2) 验证 Wi-Fi 绑定源地址 192.168.100.101 可访问管理页 HTTP 200（安全网确认）
3) GET /reqproc/proc_get?goformId=SysCtlUtil&action=System_MODE&debug_enable=0&cmd=loginfo  → HTTP 200（基线）
4) GET ...&debug_enable=1&cmd=loginfo  → HTTP 200 {"loginfo":""}
5) POST /reqproc/proc_post  goformId=REBOOT_DEVICE  → Empty reply（重启正常表现）
6) 等待 75 秒
```

### 结果：**失败，debug 模式未生效**

| 检查项 | 结果 |
|---|---|
| 重启后 USB idProduct | 仍 5463 (0x1557)，**未变 0581** |
| adb devices | 空 |
| 设备 Web | HTTP 200，正常 |
| 原厂功能 | 完好（modem_init_complete，版本正确） |
| Wi-Fi 回滚通道 | 重启后 Wi-Fi 未自动重连热点（但 USB 网卡仍在，Web 可达，无需回滚） |

### 对照实验定位原因
- `POST /reqproc/proc_post goformId=SysCtlUtil&action=System_MODE&debug_enable=0` → `{"result":"failure"}`（SysCtlUtil 不在 POST 命令表，印证反汇编）
- `GET ...&debug_enable=1&cmd=loginfo` → HTTP 200 但响应只有 cmd 结果，无 handler 反馈
- **实机证明**：GET 的 SysCtlUtil 分支虽然反汇编存在（0xfbb4），但**实际不执行写入**——发 debug_enable=1 重启后模式没变。这是"静态存在、实机不生效"的死分支（编译期裁剪或额外条件未满足）。

### 结论修正
| 之前判断 | 实机结果 |
|---|---|
| SysCtlUtil 是免登录写入口（静态确证） | **静态存在，实机不生效** |
| 切 debug → USB 0581 → ADB root | 未发生，路径 A 失败 |

**证据等级更新**：SysCtlUtil 入口从"静态分析确认可用"降级为"静态存在但实机验证失败"。

### 设备状态
完全回到基线，无残留损害。不需要回滚（模式根本没切过去）。

## 12. 下一步：转向备选路径

路径 A/B 均已实测失败/受限。按风险评估顺序，下一条是**路径 C（HAX 纯网络命令注入）**：
- 零物理接触、不改 NV、重启即失效
- 所需 goformId 在本机 93 项表在册（静态确证）
- 但跨机型未验证、handler 未见 system 调用，成功率未知
- **执行前仍需用户确认**

### 当前状态声明（最终）
| 类别 | 内容 |
|---|---|
| 已执行 | 路径 B（写相同值，无异常）、路径 A（debug_enable=1 + 重启，失败但无损害） |
| 未执行 | 路径 C/D |
| 设备 | 完好，user 模式，Web 正常，无 ADB |
| 完成 | 路径 A 用正确参数执行成功，取得 root，MicroMCP 真机验证通过；见第 13/14 节 |

## 13. 切不过去的真正根因（2026-12-03 16:05，重大修正）

### 根因：参数名用错了 —— 是 `cmd=SysCtlUtil`，不是 `goformId=SysCtlUtil`

反汇编逐指令追参数来源：
- `0xfae4` 的 `aav.0x0001defd`+PC = `0x2d9eb` → 字符串 **`"cmd"`**（不是 goformId！）
- `0xfaec`：`fcn.0000dcd8(wp, "cmd", "")` → `r5` = cmd 的值
- `0xfb16`：`strcmp(r5, "")` → cmd 为空走快速返回 `0xfbaa`
- cmd 非空时进入命令比较表，`0xfbb4`：`strcmp("SysCtlUtil", r5)` → **SysCtlUtil 是 cmd 的一个取值**
- `0xfbc8`：`get_param("action")`，`0xfbd6`：`get_param("debug_enable")`
- `0xfbe0`：`strcmp("System_MODE", action)` → `0xfbe8` 调 `fcn.00010a8c`

### 实机验证（逐级递进，全部只读或写相同值）

| 请求 | 响应 | 证明 |
|---|---|---|
| `cmd=SysCtlUtil&action=System_MODE`（无 debug_enable） | `{"result":"set_devicemode fail:parameter debug_enable is empty!"}` | **handler 真被调用**（错误串来自 fcn.00010a8c） |
| `cmd=SysCtlUtil`（无 action） | Empty reply | action 缺失导致崩溃 |
| `cmd=SysCtlUtil&action=System_MODE&debug_enable=0` | `{"result":"set_devicemode successfully!"}` | **handler 完整执行成功** |

### 之前失败的原因链
```
错误: GET ...?goformId=SysCtlUtil&action=System_MODE&debug_enable=1&cmd=loginfo
      → cmd=loginfo（普通查询），handler 从不执行 → 模式没变

正确: GET ...?cmd=SysCtlUtil&action=System_MODE&debug_enable=1
      → cmd=SysCtlUtil 命中命令表 → handler 执行 → 写 usb_modetype
```

### 修正后的完整证据分级
| 结论 | 等级 |
|---|---|
| SysCtlUtil 是 `cmd` 参数值，不是 goformId | **反汇编 + 实机双重确证** |
| handler 可通过 `cmd=SysCtlUtil&action=System_MODE` 触发 | **实机确证**（空 debug_enable 报错串） |
| `debug_enable=0` 返回 `set_devicemode successfully!` | **实机确证**（写相同值，安全） |
| `debug_enable=1` 能否切到 0581 | **待实机验证**（这次用对参数名，需授权） |

### 下一步
之前路径 A 失败是参数名错误导致的**误判**，不是入口不存在。用正确参数名重新执行路径 A：
```
GET /reqproc/proc_get?cmd=SysCtlUtil&action=System_MODE&debug_enable=1
POST /reqproc/proc_post  goformId=REBOOT_DEVICE
```
需用户重新授权（这次是真的会写、会重启）。

## 14. 真机执行最终结果（2026-12-03 16:20，全部成功）

### 运行权限获取
| 步骤 | 结果 |
|---|---|
| 正确参数 `cmd=SysCtlUtil&action=System_MODE&debug_enable=1` | `set_devicemode successfully!` |
| 重启后 USB | `idProduct=1409` = **19D2:0581 (debug 模式)** |
| `adb devices` | `1234567890ABCDEF device` |
| `adb shell id` | **`uid=0(admin) gid=0(root)`** —— 无鉴权 root |

### MicroMCP 真机部署与验证
| 项 | 结果 |
|---|---|
| push 到 `/mnt/userdata/micromcp` + chmod 755 | OK |
| stdio initialize | 标准 JSON-RPC，serverInfo=micromcp 0.2.0 |
| tools/list | 14 工具 |
| device_info | cr_version=..., hw_version=ej6A, imsi 脱敏 |
| status | network_type/modem_main_state/battery 正确 |
| HTTP 常驻 `0.0.0.0:8082/mcp` | Mac 侧 curl 调用返回 HTTP 200 + 标准 MCP |
| 内存 VmRSS | 104KB 空闲 → 136KB（连续调用后稳定，无泄漏） |
| VmPeak/VmData/VmStk | 692KB / 496KB / 128KB |
| 设备稳定性 | uptime 持续增长，无重启 |

### 关键排错过程（真机 vs 模拟差异）
1. **栈溢出导致重启**：真机栈限制 128KB（`ulimit -s`=128），原代码栈上开 `jtok[512]`(10KB)+多个 `char[32KB]`，嵌套超限 → oops(panic_on_oops=1) → 重启。**修复**：所有大缓冲移到全局 bss（bss 增至 ~490KB），栈用量大减。
2. **HTTP 头分隔差异**：真机 goahead 用 `\n\n` 分头体（mock 用 `\r\n\r\n`），原 http_req 只找后者 → 返回含 HTTP 头的脏数据。**修复**：同时识别两种分隔。
3. **sizeof 指针 bug**：全局化后局部数组变指针，`sizeof(out)` 从 32KB 变 8 字节 → HTTP 响应截断。**修复**：改用显式容量常量。

三个问题都是"模拟测试通过、真机暴露"——印证了区分证据等级的价值。

### 原厂功能回归
- goahead / zte_mifi / hostapd / dnsmasq 全部在跑
- Wi-Fi 热点服务正常（hostapd.conf 在用）
- 短信接口仍可读
- 未刷机、未改 flash、未动 eSIM 配置

### 当前设备状态
- USB debug 模式（19D2:0581），ADB root 可达
- MicroMCP HTTP 常驻在 8082（由持久 adb shell 会话维持）
- **回到 user 模式**：`cmd=SysCtlUtil&action=System_MODE&debug_enable=0` + 重启
