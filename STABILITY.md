# WR800 MicroMCP 第四阶段：独立运行与长期稳定

- 时间：2026-12-03 16:28-16:35
- 状态区分：静态分析 / 模拟验证 / 真机验证

## 1. 只读检查结果（真机）

| 项 | 值 | 来源 |
|---|---|---|
| BusyBox applets | 有 ps/kill/killall/top/sleep/groups；**无 setsid/nohup** | 真机 `/bin/busybox --list` |
| shell | `/bin/sh → busybox`，PATH=/sbin:/usr/sbin:/bin:/usr/bin | 真机 |
| 可写分区 | `/mnt/userdata` (mtdblock7, jffs2 rw)、`/tmp` (tmpfs)、`/dev` (tmpfs) | 真机 mount |
| 只读分区 | `/` (mtdblock5 ro)、`/mnt/imagefs` (ro)、`/mnt/nvrofs` (ro) | 真机 mount |
| inittab | `::sysinit:/etc/rc` + `::respawn:-/bin/login` | 真机 |

## 2. 两个 bug 修复（代码层，模拟验证）

| bug | 修复 | 回归 |
|---|---|---|
| GET /health Content-Length 声明 25，实际 body 22 | 动态计算 `strlen(hb)` | test_http_auth.py 8/8 |
| Token 用 `strstr(req, token)` 整段匹配 | 新增 `check_bearer()` 严格解析 `Authorization: Bearer` 头，大小写不敏感 | 同上（含 body/其他 header 带 token 均应 401） |

全量回归：test_micromcp 17/17 + client_compat 32/32 + http_auth 8/8 + Python bridge 23/23。

## 3. 安全配置（真机验证）

| 项 | 之前 | 修复后 |
|---|---|---|
| 8082 监听 | 0.0.0.0（全网暴露无鉴权） | **127.0.0.1**（仅设备本地） |
| token | 无 | `--token <REDACTED_TOKEN>` |
| 无 token 访问 | 200 | **401** |
| 带 token 访问 | — | **200** |
| 访问方式 | 直连设备 IP | **adb forward tcp:18082 tcp:8082**（不暴露局域网） |

## 4. 独立运行验证（真机）

设备无 setsid/nohup → 用 `trap '' HUP` + 子 shell 后台启动：

```
adb shell "trap '' HUP; ( micromcp --http --bind 127.0.0.1 --port 8082 --token T </dev/null >/dev/null 2>&1 & ); sleep 1"
```

| 验证项 | 结果 |
|---|---|
| adb shell 退出后进程存活 | ✅ PID 2236 仍在 |
| 进程 PPID | **1**（被 init 收养，真正脱离 shell） |
| adb forward 访问 | ✅ HTTP 200 |
| (待做) 断 USB 重连后存活 | 需用户配合物理拔插，保证电池供电 |

## 5. 短期稳定性（真机）

| 项 | 值 |
|---|---|
| 30 次 MCP 调用 | ok=30, fail=0（失败率 0%） |
| RSS | 104KB 空闲 → 136KB（调用后），长期稳定不涨 |
| CPU | 0.0%（空闲期） |
| VmPeak/VmStk | 692KB / 128KB |
| 设备 uptime | 持续增长（无重启） |
| 原厂服务 | goahead/zte_mifi/hostapd/dnsmasq/adbd 全在 |

## 6. 长期稳定性

采样脚本 `longterm.sh`：12 轮 × 60 秒，每轮 5 次 MCP 调用，记录 ok/fail、RSS、uptime、进程数、原厂服务数。日志：`derived/stability/longterm.log`。（运行中的结果待汇总）

## 7. 原厂自启动机制研究（只读，未实施）

| 机制 | 位置 | 可逆性 | 是否符合约束 |
|---|---|---|---|
| telnet 自启动钩子 | `/etc/rc`: `if [[ $bootflag == "1" ]]; then /sbin/start_telnetd.sh & fi`；脚本判 `nv telnetd_enable==y` → `telnetd -p 4719` | 改 NV 可回滚 | ❌ 需改 NV（用户禁止） |
| adbd 自启动 | `/etc/rc`: `if [[ $modetype != "user" ]]; then adbd & fi` | 切回 user 即停 | ✅ 当前 debug 模式已利用 |
| userdata 脚本钩子 | **未找到**：rc 无执行 `/mnt/userdata/*.sh` 的逻辑，goahead 无 autorun 字符串 | — | — |
| inittab 自定义 | 只有 sysinit:/etc/rc + respawn:/bin/login，无 userdata 项 | — | — |

**结论**：原厂没有"不改系统分区 + 不改 NV"的现成自启动钩子。当前 `trap '' HUP` 方案可脱离 adb 会话存活，但重启设备后需重新启动。要真正的开机自启，必须改 `/etc/rc` 或 NV（均被约束禁止）——本阶段**不实施**，仅记录。

## 8. 证据分级

| 类别 | 内容 |
|---|---|
| 静态分析 | 两个 bug 定位、自启动机制（rc/inittab）、分区布局 |
| 模拟验证 | 17+32+8 回归、两个 bug 修复验证 |
| 真机验证 | root 获取、独立运行（PPID=1）、安全配置、短期稳定性、内存/CPU |
| 待验证 | 断 USB 重连存活、长期 12 轮结果 |
