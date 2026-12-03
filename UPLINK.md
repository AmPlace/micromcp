# WR800 第七阶段：双上行网络管理器开发

- 时间：2026-12-03 18:22-18:45
- 状态：静态分析 + 离线回归 + 真机验证（蜂窝回退无 SIM，标记待验证）

## 1. 架构（按要求分层）

```
global.sh          → 幂等启动 uplink-manager（--foreground + trap HUP），不阻塞原厂网络事件
uplink-manager     → 常驻守护：状态机/模式/STA连接(调wpa_mini)/NAT路由DNS/探测/控制接口
  └─ TCP 127.0.0.1:18629 控制接口（不用 Unix DGRAM：本机内核 sendto 回复异常，改用 TCP）
MicroMCP           → 7 个通用网络工具，通过 uplink-ctl 调用 manager
wpa_mini           → 复用 STA 引擎，one-shot 模式，不开无鉴权 WebUI
```

为何 TCP 而非 Unix socket：真机/ harness 环境实测 Unix DGRAM 的 server→client `sendto` 失败（`sendto=-1`），client recv 超时；改用 TCP loopback 后稳定。**这是环境适配，不是能力缺失**。

## 2. Uplink Manager 功能（C，单进程，固定缓冲）

| 功能 | 实现 |
|---|---|
| 三模式 | cellular-only(默认，保持原厂) / wifi-only / auto |
| 模式持久化 | `/mnt/userdata/uplink/mode` |
| Wi-Fi profiles | `profiles.conf`（ssid/psk/autoconnect，600 权限，psk 明文存本地但不回显/不入库） |
| STA 连接 | 调 `wpa_mini -i wlan0-vxd -s SSID -p PSK -N`（-N 含 NAT 共享） |
| 状态机 | 每 5s：未连接→选 autoconnect profile 连接(冷却 30s)；已连→装 NAT；探测失败计数 |
| 探测 | 指定 wlan0-vxd 出口 ping 网关+公网，连续 3 次失败标记（auto 回退触发点） |
| NAT 隔离 | 只删自身精确规则（带 UM-WR800 comment），清空转发/默认路由，不动原厂规则 |
| 控制命令 | STATUS/CAPS/SCAN/WIFI_STATUS/PROFILES/MODE_GET/MODE_SET/PROFILE_ADD/PROFILE_DEL/RESTORE |
| 可靠性 | 防重复启动、有限重试、退避冷却、日志限 64KB、凭据脱敏 |

## 3. MicroMCP 7 个通用网络工具

| 工具 | 能力状态 | 只读 | 说明 |
|---|---|---|---|
| uplink_status | unverified | ✓ | 模式/STA/IP/NAT/探测状态 |
| uplink_capabilities | unverified | ✓ | 三模式/能力清单（auto_fallback 标 unverified-no-sim） |
| wifi_scan | unverified | ✓ | 最近扫描缓存 |
| wifi_status | unverified | ✓ | wlan0-vxd 状态 |
| wifi_profiles | unverified | ✓ | 保存网络（psk 脱敏为 psk_set） |
| uplink_mode_get | unverified | ✓ | 当前模式 |
| uplink_mode_set | unverified | ✗ | 需 --allow-write（真机验证被正确拒绝） |

设备特定实现全在 wr800_backend.c（通过 uplink-ctl 调用 manager），协议层零改动。

## 4. 测试

| 测试 | 结果 |
|---|---|
| 离线控制协议回归（test_uplink.py） | 16/16（默认模式/切换/profiles/凭据脱敏/恢复/未知命令） |
| MicroMCP 全量回归 | 17+32+9（原 58 项，工具数 14→21 已更新断言） |
| 交叉编译 | manager 56KB + ctl 42KB，ARM 静态 |
| 真机自启动（重启11） | micromcp=1、uplink=1、原厂=4、uplink 状态正确 |
| 配置持久化 | 重启后 mode/profiles 保留，600 权限，psk 脱敏 |
| 状态机自动连接 | mode=wifi-only+profile → 8 次采样全 connected=1、IP 192.168.1.170、nat=1、fail=0 |
| NAT 安装/清理 | wifi-only：forward=1+MASQ+默认路由；cellular-only：全清零（masq=0 验证） |
| 错误密码 | 连接失败但系统稳定（uplink=1/micromcp=1/原厂=4），有限重试无刷屏 |
| MCP 写授权 | mode_set 无 --allow-write → 正确拒绝 |
| 恢复原厂 | RESTORE → cellular-only、profiles 清空、NAT 清零 |

## 5. 修复的 bug（真机暴露）

1. Unix DGRAM sendto 回复失败 → 改 TCP loopback 控制接口
2. MODE_SET/PROFILE_ADD 分隔符（tab vs 空格）→ 兼容两者
3. cmd_status 的 ssid 多余引号 → 重写
4. NAT 清理不彻底（masq 残留）→ 显式精确删规则
5. status 残留 ssid/ip → restore 时清 /tmp/wpa_mini.status + 状态清零

## 6. 待真机验证（无 SIM，明确标记）

- **蜂窝自动回退**：Auto 模式 Wi-Fi 断网 → 蜂窝接管。当前无可用 SIM（wan1-8 DOWN），**无法实测**，仅静态设计 + 重启清零验证恢复路径。
- **混合短信场景**：Wi-Fi 上网 + SIM 注册收短信。同样需插有效 SIM，**未实测**。
- `auto_fallback` 能力状态标为 `unverified-no-sim`，不冒充实测。

## 7. 卸载方法

```
adb shell '/mnt/userdata/uplink/uplink-ctl RESTORE'          # 恢复原厂蜂窝模式+清NAT
adb shell 'kill $(ps | grep "[u]plink-manager" | awk "{print \$1}")'  # 停 manager
# 从 global.sh 删除 Uplink Manager autostart 块
adb shell 'rm -rf /mnt/userdata/uplink'                       # 删程序+配置+凭据
# MicroMCP 的 7 个网络工具会报 "uplink manager unavailable"（不影响其它 14 工具）
```

## 8. 证据分级

| 类别 | 内容 |
|---|---|
| 静态分析 | 架构/状态机/NAT隔离/三模式设计、Unix DGRAM 环境限制 |
| 离线验证 | 16/16 控制协议、58 项 MCP 回归、交叉编译 |
| 真机验证 | 自启动、自动连接、NAT 安装/清理、错误密码、配置持久化、写授权、恢复原厂 |
| 待验证(无SIM) | 蜂窝自动回退、混合短信（明确不冒充实测） |
