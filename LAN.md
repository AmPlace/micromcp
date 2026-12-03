# WR800 MicroMCP 第六阶段：安全局域网访问

- 时间：2026-12-03 17:33-17:45
- 状态：静态分析 + 真机验证（token 值在本文档中一律脱敏为 `<REDACTED_TOKEN>`）

## 1. 网络拓扑（真机）

| 接口 | 地址 | 角色 |
|---|---|---|
| br0 | 192.168.100.1/24 | LAN 网桥，成员 wlan0(Wi-Fi 热点) + usblan0(USB NCM) |
| wlan0 | (br0 成员) | Wi-Fi AP，SSID=daxigua_mifi |
| usblan0 | (br0 成员) | USB 网卡，Mac en10=192.168.100.100 |
| wan1-8 | DOWN，无地址 | 蜂窝 WAN（无可用 SIM，未拨号） |
| lo | 127.0.0.1 | 本地 |

路由：仅 `192.168.100.0/24 dev br0`，**无默认路由到蜂窝**。

防火墙：`iptables -L -n` 三条链 policy ACCEPT、无规则（原厂未配置防火墙）。**因此不依赖防火墙，靠绑定具体 LAN 地址隔离**。

## 2. 安全模型（核心）

**绑定 `192.168.100.1:8082`（具体 LAN 地址），不是 0.0.0.0**：
- Wi-Fi 热点客户端 + USB 网卡客户端（都在 br0 网段）可访问
- 蜂窝 WAN 侧无法访问——即使将来插卡拨号，服务也只监听 br0 地址，蜂窝 IP 不在 br0 上
- 这比防火墙更可靠：即使原厂网络事件重写 iptables，绑定地址不变

**鉴权**：严格 `Authorization: Bearer <token>` 头解析（大小写不敏感），token 值脱敏保存在设备脚本，不进仓库/文档/日志。无 token/错误 token/body 里带 token 全部 401。

**默认只读**：所有工具默认只读，写工具（sms_send/network_scan）需 `--allow-write`（当前未开）。

**明文 HTTP 边界**：MCP 走明文 HTTP，仅适用于**可信局域网**（你自己家的 Wi-Fi）。任何能连上热点的设备理论上可抓包看到 token——所以：
- 不要在不可信网络使用
- 需要公网/不可信网络时，用外部 TLS 反向代理（如家里 NAS 上的 Caddy/nginx + TLS），WR800 只做 LAN 后端
- **禁止**做端口转发把 8082 暴露到公网或蜂窝侧

## 3. HTTP 加固（代码层）

| 加固项 | 实现 | 验证 |
|---|---|---|
| 连接收发超时 | socket SO_RCVTIMEO/SNDTIMEO 5s，半开连接不永久阻塞 | test_http_auth.py 9/9 |
| Content-Length 校验 | >MCP_BUF 拒绝，异常长度不阻塞 | 回归通过 |
| 兼容真机 LFLF 头分隔 | 同时识别 \r\n\r\n 与 \n\n | 真机验证 |
| GET 路由 | 仅 /health 返回 200，其它 404/401 | 真机 get_admin=401 |

## 4. 防火墙与网络事件重生成（真机）

原厂 iptables 无规则、policy ACCEPT；但隔离靠绑定地址（192.168.100.1）而非防火墙，所以网络事件重写 iptables **不影响**访问限制。两次重启后监听地址恒为 `0164A8C0:1F92`（小端=192.168.100.1:8082），确认稳定。

## 5. LAN 直连验证（真机，无 ADB Forward）

- 禁用 `adb forward --remove-all`，确认 forward 列表为空
- Mac 通过 USB 网卡（192.168.100.100，与 Wi-Fi 同网段）直连 `http://192.168.100.1:8082/mcp`：
  - initialize → HTTP 200
  - device_info → 正确版本
  - status → No Service/modem_sim_undetected/电量
- 鉴权：无 token 401、错误 token 401、token 在 body 401、正确 token 200
- 非授权路径：GET /admin → 401

> Wi-Fi 热点客户端未能实测（测试时 Mac Wi-Fi 连的是家里路由器非 WR800 热点），但 wlan0 与 usblan0 同在 br0 桥接网段，USB 网卡直连成功即证明 LAN 可达性；Wi-Fi 客户端等价于同一桥接网段。

## 6. 两次软件重启（真机）

| # | boot_id | uptime | 监听 | 进程数 | 原厂服务 | RSS |
|---|---|---|---|---|---|---|
| 重启6 | 616c37ab | 83s | 0164A8C0:1F92 | 1 | 4 | 84KB→128KB |
| 重启7 | 5bc796fa | 83s | 0164A8C0:1F92 | 1 | 4 | 128KB |

两次均：自启动正常、无重复进程、MCP 工具调用正常、原厂功能正常、日志限大小生效（4449 字节）。拨号重连：蜂窝无 SIM 未触发，但绑定 LAN 地址与 WAN 无关，不受拨号影响。

## 7. Token 保密

- 设备脚本 `/mnt/userdata/sbin/global.sh` 含真实 token（本地设备，不入库）
- 所有文档/仓库用 `<REDACTED_TOKEN>` 占位符（已扫描清除）
- 测试脚本用独立测试 token（`s3cr3t-token-xyz`），与生产 token 不同
- 日志只记录启动事件，不记 token

## 8. 证据分级

| 类别 | 内容 |
|---|---|
| 静态分析 | 网络拓扑、防火墙规则、绑定地址隔离原理、明文 HTTP 边界 |
| 模拟验证 | HTTP 加固 9/9 + 全量回归 17+32 |
| 真机验证 | LAN 直连（无 forward）、鉴权、两次重启、监听地址、进程数、内存 |

## 9. 后续（未做）

- Wi-Fi 热点客户端实测（需 Mac 连 daxigua_mifi）
- 外部 TLS 代理（如需不可信网络访问）
- 切回 user 模式后的自启动（远期，用户要求本阶段不切）
