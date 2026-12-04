# 阶段十二：MCP 2026-07-28 协议升级、黑盒修复与可观测性

- 时间：2026-12-04
- 基线：wr800-mcp 78c810f（阶段十一）；审查基线 micromcp 5a6d1fe
- 依据：官方 SDK mcp 2.3.0 + 规范 2026-07-28；独立黑盒报告 out/acceptance/

## 1. MCP 2026-07-28 协议升级（实质性，非改版本号）

2026-07-28 是破坏性重构（证据：SDK mcp_types/_v2026_07_28、SPEC/changelog）：

| 项 | 旧版(≤2025-11-25) | 本实现(2026-07-28) |
|---|---|---|
| 会话 | initialize 握手 + Mcp-Session-Id | **无握手/无会话**，每请求自带 `_meta` |
| 版本协商 | initialize.params.protocolVersion | 每请求 `_meta["io.modelcontextprotocol/protocolVersion"]` |
| 发现 | 无 | `server/discover`（MUST），返回 supportedVersions/capabilities/ttlMs/cacheScope |
| 结果多态 | 无 resultType | 所有 result 必带 `resultType:"complete"` |
| 缓存 | 无 | discover/tools-list 必带 ttlMs/cacheScope |
| HTTP | GET流 + POST + resume | **仅 POST**；GET/DELETE→405；无 session/resume |
| 错误码 | 标准 + -32002 | 新增 -32020 HeaderMismatch/-32021/-32022；-32002 改 -32602 |
| 工具输出 | content | content + **structuredContent**（可为任意JSON）+ resultType |
| 能力 | InitializeResult.capabilities | DiscoverResult.capabilities（新增 extensions） |

实现（mcp_core.c/h）：
- `server/discover`：supportedVersions=["2026-07-28"]、capabilities、resultType、ttlMs(30000)、cacheScope(private)、_meta.serverInfo
- `tools/list`：23 工具，每项 name/title/description/inputSchema/outputSchema/annotations + resultType/缓存
- `tools/call`：resultType + content[text] + structuredContent(对象) + isError；工具错误走 isError，工具不存在走 -32601
- 版本校验：缺/错 `_meta.protocolVersion` → -32022 + {supported,requested}；HTTP 400；未知方法 404
- **彻底移除** initialize/ping/resources/prompts 旧实现
- Bearer token + br0 网卡隔离 + 默认只读 + 写授权保留

## 2. 独立黑盒问题追踪表（逐项复现→修复→验证）

| 问题 | 复现证据 | 修复 | 验证 |
|---|---|---|---|
| wifi_status 畸形 JSON（`"ssid":"\""`） | out/acceptance/call_wifi_status.json | t_wifi_status 用 tolerant_str 容错；mcp_appj 补 null 结尾根治缓冲残留 | 真机 health/wifi_status JSON 合法，43/43 SDK |
| mcp_appj 缺 null 结尾（间歇双引号） | 真机 health 间歇 `6.67""` | mcp_appj 结尾写 `b[*len]=0` | 连续3次 SDK 43/43 稳定 |
| fields 参数解析（无参返回 `{"all":""}`） | call_wr800_signal_detail_noarg/traffic_noarg | SCH_FIELDS 改为 string 逗号分隔；handler 无参返回全部 | test 验证无参全字段 |
| IMEI/IMSI/ICCID 泄漏 | device_info 全号 865025070654950/460017... | mask_imei(前6后2)、keep_prefix(前6)、身份字段脱敏 | 测试断言无15位连续数字、无原始字段 |
| uplink_mode_set 缺参数定义 | 空 schema | SCH_MODE_SET + mode enum + required | tools/list schema 完整 |
| 主动扫描 vs 只读缓存权限 | — | wifi_scan_results 只读缓存；主动扫描归写工具 | 描述与权限一致 |
| description/schema 机械空 | tools_list.json 全 `[verified] WR800 xxx` | 23 工具真实中文描述 + inputSchema + outputSchema | SDK list_tools 校验通过 |
| 过时 verified/unverified | unverified-no-sim | 阶段十一已插卡实测，auto_fallback=verified | 能力标记更新 |
| status/network 冗余 | 两者字段重叠 | 保留兼容，描述明确分工（status=精简摘要，network=完整原厂） | 两工具均保留 |
| health outputSchema 类型不符 | SDK 严格校验 `2 is not string` | sim_slot 等数字/布尔字段 type 用数组兼容 number|string|bool | SDK health 43/43 |

## 3. 可观测性：聚合工具 wr800_health

一个工具聚合（不新增常驻进程、不高频轮询、按需采集）：
- 系统：cpu_usage/mem_total_kb/mem_free_kb/uptime_s/load_avg（/proc）
- 进程：micromcp/uplink-manager/hostapd/udhcpd 状态（running/stopped/zombie）
- 热点：ap_ssid/ap_channel/ap_clients_associated（/proc/net/arp wlan0）/dhcp_leases_count（租约文件）
- SIM/蜂窝：sim_slot/nv选卡策略/sim_detected/operator/network_type/rsrp（原厂 API + nv）
- 网络：configured_mode/actual_uplink/default_gw/dns/subnet_conflict（uplink + 原厂）
- 电源：battery_percent/charging（有数据源才填）
- 取不到的字段明确输出字符串 "unavailable"，不虚构、不零值冒充

## 4. 测试与真机验收

- 全量回归 239 项：test_micromcp 22 + client_compat 64 + http_auth 11 + memory_safety 9 + mcp_2026 43 + uplink 18 + bridge 23 + mcp 32 + mqtt 17
- 官方 SDK 2.3.0 黑盒：discover/list_tools/call_tool/structuredContent/严格 outputSchema 校验，真机 43/43（连续3次稳定）
- ASan/UBSan：P0 恶意输入无崩溃
- ARM 交叉编译部署：MD5 ceb2cc63，真机一致
- 重启自启动 + 阶段十一成果回归：桥 wlan0 在、原厂4服务、uplink 正常、sim_slot=2 联通 LTE

## 5. 资源对比

| 项 | 修复前(阶段十) | 修复后(阶段十二) |
|---|---|---|
| 二进制大小 | 68252 B | 96408 B（+描述/schema/health/脱敏） |
| MCP RSS | 92 KB | 264 KB（+6个health分组缓冲等，仍在22MB预算内） |
| uplink RSS | 112 KB | 108 KB |
| 系统 MemFree | ~3.4MB | ~3.9MB |

## 6. 最终工具清单（23）
14 原厂设备 + 6 uplink/wifi + wifi_scan_results + wr800_health + uplink_mode_set 等（详见 tools/list）。写工具：wr800_network_scan、wr800_sms_send_preview、wr800_sms_send、uplink_mode_set（均需 --allow-write）；wr800_sms_send 另需两段确认 token。

## 7. 证据分级
- 真机实测：协议升级、SDK 43/43、脱敏、health、资源、重启、阶段十一回归
- 离线回归：239 项全过
- 静态分析：协议规范/SDK 差异（子代理 spec-research 报告）
- 待验证：短信实际收发（无外部短信）、IMS（无接口）、VoLTE（不可行）——沿用阶段十一结论
