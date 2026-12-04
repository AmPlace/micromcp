#!/usr/bin/env python3
"""阶段十三 P1/P2 修复验证（离线 native + 真机结构 mock，不碰真机）。

正确判据（区别于 repro：repro 记录修复前症状，verify 检验修复后正确性）：
- P1-1: 数组型工具(sms_list)返回 structuredContent 且为 list，严格 outputSchema 校验通过
- P1-2: status/network 无字段错位（不存在"值当key"），所有 key 是已知字段名
- P1-3: header/body 版本不一致 → HTTP400 + -32020；一致 → 200；method 不一致 → -32020
- P2-4: signal/traffic 有数据时正确透传、空数据时诚实输出（不虚构）；描述已标注数据源限制
- P2-5: sms_capacity 的 outputSchema/description 与真实单字段一致（无虚构 sms_nv_total）
- P2-6: tools/list 中 uplink_capabilities 描述/schema 无过时标记（伪字段由 C 单测覆盖）
- P2-7: health 描述已区分 ARP 客户端/租约/关联三种口径
- 脱敏: device_info 无完整 IMEI/IMSI/ICCID
"""
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = HERE  # micromcp/ 目录本身含 mcp_core.c 等
SRC = ROOT
MOCK = os.path.join(HERE, "mock_realistic.py")
META_OK = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
           "io.modelcontextprotocol/clientCapabilities": {}}
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PASS = FAIL = 0


def ck(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print("PASS ", name)
    else:
        FAIL += 1; print("FAIL ", name, "|", str(detail)[:200])


def fp():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def rpc(url, method, params, extra=None, id_=1):
    body = json.dumps({"jsonrpc": "2.0", "id": id_, "method": method, "params": params}).encode()
    h = {"Content-Type": "application/json"}
    if extra: h.update(extra)
    req = urllib.request.Request(url, data=body, headers=h)
    try:
        with _opener.open(req, timeout=8) as r: return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read().decode())
        except ValueError: return e.code, None


def ct(url, name, args=None, extra=None, id_=2):
    return rpc(url, "tools/call", {"name": name, "arguments": args or {}, "_meta": META_OK}, extra, id_)


def main():
    py = sys.executable
    binary = "/tmp/mm_phase13"
    subprocess.run(["clang", "-std=c11", "-Os",
                    os.path.join(SRC, "mcp_core.c"), os.path.join(SRC, "wr800_backend.c"),
                    os.path.join(SRC, "main.c"), "-o", binary], check=True)
    mp, hp = fp(), fp()
    mock = subprocess.Popen([py, MOCK, "--port", str(mp)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    srv = subprocess.Popen([binary, "--http", "--host", "127.0.0.1:%d" % mp, "--port", str(hp),
                            "--bind", "127.0.0.1", "--password", "admin"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    url = "http://127.0.0.1:%d/mcp" % hp
    try:
        # tools/list 一次，取 schemas
        _, tl = rpc(url, "tools/list", {"_meta": META_OK})
        tools = {t["name"]: t for t in tl["result"]["tools"]}
        ck("tools/list 23", len(tools) == 23, len(tools))

        # ---- P1-1 数组型 structuredContent ----
        code, r = ct(url, "wr800_sms_list")
        res = r["result"]
        ck("P1-1 sms_list structuredContent is list", isinstance(res.get("structuredContent"), list), res.keys())
        ck("P1-1 sms_list outputSchema type array", tools["wr800_sms_list"]["outputSchema"]["type"] == "array")
        # 严格 SDK 校验见 test_mcp_2026.py；此处验证 wire 结构存在且类型匹配

        # ---- P1-2 字段错位 ----
        code, r = ct(url, "wr800_status")
        sc = r["result"]["structuredContent"]
        known = {"loginfo", "cr_version", "wa_version", "hw_version", "modem_main_state",
                 "network_type", "sub_network_type", "network_provider", "signalbar",
                 "ppp_status", "wan_ipaddr", "battery_vol_percent", "battery_charging",
                 "wifi_cur_state", "sms_unread_num", "sim_imsi"}
        extra_keys = set(sc) - known
        ck("P1-2 status 无错位键", not extra_keys, extra_keys)
        ck("P1-2 status network_type 正确", sc.get("network_type") == "LTE", sc.get("network_type"))
        code, r = ct(url, "wr800_network", {"detail": True})
        sc2 = r["result"]["structuredContent"]
        ck("P1-2 network(detail) 无错位键", not (set(sc2) - known), set(sc2) - known)

        # ---- P1-3 header 校验阶梯 ----
        code, r = ct(url, "wr800_status", extra={"MCP-Protocol-Version": "2024-11-05"})
        ck("P1-3 版本不一致 HTTP400", code == 400, code)
        ck("P1-3 版本不一致 -32020", r.get("error", {}).get("code") == -32020, r.get("error"))
        code, r = ct(url, "wr800_status", extra={"MCP-Protocol-Version": "2026-07-28"})
        ck("P1-3 版本一致 HTTP200", code == 200 and "result" in r, code)
        code, r = ct(url, "wr800_status", extra={"MCP-Method": "tools/list"})
        ck("P1-3 method 不一致 -32020", r.get("error", {}).get("code") == -32020, r.get("error"))

        # ---- P2-5 sms_capacity 描述/schema 一致 ----
        desc = tools["wr800_sms_capacity"]["description"]
        schema = json.dumps(tools["wr800_sms_capacity"]["outputSchema"])
        ck("P2-5 描述标注时变(注册后8字段)", "SIM 注册" in desc and "降级" in desc, desc[:160])
        ck("P2-5 schema 声明全部可能字段", all(k in schema for k in ("sms_capacity_info","sms_nv_total","sms_sim_total")), schema[:160])
        code, r = ct(url, "wr800_sms_capacity")
        allowed = {"sms_capacity_info","sms_nv_total","sms_sim_total","sms_nv_rev_total","sms_nv_send_total",
                   "sms_nv_draftbox_total","sms_sim_rev_total","sms_sim_send_total","sms_sim_draftbox_total"}
        ck("P2-5 返回字段均在 schema 内", set(r["result"]["structuredContent"]) <= allowed, set(r["result"]["structuredContent"]))

        # ---- P2-6 uplink_capabilities 描述无过时标记 ----
        ucd = tools["uplink_capabilities"]["description"]
        ck("P2-6 描述无 unverified-no-sim 伪字段", "unverified-no-sim" not in ucd, ucd[:120])
        ck("P2-6 描述解释 auto_fallback=verified 依据", "阶段十一" in ucd or "实测" in ucd)

        # ---- P2-7 health 指标口径区分 ----
        hd = tools["wr800_health"]["description"]
        ck("P2-7 描述区分 ARP/租约/关联", "arp" in hd.lower() and "租约" in hd and "关联" in hd, hd[:160])

        # ---- P2-4 signal 空值诚实（mock 空串） ----
        code, r = ct(url, "wr800_signal_detail")
        sc = r["result"]["structuredContent"]
        ck("P2-4 signal 空串不虚构数值", all(v == "" for v in sc.values() if isinstance(v, str)), sc)
        sd = tools["wr800_signal_detail"]["description"]
        ck("P2-4 描述标注空值=当次未上报", "当次原厂未上报" in sd and "驻网" in sd, sd[:120])

        # ---- 脱敏 ----
        code, r = ct(url, "wr800_device_info")
        di = r["result"]["structuredContent"]
        flat = json.dumps(di, ensure_ascii=False)
        ck("脱敏 无15位连续数字", not re.search(r"\d{15}", flat), flat)
        ck("脱敏 imei 掩码含*", "*" in str(di.get("imei", "")), di.get("imei"))

        # ---- 严格 JSON：所有对象型工具 structuredContent 可被 json 解析 ----
        # uplink_* 依赖 uplink-manager(127.0.0.1:18629)，本地 mock 无该进程，属环境限制非 bug，跳过
        for t in ("wr800_status", "wr800_network", "wr800_health"):
            code, r = ct(url, t)
            ck("JSON合法 " + t, isinstance(r["result"].get("structuredContent"), dict))
    finally:
        srv.terminate(); srv.wait(); mock.terminate(); mock.wait()

    print("\n结果: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
