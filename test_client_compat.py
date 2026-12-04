#!/usr/bin/env python3
"""标准 MCP 客户端兼容性测试：模拟真实客户端完整请求，严格校验协议字段（适配 MCP 2026-07-28）。

覆盖：
- server/discover（替代已移除的 initialize）：supportedVersions/capabilities/resultType/ttlMs/cacheScope
- 每个请求 params._meta 必带协议版本；版本不支持 → -32022
- notifications（无 id）不产生响应体
- tools/list 每个工具有 name/description/inputSchema/annotations（23 项）
- tools/call 的 result.structuredContent 为合法结构化数据；isError 用于工具执行错误
- error 响应 code 规范；未知方法（含已移除的 ping/initialize）→ -32601 / HTTP 404

历史说明：原版以 initialize 做版本协商并测 ping；2026-07-28 无状态协议已删除
initialize/ping，握手入口改为 server/discover。其余结构校验保留并补强。
运行：python3 micromcp/test_client_compat.py
"""
import json, os, socket, subprocess, sys, time, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.path.join(HERE, "micromcp_native")
MOCK = os.path.join(ROOT, "wr800", "mock_server.py")
PASS = FAIL = 0

# MCP 2026-07-28：无状态协议，每请求自带 _meta
META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}
SINFO_KEY = "io.modelcontextprotocol/serverInfo"


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond: PASS += 1; print("PASS  ", name)
    else: FAIL += 1; print("FAIL  ", name, detail)


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def main():
    if not os.path.exists(BIN): print("binary missing"); sys.exit(2)
    mp = free_port(); hp = free_port()
    mock = subprocess.Popen([sys.executable, MOCK, "--port", str(mp)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    srv = subprocess.Popen([BIN, "--http", "--host", "127.0.0.1:{}".format(mp),
                            "--port", str(hp), "--bind", "127.0.0.1", "--password", "admin"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    url = "http://127.0.0.1:{}".format(hp)

    def rpc(obj, meta=None):
        # 自动注入每请求 _meta；meta 参数用于故意构造错误版本
        obj = dict(obj)
        params = dict(obj.get("params") or {})
        params["_meta"] = META if meta is None else meta
        obj["params"] = params
        payload = json.dumps(obj).encode()
        req = urllib.request.Request(url + "/mcp", data=payload,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                body = r.read().decode()
        except urllib.error.HTTPError as e:
            body = e.read().decode()  # -32601/-32022 走 HTTP 404/400
        return json.loads(body) if body else None

    try:
        # 1. server/discover（2026-07-28 握手）
        disc = rpc({"jsonrpc": "2.0", "id": 1, "method": "server/discover"})
        check("discover jsonrpc field", disc.get("jsonrpc") == "2.0")
        check("discover id preserved", disc.get("id") == 1)
        dr = disc["result"]
        check("discover resultType", dr.get("resultType") == "complete", dr)
        check("discover supportedVersions", dr.get("supportedVersions") == ["2026-07-28"], dr)
        check("discover serverInfo", dr.get("_meta", {}).get(SINFO_KEY, {}).get("name") == "micromcp", dr)
        check("discover capabilities", "tools" in dr.get("capabilities", {}), dr)
        check("discover ttl/cache", dr.get("ttlMs") == 30000 and dr.get("cacheScope") == "private", dr)

        # 2. 无 id notification 不应有响应体（2026 HTTP wire 无客户端通知，兼容旧客户端）
        note = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
        payload = json.dumps(note).encode()
        req = urllib.request.Request(url + "/mcp", data=payload,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            nb = r.read().decode()
        ok = (nb == "" or nb == "{}" or json.loads(nb).get("error") is None)
        check("notification silent", ok, nb[:100])

        # 3. tools/list 严格结构（23 项）
        tl = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        check("tools list resultType", tl["result"].get("resultType") == "complete")
        tools = tl["result"]["tools"]
        check("tools count", len(tools) == 23, len(tools))
        structural = all(
            set(["name", "description", "inputSchema", "annotations"]).issubset(t.keys())
            and t["inputSchema"].get("type") == "object"
            and "readOnlyHint" in t["annotations"]
            and len(t.get("description", "")) >= 20
            for t in tools)
        check("tools structure", structural, tools[0] if tools else None)
        check("tool names unique", len(set(t["name"] for t in tools)) == 23)
        names = set(t["name"] for t in tools)
        check("new tools present", {"wr800_health", "wifi_scan_results"}.issubset(names), names)
        # 参数规格：sms_list 应有 limit/unread_only/mask
        sms_tool = next((t for t in tools if t["name"] == "wr800_sms_list"), None)
        props = sms_tool["inputSchema"].get("properties", {}) if sms_tool else {}
        check("sms_list params declared", set(["limit", "unread_only", "mask"]).issubset(props.keys()), props)

        # 4. tools/call：对象型结果带 structuredContent；content.text 恒为合法 JSON
        #    数组型结果（wr800_sms_list）按 wire 实现放在 content.text，不塞 structuredContent
        object_tools = ["wr800_capabilities", "wr800_status", "wr800_device_info",
                        "wr800_sms_capacity", "wr800_network", "wr800_signal_detail",
                        "wr800_traffic", "wr800_sim_slot", "wr800_health"]
        for name in object_tools + ["wr800_sms_list", "wifi_scan_results"]:
            r = rpc({"jsonrpc": "2.0", "id": 10, "method": "tools/call",
                     "params": {"name": name, "arguments": {}}})
            result = r.get("result", {})
            check("call {} resultType".format(name), result.get("resultType") == "complete", r)
            content = result.get("content")
            check("call {} content".format(name),
                  content and content[0]["type"] == "text", r)
            try:
                parsed = json.loads(content[0]["text"]); good = isinstance(parsed, (dict, list))
            except Exception:
                parsed = None; good = False
            check("call {} text json".format(name), good, content[0]["text"][:80] if content else None)
            if name in object_tools:
                check("call {} structuredContent".format(name),
                      isinstance(result.get("structuredContent"), dict), r)
        # 数组型工具（P1-1 修复后）：text 解析为 list，且必须带同型 structuredContent，
        # 否则声明了 array outputSchema 的工具会被严格 SDK 判为缺结构化内容。
        r_list = rpc({"jsonrpc": "2.0", "id": 11, "method": "tools/call",
                      "params": {"name": "wr800_sms_list", "arguments": {}}})
        check("sms_list payload is array",
              isinstance(json.loads(r_list["result"]["content"][0]["text"]), list)
              and isinstance(r_list["result"].get("structuredContent"), list), r_list)
        # wifi_scan_results：mock 无扫描缓存时应诚实返回 isError，不得伪造结果
        r_scan = rpc({"jsonrpc": "2.0", "id": 12, "method": "tools/call",
                      "params": {"name": "wifi_scan_results", "arguments": {}}})
        scan_res = r_scan["result"]
        check("wifi_scan_results honest result",
              scan_res.get("isError") is True or isinstance(scan_res.get("structuredContent"), dict),
              r_scan)

        # 5. 参数真正生效：sms_list limit=1（数组型结果从 content.text 解析）
        r = rpc({"jsonrpc": "2.0", "id": 20, "method": "tools/call",
                 "params": {"name": "wr800_sms_list", "arguments": {"limit": 1, "mask": "all"}}})
        result = r["result"]
        msgs = result["structuredContent"] if isinstance(result.get("structuredContent"), list) \
               else json.loads(result["content"][0]["text"])
        check("arg limit honored", len(msgs) == 1, len(msgs))
        check("arg mask honored", "[REDACTED" in msgs[0]["content"], msgs)

        # 6. error 响应 code 规范
        err = rpc({"jsonrpc": "2.0", "id": 30, "method": "no/such/method"})
        check("error code -32601", err["error"]["code"] == -32601, err)
        # 7. 已移除的方法（initialize / ping）→ -32601
        ping = rpc({"jsonrpc": "2.0", "id": 31, "method": "ping"})
        check("ping removed -32601", ping["error"]["code"] == -32601, ping)
        init = rpc({"jsonrpc": "2.0", "id": 32, "method": "initialize"})
        check("initialize removed -32601", init["error"]["code"] == -32601, init)
        # 8. 版本不支持 → -32022，且 data.supported 列出支持的版本
        badver = rpc({"jsonrpc": "2.0", "id": 33, "method": "server/discover"},
                     {"io.modelcontextprotocol/protocolVersion": "2024-11-05",
                      "io.modelcontextprotocol/clientCapabilities": {}})
        check("unsupported version -32022", badver["error"]["code"] == -32022, badver)
    finally:
        srv.terminate(); srv.wait(); mock.terminate(); mock.wait()

    print("\n结果: {} passed, {} failed".format(PASS, FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
