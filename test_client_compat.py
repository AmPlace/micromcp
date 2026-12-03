#!/usr/bin/env python3
"""标准 MCP 客户端兼容性测试：模拟真实客户端完整会话，严格校验协议字段。

覆盖：
- initialize 版本协商（回显客户端版本）
- notifications/initialized（notification 无 id，不产生响应）
- tools/list 每个工具有 name/description/inputSchema/annotations
- tools/call 的 result.content[0].text 为合法 JSON
- error 响应 code 规范
- JSON-RPC 2.0 字段完整性
运行：python3 micromcp/test_client_compat.py
"""
import json, os, socket, subprocess, sys, time, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.path.join(HERE, "micromcp_native")
MOCK = os.path.join(ROOT, "wr800", "mock_server.py")
PASS = FAIL = 0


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

    def rpc(obj):
        payload = json.dumps(obj).encode()
        req = urllib.request.Request(url + "/mcp", data=payload,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read().decode()
        return json.loads(body) if body else None

    try:
        # 1. initialize 版本协商
        init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                               "clientInfo": {"name": "compat-test", "version": "1.0"}}})
        check("init jsonrpc field", init.get("jsonrpc") == "2.0")
        check("init id preserved", init.get("id") == 1)
        check("init version echoed", init["result"]["protocolVersion"] == "2025-03-26", init)
        check("init serverInfo", init["result"]["serverInfo"]["name"] == "micromcp")
        check("init capabilities.tools", "tools" in init["result"]["capabilities"])

        # 2. notification（无 id）不应有响应体 —— HTTP 模式返回空或 {} 均可接受
        note = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
        payload = json.dumps(note).encode()
        req = urllib.request.Request(url + "/mcp", data=payload,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            nb = r.read().decode()
        ok = (nb == "" or nb == "{}" or json.loads(nb).get("error") is None)
        check("notification silent", ok, nb[:100])

        # 3. tools/list 严格结构
        tl = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = tl["result"]["tools"]
        check("tools count", len(tools) == 21, len(tools))
        structural = all(
            set(["name", "description", "inputSchema", "annotations"]).issubset(t.keys())
            and t["inputSchema"].get("type") == "object"
            and "readOnlyHint" in t["annotations"]
            for t in tools)
        check("tools structure", structural, tools[0] if tools else None)
        check("tool names unique", len(set(t["name"] for t in tools)) == 21)
        # 参数规格：sms_list 应有 limit/unread_only/mask
        sms_tool = next((t for t in tools if t["name"] == "wr800_sms_list"), None)
        props = sms_tool["inputSchema"].get("properties", {}) if sms_tool else {}
        check("sms_list params declared", set(["limit", "unread_only", "mask"]).issubset(props.keys()), props)

        # 4. tools/call 各工具 text 为合法 JSON
        for name in ["wr800_capabilities", "wr800_status", "wr800_device_info",
                     "wr800_sms_list", "wr800_sms_capacity", "wr800_network",
                     "wr800_signal_detail", "wr800_traffic", "wr800_sim_slot"]:
            r = rpc({"jsonrpc": "2.0", "id": 10, "method": "tools/call",
                     "params": {"name": name, "arguments": {}}})
            content = r["result"]["content"]
            check("call {} content".format(name),
                  content and content[0]["type"] == "text", r)
            try:
                parsed = json.loads(content[0]["text"]); good = isinstance(parsed, (dict, list))
            except Exception:
                good = False
            check("call {} text json".format(name), good, content[0]["text"][:80] if content else None)

        # 5. 参数真正生效：sms_list limit=1
        r = rpc({"jsonrpc": "2.0", "id": 20, "method": "tools/call",
                 "params": {"name": "wr800_sms_list", "arguments": {"limit": 1, "mask": "all"}}})
        msgs = json.loads(r["result"]["content"][0]["text"])
        check("arg limit honored", len(msgs) == 1, len(msgs))
        check("arg mask honored", "[REDACTED" in msgs[0]["content"], msgs)

        # 6. error 响应 code 规范
        err = rpc({"jsonrpc": "2.0", "id": 30, "method": "no/such/method"})
        check("error code -32601", err["error"]["code"] == -32601, err)

        # 7. ping
        ping = rpc({"jsonrpc": "2.0", "id": 31, "method": "ping"})
        check("ping result", "result" in ping and ping["id"] == 31, ping)
    finally:
        srv.terminate(); srv.wait(); mock.terminate(); mock.wait()

    print("\n结果: {} passed, {} failed".format(PASS, FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
