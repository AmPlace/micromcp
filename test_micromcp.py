#!/usr/bin/env python3
"""MicroMCP 回归测试：native C 二进制对 mock 设备做协议测试。

- stdio 模式：底层写 JSON-RPC 请求，读响应
- http 模式：POST /mcp
覆盖：initialize/tools/list/capabilities/只读工具/写默认拒绝/令牌认证/两段发短信
运行：python3 micromcp/test_micromcp.py
"""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.path.join(HERE, "micromcp_native")
MOCK = os.path.join(ROOT, "wr800", "mock_server.py")
PASS = FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print("PASS  ", name)
    else:
        FAIL += 1; print("FAIL  ", name, detail)


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def rpc_http(url, method, params=None, id_=1, token=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": id_, "method": method,
                          "params": params or {}}).encode()
    h = {"Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url + "/mcp", data=payload, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read().decode()), r.status
    except urllib.error.HTTPError as e:
        return None, e.code


def tool(url, name, args=None, id_=2, token=None):
    r, _ = rpc_http(url, "tools/call", {"name": name, "arguments": args or {}}, id_, token)
    if not r or "result" not in r:
        return r, None
    c = r["result"].get("content", [])
    if not c: return r, None
    try: return r, json.loads(c[0]["text"])
    except ValueError: return r, c[0]["text"]


def main():
    if not os.path.exists(BIN):
        print("binary missing:", BIN); sys.exit(2)
    mp = free_port(); hp = free_port()
    mock = subprocess.Popen([sys.executable, MOCK, "--port", str(mp)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)

    # ---- stdio ----
    p = subprocess.Popen([BIN, "--stdio", "--host", "127.0.0.1:{}".format(mp),
                          "--password", "admin"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True)
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "wr800_status", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "wr800_capabilities", "arguments": {}}},
    ]
    out, _ = p.communicate("\n".join(json.dumps(x) for x in reqs) + "\n", timeout=20)
    lines = [json.loads(l) for l in out.strip().split("\n") if l]
    check("stdio 4 responses", len(lines) == 4, len(lines))
    if len(lines) == 4:
        check("stdio initialize", lines[0]["result"]["serverInfo"]["name"] == "micromcp")
        check("stdio tools/list 14", len(lines[1]["result"]["tools"]) == 21,
              len(lines[1]["result"]["tools"]))
        st = json.loads(lines[2]["result"]["content"][0]["text"])
        check("stdio status version", st.get("cr_version", "").startswith("MZ32SA_"), st)
        caps = json.loads(lines[3]["result"]["content"][0]["text"])
        check("stdio capabilities unverified", any(x["capability"] == "unverified" for x in caps["tools"]))
    mock.terminate(); mock.wait()

    # ---- http 只读 ----
    mp2 = free_port(); hp2 = free_port()
    mock2 = subprocess.Popen([sys.executable, MOCK, "--port", str(mp2)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    srv = subprocess.Popen([BIN, "--http", "--host", "127.0.0.1:{}".format(mp2),
                            "--port", str(hp2), "--bind", "127.0.0.1",
                            "--password", "admin"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    url = "http://127.0.0.1:{}".format(hp2)
    try:
        r, st = rpc_http(url, "initialize", {"protocolVersion": "2024-11-05"})
        check("http initialize", r and r["result"]["serverInfo"]["name"] == "micromcp", r)
        r, info = tool(url, "wr800_device_info")
        check("http device_info", info and info.get("cr_version", "").startswith("MZ32SA_"), info)
        r, sms = tool(url, "wr800_sms_list", {"limit": 5})
        check("http sms decode", isinstance(sms, list) and len(sms) >= 1, sms)
        check("http sms content utf16", sms and sms[0]["content"] != sms[0].get("number"), sms)
        r, cap = tool(url, "wr800_sms_capacity")
        check("http capacity", cap and "sms_nv_total" in cap, cap)
        r, net = tool(url, "wr800_network")
        check("http network", net and "network_type" in net, net)
        # 写默认拒绝
        r, prev = tool(url, "wr800_sms_send_preview", {"number": "10086", "message": "hi"}, id_=30)
        txt = r["result"]["content"][0]["text"] if r else ""
        check("write disabled default", "--allow-write" in txt, txt)
    finally:
        srv.terminate(); srv.wait(); mock2.terminate(); mock2.wait()

    # ---- http 写模式 ----
    mp3 = free_port(); hp3 = free_port()
    mock3 = subprocess.Popen([sys.executable, MOCK, "--port", str(mp3)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    token = "test-secret-token"
    srv2 = subprocess.Popen([BIN, "--http", "--host", "127.0.0.1:{}".format(mp3),
                             "--port", str(hp3), "--bind", "127.0.0.1",
                             "--password", "admin", "--allow-write", "--token", token],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    url2 = "http://127.0.0.1:{}".format(hp3)
    try:
        # 无令牌 -> 401（C 版用 token 字串是否出现在请求中判断）
        r, st = rpc_http(url2, "tools/list")
        check("token enforced", st == 401, st)
        r, prev = tool(url2, "wr800_sms_send_preview",
                       {"number": "10086", "message": "你好"}, id_=41, token=token)
        check("preview token", prev and prev.get("confirm_token"), prev)
        tk = prev["confirm_token"]
        r, sent = tool(url2, "wr800_sms_send",
                       {"number": "10086", "message": "你好", "confirm_token": tk},
                       id_=42, token=token)
        check("send ok", sent and sent.get("sent") is True, sent)
        r, reused = tool(url2, "wr800_sms_send",
                         {"number": "10086", "message": "你好", "confirm_token": tk},
                         id_=43, token=token)
        check("reuse rejected", r and r["result"].get("isError"), r)
        r, bad = tool(url2, "wr800_sms_send",
                      {"number": "10086", "message": "你好", "confirm_token": "bad.x"},
                      id_=44, token=token)
        check("bad token rejected", r and r["result"].get("isError"), r)
    finally:
        srv2.terminate(); srv2.wait(); mock3.terminate(); mock3.wait()

    print("\n结果: {} passed, {} failed".format(PASS, FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
