#!/usr/bin/env python3
"""MicroMCP 回归测试：native C 二进制对 mock 设备做协议测试（适配 MCP 2026-07-28）。

- stdio 模式：底层写 JSON-RPC 请求，读响应
- http 模式：POST /mcp
覆盖：server/discover（替代已移除的 initialize）/tools/list/能力描述/只读工具/
写默认拒绝（isError:true）/令牌认证/两段发短信/resultType 与 _meta.serverInfo。

历史说明：原版本以 initialize 做版本协商；2026-07-28 无状态协议删除了
initialize/ping，改为每请求 params 自带 _meta 与 server/discover。本文件保留
原有回归路径，仅把协议握手点迁移到新语法，工具数从 21 更新为 23。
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

# MCP 2026-07-28：无状态协议，每个请求的 params 必须自带 _meta
META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}
SINFO_KEY = "io.modelcontextprotocol/serverInfo"


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print("PASS  ", name)
    else:
        FAIL += 1; print("FAIL  ", name, detail)


def with_meta(params=None):
    p = dict(params or {})
    p["_meta"] = META
    return p


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def rpc_http(url, method, params=None, id_=1, token=None):
    # 自动注入每请求 _meta；调用方无需重复声明
    payload = json.dumps({"jsonrpc": "2.0", "id": id_, "method": method,
                          "params": with_meta(params)}).encode()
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
    result = r["result"]
    # 2026-07-28：结构化结果优先；content[0].text 保留作纯文本结果兼容
    if "structuredContent" in result:
        return r, result["structuredContent"]
    c = result.get("content", [])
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
        {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": with_meta()},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": with_meta()},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": with_meta({"name": "wr800_status", "arguments": {}})},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": with_meta({"name": "wr800_capabilities", "arguments": {}})},
    ]
    out, _ = p.communicate("\n".join(json.dumps(x) for x in reqs) + "\n", timeout=20)
    lines = [json.loads(l) for l in out.strip().split("\n") if l]
    check("stdio 4 responses", len(lines) == 4, len(lines))
    if len(lines) == 4:
        disc = lines[0]["result"]
        check("stdio discover resultType", disc.get("resultType") == "complete", disc)
        check("stdio discover versions", disc.get("supportedVersions") == ["2026-07-28"], disc)
        check("stdio discover serverInfo",
              disc.get("_meta", {}).get(SINFO_KEY, {}).get("name") == "micromcp", disc)
        check("stdio tools/list 23", len(lines[1]["result"]["tools"]) == 23,
              len(lines[1]["result"]["tools"]))
        check("stdio tools list resultType", lines[1]["result"].get("resultType") == "complete")
        st = lines[2]["result"]["structuredContent"]
        check("stdio status version", st.get("cr_version", "").startswith("MZ32SA_"), st)
        caps = lines[3]["result"]["structuredContent"]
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
        r, st = rpc_http(url, "server/discover")
        check("http discover resultType", r and r["result"].get("resultType") == "complete", r)
        check("http discover versions",
              r and r["result"].get("supportedVersions") == ["2026-07-28"], r)
        check("http discover serverInfo",
              r and r["result"].get("_meta", {}).get(SINFO_KEY, {}).get("name") == "micromcp", r)
        r, info = tool(url, "wr800_device_info")
        check("http device_info", info and info.get("cr_version", "").startswith("MZ32SA_"), info)
        r, sms = tool(url, "wr800_sms_list", {"limit": 5})
        check("http sms decode", isinstance(sms, list) and len(sms) >= 1, sms)
        check("http sms content utf16", sms and sms[0]["content"] != sms[0].get("number"), sms)
        r, cap = tool(url, "wr800_sms_capacity")
        check("http capacity", cap and "sms_nv_total" in cap, cap)
        r, net = tool(url, "wr800_network")
        check("http network", net and "network_type" in net, net)
        # 写默认拒绝：2026-07-28 是工具执行错误 isError:true，不是协议 error
        r, prev = tool(url, "wr800_sms_send_preview", {"number": "10086", "message": "hi"}, id_=30)
        txt = r["result"]["content"][0]["text"] if r else ""
        check("write disabled default", "write tool disabled" in txt and r["result"].get("isError") is True,
              r)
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
