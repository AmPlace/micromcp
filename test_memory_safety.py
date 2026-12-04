#!/usr/bin/env python3
"""内存安全回归：阶段九三个 P0 的恶意输入不得导致崩溃/内存破坏（适配 MCP 2026-07-28）。

- P0-1 confirm_token 超长前缀 strncpy 栈溢出
- P0-2 >64 层嵌套 JSON 解析栈越界
- P0-3 未闭合 arguments 负长度 memcpy
以及同类：put_val 负长度、mcp_teq/jstr 负长度、长字符串边界。

协议适配：2026-07-28 无状态协议每请求 params 必须带 _meta；initialize 已移除，
"合法输入仍正常" 的对照请求改用 server/discover。P0 复现请求同样带 _meta，
确保走完整解析/分发路径而非在版本校验处提前返回。
用 native 二进制（非 ASan）验证"不崩溃且返回合法响应"；
ASan/UBSan 版本由 build 脚本单独验证。
运行：python3 micromcp/test_memory_safety.py
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "micromcp_native")
PASS = FAIL = 0

# MCP 2026-07-28：无状态协议，每请求 params 自带 _meta
META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}
SINFO_KEY = "io.modelcontextprotocol/serverInfo"


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond: PASS += 1; print("PASS  ", name)
    else: FAIL += 1; print("FAIL  ", name, detail)


def with_meta(params=None):
    p = dict(params or {})
    p["_meta"] = META
    return p


def first_json(stdout):
    for line in stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try: return json.loads(line)
            except Exception: return None
    return None

def stdio(payload, args=None):
    r = subprocess.run([BIN, "--stdio"] + (args or []), input=payload.encode(),
                       capture_output=True, timeout=10)
    return r


def fake_device(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(4); s.settimeout(6)
    def run():
        try:
            while True:
                try: c, _ = s.accept()
                except OSError: break
                try:
                    c.settimeout(2); c.recv(8192)
                    c.sendall(b"HTTP/1.1 200 OK\nContent-Length: 2\n\n{}")
                except OSError: pass
                c.close()
        finally: s.close()
    threading.Thread(target=run, daemon=True).start()


def main():
    if not os.path.exists(BIN): print("build native first"); sys.exit(2)

    # P0-3: 未闭合 arguments（无闭合 } 到末尾），params 其余字段完整且带 _meta
    p3 = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":'
          + json.dumps(META)
          + ',"name":"wr800_status","arguments":{"x":1\n')
    r = stdio(p3)
    check("P0-3 unclosed arguments no crash", r.returncode == 0, r.returncode)
    check("P0-3 response is valid json", first_json(r.stdout) is not None, r.stdout[:100])

    # P0-2: 70 层嵌套（放在 params.deep 中，_meta 仍为顶层键以过版本校验）
    deep = '{"a":' * 70 + '1' + '}' * 70
    r = stdio('{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":'
              + json.dumps(META) + ',"deep":' + deep + '}}\n')
    check("P0-2 deep nesting no crash", r.returncode == 0, r.returncode)
    check("P0-2 response is valid json", first_json(r.stdout) is not None, r.stdout[:100])

    # P0-1: 超长 confirm_token（需要 allow-write + 假设备）
    port = 18091
    fake_device(port)
    time.sleep(0.2)
    tok = "A" * 300 + "." + "B" * 10
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": with_meta({"name": "wr800_sms_send",
                                "arguments": {"number": "13800138000", "message": "hi",
                                              "confirm_token": tok}})}
    r = stdio(json.dumps(req) + "\n", ["--host", "127.0.0.1:%d" % port, "--allow-write"])
    check("P0-1 long confirm_token no crash", r.returncode == 0, r.returncode)
    d = first_json(r.stdout)
    txt = ""
    if d:
        try: txt = d["result"]["content"][0]["text"]
        except Exception: pass
    check("P0-1 long token rejected", "invalid token" in txt or "error" in txt, r.stdout[:120])

    # 合法输入仍正常：server/discover（initialize 已移除）
    req_ok = {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": with_meta()}
    r = stdio(json.dumps(req_ok) + "\n")
    d = first_json(r.stdout)
    check("valid discover still works",
          bool(d and d.get("result", {}).get("resultType") == "complete"
               and d["result"].get("supportedVersions") == ["2026-07-28"]
               and d["result"].get("_meta", {}).get(SINFO_KEY, {}).get("name") == "micromcp"),
          r.stdout[:120])

    # 长字符串参数（边界）：message 恰好填满 256
    req2 = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": with_meta({"name": "wr800_sms_send_preview",
                                 "arguments": {"number": "13800138000", "message": "m" * 255}})}
    r = stdio(json.dumps(req2) + "\n")
    check("long but valid message no crash", r.returncode == 0, r.returncode)
    d2 = first_json(r.stdout)
    check("long but valid message returns result",
          bool(d2 and "result" in d2 and d2["result"].get("resultType") == "complete"),
          r.stdout[:120])

    print("\n结果: {} passed, {} failed".format(PASS, FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
