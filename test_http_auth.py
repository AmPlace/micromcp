#!/usr/bin/env python3
"""HTTP 层回归：健康检查 Content-Length 精确性 + Bearer token 严格解析。

覆盖已修复的两个 bug：
1. GET /health 的 Content-Length 曾声明 25，实际 body 22 字节 → 必须一致
2. token 鉴权曾在整个请求串 strstr → 必须严格解析 Authorization: Bearer 头

运行：python3 micromcp/test_http_auth.py
"""
import http.client, os, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIN = os.path.join(HERE, "micromcp_native")
MOCK = os.path.join(ROOT, "wr800", "mock_server.py")
PASS = FAIL = 0
TOKEN = "s3cr3t-token-xyz"


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond: PASS += 1; print("PASS  ", name)
    else: FAIL += 1; print("FAIL  ", name, detail)


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def raw_request(port, method, path, headers=None, body=None):
    """用原始 socket 观察完整 HTTP 响应（含 Content-Length 头）。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    h = ["{} {} HTTP/1.0".format(method, path), "Host: 127.0.0.1"]
    for k, v in (headers or {}).items():
        h.append("{}: {}".format(k, v))
    if body is not None:
        h.append("Content-Length: {}".format(len(body)))
    req = "\r\n".join(h) + "\r\n\r\n" + (body or "")
    s.sendall(req.encode())
    data = b""
    while True:
        b = s.recv(4096)
        if not b: break
        data += b
    s.close()
    head, _, resp_body = data.partition(b"\r\n\r\n")
    return head.decode("utf-8", "replace"), resp_body


def test_slow_connection_does_not_block():
    """加固验证：半开连接不应阻塞后续正常请求（单线程服务的看门狗风险）。"""
    import socket, subprocess
    # 起一个独立服务
    mp = free_port(); hp = free_port()
    mock = subprocess.Popen([sys.executable, MOCK, "--port", str(mp)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    srv = subprocess.Popen([BIN, "--http", "--host", "127.0.0.1:{}".format(mp),
                            "--port", str(hp), "--bind", "127.0.0.1",
                            "--password", "admin", "--token", TOKEN],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    ok = False
    try:
        # 半开连接：发一半 header，不结束
        s = socket.create_connection(("127.0.0.1", hp), timeout=3)
        s.sendall(b"POST /mcp HTTP/1.0\r\nContent-Type: application/json\r\n")
        # 半开连接占用；5 秒接收超时后服务应恢复，等待 6 秒再请求
        head, body = raw_request(hp, "POST", "/mcp",
                                 {"Authorization": "Bearer " + TOKEN,
                                  "Content-Type": "application/json"},
                                 '{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}')
        ok = "200 OK" in head
        s.close()
    finally:
        srv.terminate(); srv.wait(); mock.terminate(); mock.wait()
    check("half-open connection does not block service", ok)


# 在 main 结束前追加调用（若已运行 main 则跳过）


def main():
    if not os.path.exists(BIN): print("binary missing"); sys.exit(2)
    mp = free_port(); hp = free_port()
    mock = subprocess.Popen([sys.executable, MOCK, "--port", str(mp)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    srv = subprocess.Popen([BIN, "--http", "--host", "127.0.0.1:{}".format(mp),
                            "--port", str(hp), "--bind", "127.0.0.1",
                            "--password", "admin", "--token", TOKEN],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    try:
        # Bug 1: 健康检查 Content-Length 精确性
        head, body = raw_request(hp, "GET", "/health",
                                 {"Authorization": "Bearer " + TOKEN})
        declared = None
        for line in head.split("\n"):
            if line.lower().startswith("content-length:"):
                declared = int(line.split(":", 1)[1].strip())
        check("health 200", "200 OK" in head, head[:80])
        check("health Content-Length exact",
              declared is not None and declared == len(body),
              "declared={} actual={} body={!r}".format(declared, len(body), body))

        init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'

        # Bug 2a: 正确 Bearer 头 → 200
        head, body = raw_request(hp, "POST", "/mcp",
                                 {"Authorization": "Bearer " + TOKEN,
                                  "Content-Type": "application/json"}, init)
        check("valid bearer -> 200", "200 OK" in head, head[:80])

        # Bug 2b: 无 token → 401
        head, body = raw_request(hp, "POST", "/mcp",
                                 {"Content-Type": "application/json"}, init)
        check("no token -> 401", "401" in head, head[:80])

        # Bug 2c: 错误的 token → 401
        head, body = raw_request(hp, "POST", "/mcp",
                                 {"Authorization": "Bearer wrong-token",
                                  "Content-Type": "application/json"}, init)
        check("wrong bearer -> 401", "401" in head, head[:80])

        # Bug 2d（关键回归）：token 出现在 body 里但不在 header → 必须 401
        poisoned_body = init.replace("params", "params_" + TOKEN)
        head, body = raw_request(hp, "POST", "/mcp",
                                 {"Content-Type": "application/json"}, poisoned_body)
        check("token in body only -> 401", "401" in head, head[:80])

        # Bug 2e: 其他 header 里带 token 但无 Authorization → 必须 401
        head, body = raw_request(hp, "POST", "/mcp",
                                 {"X-Custom": TOKEN, "Content-Type": "application/json"}, init)
        check("token in other header -> 401", "401" in head, head[:80])

        # Bug 2f: 大小写不敏感的 authorization / bearer
        head, body = raw_request(hp, "POST", "/mcp",
                                 {"authorization": "bearer " + TOKEN,
                                  "Content-Type": "application/json"}, init)
        check("case-insensitive bearer -> 200", "200 OK" in head, head[:80])
        test_slow_connection_does_not_block()
    finally:
        srv.terminate(); srv.wait(); mock.terminate(); mock.wait()

    print("\n结果: {} passed, {} failed".format(PASS, FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
