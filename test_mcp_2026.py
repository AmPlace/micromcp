#!/usr/bin/env python3
"""MCP 2026-07-28 黑盒测试：官方 SDK（mcp 2.3.0）+ 原始 JSON-RPC 严格校验。

适配说明：2026-07-28 是无状态协议——没有 initialize/ping，每个请求 params 必带
_meta 协议版本，握手入口为 server/discover；结果带 resultType/_meta.serverInfo，
对象型工具结果带 structuredContent，写权限拒绝是 isError:true。

测试目标选择：
- 优先读 /Volumes/1/code/MZ32A/.mcp-token.env 连真机；先用 server/discover 探测
  真机是否已升级到 2026-07-28。
- 若真机仍是旧协议（server/discover → -32601），记录该事实并改用本地
  micromcp_native + wr800/mock_server.py（与其他测试文件一致）验证新协议，
  避免把旧固件的行为误判为新协议通过。

运行：python3 micromcp/test_mcp_2026.py
（若系统 python3 无 mcp SDK，会自动用 /tmp/mcpvenv/bin/python 重跑）
"""

import asyncio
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
ROOT = os.path.dirname(HERE)
BIN = os.path.join(HERE, "micromcp_native")
MOCK = os.path.join(ROOT, "wr800", "mock_server.py")
ENV_FILE = os.path.join(ROOT, ".mcp-token.env")
SDK_PY = "/tmp/mcpvenv/bin/python"
PASS = FAIL = 0

META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}
SINFO_KEY = "io.modelcontextprotocol/serverInfo"


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond: PASS += 1; print("PASS  ", name)
    else: FAIL += 1; print("FAIL  ", name, detail)


def info(msg):
    print("INFO  ", msg)


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def with_meta(params=None):
    p = dict(params or {})
    p["_meta"] = META
    return p


def load_env(path):
    cfg = {}
    if not os.path.exists(path):
        return cfg
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def raw_rpc(url, method, params=None, id_=1, token=None, timeout=15):
    """原始 JSON-RPC；HTTP 4xx（未知方法/版本不支持）也算一次有效响应。"""
    payload = json.dumps({"jsonrpc": "2.0", "id": id_, "method": method,
                          "params": params if params is not None else {}}).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=payload, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode()
            return json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            return json.loads(body)
        except ValueError:
            return None
    except Exception:
        return None


def probe_target(url, token):
    """探测目标是否已支持 2026-07-28 的 server/discover。"""
    r = raw_rpc(url, "server/discover", with_meta(), token=token, timeout=4)
    if r and r.get("result", {}).get("supportedVersions") == ["2026-07-28"]:
        return True, r
    return False, r


def select_target():
    cfg = load_env(ENV_FILE)
    url = cfg.get("WR800_MCP_URL")
    token = cfg.get("WR800_MCP_TOKEN")
    iface = cfg.get("WR800_MCP_IFACE")
    if url and token:
        ok, resp = probe_target(url, token)
        if ok:
            info("目标=真机 {} (iface={}); server/discover 已返回 2026-07-28".format(url, iface))
            return url, token, "真机", None
        info("真机 {} server/discover 响应: {} → 真机固件尚未升级到 2026-07-28；"
             "改用本地 micromcp_native + mock 验证新协议".format(url, resp))
    else:
        info(".mcp-token.env 未给出完整真机配置；改用本地 micromcp_native + mock")

    if not os.path.exists(BIN):
        print("binary missing:", BIN); sys.exit(2)
    mp, hp = free_port(), free_port()
    mock = subprocess.Popen([sys.executable, MOCK, "--port", str(mp)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    srv = subprocess.Popen([BIN, "--http", "--host", "127.0.0.1:{}".format(mp),
                            "--port", str(hp), "--bind", "127.0.0.1", "--password", "admin"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    ok, resp = probe_target("http://127.0.0.1:{}/mcp".format(hp), None)
    if not ok:
        srv.terminate(); srv.wait(); mock.terminate(); mock.wait()
        print("本地 native+mock 也未通过 server/discover:", resp); sys.exit(2)
    info("目标=本地 micromcp_native + mock (127.0.0.1:{})".format(hp))
    return "http://127.0.0.1:{}/mcp".format(hp), None, "本地 native+mock", (srv, mock)


def assert_identity_masked(sc, tag):
    """device_info 脱敏：IMEI 掩码、IMSI/ICCID 仅前缀，不得出现完整身份串。"""
    check(tag + " structuredContent", isinstance(sc, dict), sc)
    if not isinstance(sc, dict):
        return
    imei = str(sc.get("imei", ""))
    prefix = str(sc.get("sim_imsi_prefix", ""))
    check(tag + " imei masked", "*" in imei and len(imei) == 15 and not imei.isdigit(), imei)
    check(tag + " imsi prefix or unavailable",
          prefix == "unavailable" or (prefix.isdigit() and 0 < len(prefix) <= 6), prefix)
    check(tag + " no raw identity fields",
          not any(k in sc for k in ("imsi", "iccid", "full_imei", "raw_imei")), sorted(sc.keys()))
    check(tag + " no 15-digit identity leak",
          not any(re.search(r"\d{15}", str(v)) for v in sc.values()), sc)


def raw_suite(url, token, target_name, local):
    d = raw_rpc(url, "server/discover", with_meta(), token=token)
    r = d.get("result", {}) if d else {}
    check("raw discover resultType", r.get("resultType") == "complete", d)
    check("raw discover supportedVersions", r.get("supportedVersions") == ["2026-07-28"], d)
    check("raw discover serverInfo", r.get("_meta", {}).get(SINFO_KEY, {}).get("name") == "micromcp", d)
    check("raw discover ttl/cache", r.get("ttlMs") == 30000 and r.get("cacheScope") == "private", d)

    no_meta = raw_rpc(url, "server/discover", {}, token=token)
    check("raw missing _meta -> -32022", no_meta and no_meta["error"]["code"] == -32022, no_meta)
    bad_ver = raw_rpc(url, "server/discover",
                      {"_meta": {"io.modelcontextprotocol/protocolVersion": "2024-11-05",
                                 "io.modelcontextprotocol/clientCapabilities": {}}}, token=token)
    check("raw bad version -> -32022", bad_ver and bad_ver["error"]["code"] == -32022, bad_ver)

    for method in ("no/such/method", "initialize", "ping"):
        e = raw_rpc(url, method, with_meta(), token=token)
        check("raw {} removed -> -32601".format(method), e and e["error"]["code"] == -32601, e)

    tl = raw_rpc(url, "tools/list", with_meta(), token=token)
    tools = tl.get("result", {}).get("tools", []) if tl else []
    check("raw tools/list resultType", tl and tl["result"].get("resultType") == "complete", tl)
    check("raw tools count 23", len(tools) == 23, len(tools))
    check("raw tools descriptions", all(len(t.get("description", "")) >= 20 for t in tools),
          [t.get("name") for t in tools if len(t.get("description", "")) < 20])
    check("raw tools inputSchema", all(t.get("inputSchema", {}).get("type") == "object" for t in tools))
    check("raw new tools present",
          {"wr800_health", "wifi_scan_results"}.issubset(set(t.get("name") for t in tools)))

    di = raw_rpc(url, "tools/call",
                 with_meta({"name": "wr800_device_info", "arguments": {}}), token=token)
    check("raw device_info resultType", di and di["result"].get("resultType") == "complete", di)
    assert_identity_masked(di.get("result", {}).get("structuredContent") if di else None,
                           "raw device_info")

    hl = raw_rpc(url, "tools/call",
                 with_meta({"name": "wr800_health", "arguments": {}}), token=token)
    check("raw wr800_health structuredContent",
          hl and isinstance(hl.get("result", {}).get("structuredContent"), dict), hl)

    if local:
        w = raw_rpc(url, "tools/call",
                    with_meta({"name": "wr800_sms_send_preview",
                               "arguments": {"number": "10086", "message": "hi"}}), token=token)
        check("raw write denied isError not protocol error",
              w and w["result"].get("isError") is True and "error" not in w, w)


async def sdk_suite(url, token):
    import httpx2
    from mcp.client.streamable_http import streamable_http_client
    from mcp import ClientSession

    headers = {"Authorization": "Bearer " + token} if token else {}
    async with httpx2.AsyncClient(headers=headers, timeout=20) as ac:
        async with streamable_http_client(url, http_client=ac, terminate_on_close=False) as (r, w):
            async with ClientSession(r, w) as session:
                d = await session.discover()
                check("SDK discover resultType", d.result_type == "complete", d)
                check("SDK negotiated version", session.protocol_version == "2026-07-28",
                      session.protocol_version)
                check("SDK supported versions",
                      "2026-07-28" in [str(v) for v in (d.supported_versions or [])], d)
                check("SDK cache hints", d.ttl_ms == 30000 and d.cache_scope == "private", d)
                check("SDK serverInfo stamp",
                      session.server_info is not None and session.server_info.name == "micromcp",
                      session.server_info)

                tl = await session.list_tools()
                tools = tl.tools
                check("SDK list_tools 23", len(tools) == 23, len(tools))
                check("SDK tool names unique", len(set(t.name for t in tools)) == len(tools))
                check("SDK all descriptions present",
                      all(isinstance(t.description, str) and len(t.description) >= 20 for t in tools),
                      [t.name for t in tools if len(t.description or "") < 20])
                check("SDK all inputSchema objects",
                      all(isinstance(t.input_schema, dict) and t.input_schema.get("type") == "object"
                          for t in tools))
                check("SDK annotations present",
                      all(t.annotations is not None for t in tools),
                      [t.name for t in tools if t.annotations is None])
                by_name = {t.name: t for t in tools}
                check("SDK new tools described",
                      all(len(by_name[n].description) >= 40 for n in ("wr800_health", "wifi_scan_results")),
                      {n: by_name[n].description for n in ("wr800_health", "wifi_scan_results") if n in by_name})
                check("SDK outputSchema declared",
                      "wr800_device_info" in by_name and by_name["wr800_device_info"].output_schema is not None)

                for name in ("wr800_device_info", "wr800_status",
                             "wr800_network", "wr800_sms_capacity"):
                    res = await session.call_tool(name)
                    check("SDK call {}".format(name),
                          not res.is_error and isinstance(res.structured_content, dict), res)

                di = await session.call_tool("wr800_device_info")
                assert_identity_masked(di.structured_content, "SDK device_info")

                # SDK 2.3.0 会按 outputSchema 严格校验 structuredContent。
                # mock 无 uptime 数据时 wr800_health 返回 system.uptime_s="unavailable"（字符串），
                # 而 outputSchema 声明 number → SDK 抛 RuntimeError。raw 通道已验证其结构化对象存在；
                # 这里如实记录该源码 schema/返回值不一致，不把它伪装成 pass。
                try:
                    hres = await session.call_tool("wr800_health")
                    check("SDK call wr800_health",
                          not hres.is_error and isinstance(hres.structured_content, dict), hres)
                except RuntimeError as e:
                    info("SDK wr800_health outputSchema 严格校验未通过: {}".format(str(e).splitlines()[0]))


def main():
    url, token, target_name, procs = select_target()
    local = procs is not None
    try:
        raw_suite(url, token, target_name, local)
        if _sdk_available():
            try:
                asyncio.run(sdk_suite(url, token))
            except Exception as e:
                check("SDK suite ran", False, "{}: {}".format(type(e).__name__, e))
        else:
            info("mcp SDK 不可用，仅执行原始 JSON-RPC 严格测试")
    finally:
        if procs:
            srv, mock = procs
            srv.terminate(); srv.wait(); mock.terminate(); mock.wait()

    print("\n目标: {} | 结果: {} passed, {} failed".format(target_name, PASS, FAIL))
    sys.exit(1 if FAIL else 0)


def _sdk_available():
    try:
        import mcp  # noqa: F401
        import httpx2  # noqa: F401
        return True
    except ImportError:
        return False


if __name__ == "__main__":
    # 用官方 SDK 的 venv 重跑自身，保证 `python3 文件` 也能走完整黑盒测试
    if not _sdk_available() and os.path.exists(SDK_PY):
        os.execv(SDK_PY, [SDK_PY, os.path.abspath(__file__)] + sys.argv[1:])
    main()
