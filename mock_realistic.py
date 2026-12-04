#!/usr/bin/env python3
"""阶段十三复现用 mock：注入真机观测到的原厂响应结构，用于本地 native 复现 P1/P2。

不是真机、不冒充真机通过；仅用于"修复前复现 → 修复后回归"的离线证据链。
特点：
- proc_get(multi_data) 返回"值 token"与 key 同级的合法 JSON（真机就有这种结构），
  用于复现 put_fields 把值 token 当 key 的字段错位（P1-2）。
- sms_capacity_info 真机只返回单字段 {"sms_capacity_info":""}（P2-5）。
- signal/traffic 字段真机固件 cmd 白名单不返回 → 空串（P2-4，数据源限制）。
- uplink-ctl 通过 PATH 注入一个脚本返回含 unverified-no-sim 的 CAPS（P2-6）。
"""
import argparse
import base64
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 真机风格：值也是字符串 token，且部分值恰为其它字段名（触发 put_fields 错位）
REAL_STATUS = {
    "loginfo": "ok",
    "cr_version": "MZ32SA_CN_XX_TH_P42U14_W_03_20230926",
    "wa_version": "7520V3SCSDKV2.01.01.02P42U14",
    "hw_version": "ej6A",
    "modem_main_state": "modem_init_complete",
    "network_type": "LTE",
    "sub_network_type": "FDD_LTE",
    "network_provider": "",
    "signalbar": "5",
    "ppp_status": "ppp_connected",
    "wan_ipaddr": "10.34.72.107",
    "battery_vol_percent": "100",
    "battery_charging": "0",
    "wifi_cur_state": "1",
    "sms_unread_num": "0",
    "sim_imsi": "460017860922863",
}
# 信号/流量：固件 cmd 白名单未开放 → 全空串（真机观测）
_SIGNAL_KEYS_ = (
    "rssi", "rscp", "lte_rsrp", "lte_rsrq", "lte_snr", "cell_id", "lte_pci",
    "lte_sinr", "lte_earfcn", "tac_code", "global_cell_id", "cell_id_list")
SIGNAL_EMPTY = {k: "" for k in _SIGNAL_KEYS_}
TRAFFIC_EMPTY = {k: "" for k in (
    "realtime_tx_bytes", "realtime_rx_bytes", "monthly_tx_bytes",
    "monthly_rx_bytes", "date_month", "traffic_alined_delta")}
# 真机短信容量：单字段（与 outputSchema 描述的多字段不符）
SMS_CAP_REAL = {"sms_capacity_info": ""}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        cmd = q.get("cmd", [""])[0]
        if "multi_data" in q:
            out = {}
            for k in filter(None, cmd.split(",")):
                if k in SIGNAL_EMPTY:
                    out[k] = SIGNAL_EMPTY[k]
                elif k in TRAFFIC_EMPTY:
                    out[k] = TRAFFIC_EMPTY[k]
                else:
                    out[k] = REAL_STATUS.get(k, "")
            self._send(out)
            return
        if cmd == "sms_capacity_info":
            self._send(SMS_CAP_REAL)
            return
        if cmd == "sms_unread_num":
            self._send({"sms_unread_num": ""})
            return
        if cmd == "sms_data_total":
            self._send({"messages": [], "total": 0})
            return
        self._send({cmd: ""})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        data = {k: v[0] for k, v in data.items()}
        if data.get("goformId") == "LOGIN":
            try:
                pwd = base64.b64decode(data.get("password", "")).decode("utf-8")
            except Exception:
                pwd = ""
            self._send({"result": "0" if pwd == "admin" else "3"})
            return
        self._send({"result": "success"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    a = ap.parse_args()
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
