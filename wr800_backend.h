/* wr800_backend.h — WR800 专属后端：设备客户端 + 23 工具（含 wr800_health、wifi_scan_results） */
#ifndef WR800_BACKEND_H
#define WR800_BACKEND_H
#include "mcp_core.h"
#include <time.h>

typedef struct {
    char host[128];
    int port;
    char password[64];
    time_t login_ts;
    unsigned char secret[32];
    char used_nonce[16][40];
    int used_n;
    int allow_write;
} wr800_ctx_t;

void wr800_init(wr800_ctx_t *ctx, const char *host, const char *password, int allow_write);
/* 把 23 个 WR800 工具注册到 mcp server（14 原厂 + 6 uplink/wifi + wifi_scan_results + wr800_health） */
void wr800_register_tools(mcp_server_t *s, wr800_ctx_t *ctx);

#endif
