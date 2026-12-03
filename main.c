/* main.c — 组装：协议层(mcp_core) + WR800 后端(wr800_backend) */
#include "mcp_core.h"
#include "wr800_backend.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    int stdio = 0, http = 0, port = 8082;
    const char *host = "192.168.100.1", *pwd = "admin", *bind = "127.0.0.1", *iface = NULL;
    const char *token = NULL;
    int allow_write = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--stdio")) stdio = 1;
        else if (!strcmp(argv[i], "--http")) http = 1;
        else if (!strcmp(argv[i], "--allow-write")) allow_write = 1;
        else if (!strcmp(argv[i], "--host") && i+1 < argc) host = argv[++i];
        else if (!strcmp(argv[i], "--password") && i+1 < argc) pwd = argv[++i];
        else if (!strcmp(argv[i], "--bind") && i+1 < argc) bind = argv[++i];
        else if (!strcmp(argv[i], "--port") && i+1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--token") && i+1 < argc) token = argv[++i];
        else if (!strcmp(argv[i], "--token-file") && i+1 < argc) {
            const char *tf = argv[++i]; FILE *f=fopen(tf,"r");
            if(f){ static char tbuf[256]; size_t n=fread(tbuf,1,sizeof(tbuf)-1,f); fclose(f);
                while(n&&(tbuf[n-1]=='\n'||tbuf[n-1]=='\r'))n--; tbuf[n]=0; token=tbuf; }
        }
        else if (!strcmp(argv[i], "--iface") && i+1 < argc) iface = argv[++i];
    }
    const char *e = getenv("WR800_PASSWORD");
    if (e) pwd = e;
    const char *te = getenv("WR800_TOKEN");
    if (te && !token) token = te;
    if (!http && !stdio) stdio = 1;

    static mcp_tool_t tools[64];
    static wr800_ctx_t ctx;
    mcp_server_t server;
    memset(&server, 0, sizeof(server));
    server.tools = tools;
    server.ctx = &ctx;
    server.allow_write = allow_write;
    if (token) snprintf(server.token, sizeof(server.token), "%s", token);
    if (iface) snprintf(server.iface, sizeof(server.iface), "%s", iface);
    snprintf(server.protocol, sizeof(server.protocol), "2024-11-05");

    wr800_init(&ctx, host, pwd, allow_write);
    wr800_register_tools(&server, &ctx);

    if (http) mcp_serve_http(&server, bind, port);
    else mcp_serve_stdio(&server);
    return 0;
}
