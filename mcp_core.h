/* mcp_core.h — 通用 MCP 协议层（设备无关，可移植到任何嵌入式 Linux） */
#ifndef MCP_CORE_H
#define MCP_CORE_H
#include <stdint.h>

#define MCP_BUF 32768
#define MCP_MAX_TOKENS 512

/* ---- JSON token ---- */
enum { JT_OBJ, JT_ARR, JT_STR, JT_PRIM };
typedef struct { int type, start, end, size, parent; } jtok;

void mcp_appf(char *b, int *len, int cap, const char *fmt, ...);
void mcp_appj(char *b, int *len, int cap, const char *s);
int  mcp_jparse(const char *js, jtok *t, int max);
int  mcp_teq(const char *js, const jtok *t, const char *s);
int  mcp_jkey(const char *js, const jtok *t, int n, int obj, const char *key);
void mcp_jstr(const char *js, const jtok *t, char *out, int cap);
int  mcp_jint(const char *js, const jtok *t);

/* 参数解析：从 arguments JSON 串取 primitive 值 */
int  mcp_arg_int(const char *args, const char *key, int def);
int  mcp_arg_bool(const char *args, const char *key, int def);
void mcp_arg_str(const char *args, const char *key, char *out, int cap, const char *def);

/* ---- 工具模型：能力状态 + 参数规格 + 回调 ---- */
typedef enum { CAP_VERIFIED, CAP_UNVERIFIED, CAP_UNSUPPORTED } cap_state_t;

typedef struct {
    const char *name;
    cap_state_t cap;
    int read_only;
    int need_write_flag;
    const char *schema;                 /* inputSchema 的 properties JSON 片段 */
    /* 后端实现：把结果 JSON 写入 out，返回非0表示错误(out 为错误文本) */
    int (*call)(void *ctx, const char *args_json, char *out, int cap);
} mcp_tool_t;

typedef struct {
    void *ctx;                          /* 后端上下文（设备相关） */
    mcp_tool_t *tools;
    int ntools;
    int allow_write;
    char token[128];                    /* HTTP Bearer token，空=不鉴权 */
    char protocol[32];                  /* 协商后的协议版本 */
    char iface[16];                     /* SO_BINDTODEVICE 网卡级隔离，空=不绑 */
} mcp_server_t;

const char *cap_name(cap_state_t c);
void mcp_register(mcp_server_t *s, const char *name, cap_state_t cap, int ro,
                  int need_write, const char *schema,
                  int (*call)(void *, const char *, char *, int));
int  mcp_find_tool(mcp_server_t *s, const char *name);

/* JSON-RPC 分发：把一条请求串处理成响应串 */
void mcp_handle(mcp_server_t *s, const char *req, char *out, int cap);

/* 传输 */
void mcp_serve_stdio(mcp_server_t *s);
void mcp_serve_http(mcp_server_t *s, const char *bind, int port);

#endif
