/* mcp_core.h — 通用 MCP 协议层（MCP 2026-07-28 无状态协议；设备无关） */
#ifndef MCP_CORE_H
#define MCP_CORE_H
#include <stdint.h>

#define MCP_BUF 32768
#define MCP_MAX_TOKENS 512

/* MCP 2026-07-28 wire 常量 */
#define MCP_VERSION "2026-07-28"
#define MCP_META_VERSION_KEY "io.modelcontextprotocol/protocolVersion"
#define MCP_META_CAPS_KEY    "io.modelcontextprotocol/clientCapabilities"
#define MCP_META_SINFO_KEY   "io.modelcontextprotocol/serverInfo"
#define MCP_TTL_MS 30000              /* discover/tools-list 缓存提示 */
#define MCP_CACHE_SCOPE "private"

/* JSON-RPC / MCP 错误码 */
#define ERR_PARSE -32700
#define ERR_INVALID_REQ -32600
#define ERR_METHOD_NOT_FOUND -32601
#define ERR_INVALID_PARAMS -32602
#define ERR_INTERNAL -32603
#define ERR_HEADER_MISMATCH -32020
#define ERR_MISSING_CAP -32021
#define ERR_UNSUPPORTED_VERSION -32022

/* ---- JSON token ---- */
enum { JT_OBJ, JT_ARR, JT_STR, JT_PRIM };
typedef struct { int type, start, end, size, parent; } jtok;

void mcp_appf(char *b, int *len, int cap, const char *fmt, ...);
void mcp_appj(char *b, int *len, int cap, const char *s);
int  mcp_jparse(const char *js, jtok *t, int max);
int  mcp_teq(const char*js,const jtok*t,const char*s);
int  mcp_jkey(const char*js,const jtok*t,int n,int obj,const char*key);
void mcp_jstr(const char*js,const jtok*t,char*out,int cap);
int  mcp_jint(const char*js,const jtok*t);

/* 参数解析：从 arguments JSON 串取 primitive 值 */
int  mcp_arg_int(const char*args,const char*key,int def);
int  mcp_arg_bool(const char*args,const char*key,int def);
void mcp_arg_str(const char*args,const char*key,char*out,int cap,const char*def);

/* ---- 工具模型 ---- */
typedef enum { CAP_VERIFIED, CAP_UNVERIFIED, CAP_UNSUPPORTED } cap_state_t;

typedef struct {
    const char *name;
    const char *title;                  /* 可选显示名 */
    const char *description;            /* 人类可读功能说明（必须让Agent能自主理解） */
    cap_state_t cap;
    int read_only;
    int need_write_flag;
    const char *schema;                 /* inputSchema JSON（完整，type:object 根） */
    const char *output_schema;          /* outputSchema JSON（可选，对应 structuredContent） */
    /* 后端实现：把结果 JSON 写入 out，返回非0表示错误(out 为错误文本) */
    int (*call)(void *ctx, const char *args_json, char *out, int cap);
} mcp_tool_t;

typedef struct {
    void *ctx;
    mcp_tool_t *tools;
    int ntools;
    int allow_write;
    char token[128];                    /* HTTP Bearer token，空=不鉴权 */
    char iface[16];                     /* SO_BINDTODEVICE 网卡级隔离 */
} mcp_server_t;

const char *cap_name(cap_state_t c);
void mcp_register(mcp_server_t *s, const char *name, const char *title,
                  const char *description, cap_state_t cap, int ro, int need_write,
                  const char *schema, const char *output_schema,
                  int (*call)(void *, const char *, char *, int));
int  mcp_find_tool(mcp_server_t *s, const char *name);

/* JSON-RPC 分发：处理一条请求串（2026-07-28 无状态，每请求自带 _meta）
   hdr_ver/hdr_method 为传输层提取的 MCP-Protocol-Version / Mcp-Method（stdio 传 NULL）。
   二者非 NULL 时必须与 body 的 _meta.protocolVersion / method 一致，否则 -32020（P1-3）。 */
void mcp_handle(mcp_server_t *s, const char *req, char *out, int cap,
                const char *hdr_ver, const char *hdr_method);

/* 传输 */
void mcp_serve_stdio(mcp_server_t *s);
void mcp_serve_http(mcp_server_t *s, const char *bind, int port);

#endif
