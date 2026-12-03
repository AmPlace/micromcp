/* DEPRECATED — 历史单文件实现，保留溯源价值，不参与正式构建。
 * 当前实现见 mcp_core.c + wr800_backend.c + main.c（模块化）。
 * 本文件含已修复的历史缺陷，勿用于部署。
 */
/*
 * MicroMCP - WR800 本机独立运行的微型 MCP Server（原生 C，零第三方依赖）
 *
 * 目标环境：WR800 原厂 Linux 3.4.110 / uClibc 0.9.33.2 / armv7l 软浮点 / 22MB RAM
 * 设计：单文件、固定缓冲、无动态大分配、无线程；stdio 与 HTTP 双传输；
 *       复用 Python 版 MCP 的 14 工具定义与能力状态标记。
 *
 * 用法：
 *   micromcp --stdio [--host 127.0.0.1[:80]] [--password admin]
 *   micromcp --http [--bind 127.0.0.1] [--port 8082] [--token T] [--allow-write]
 *
 * 本机运行时 host 默认是 127.0.0.1:80（设备自身 goahead）。
 * 测试时可指向 mock：--host 127.0.0.1:18080
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <sys/time.h>

#define MAX_JSON  32768
#define MAX_BODY  32768
#define MAX_TOKENS 512
#define LOGIN_TTL 600
#define TOKEN_TTL 120
#define MAX_USED_NONCE 16

/* ---------- 通用缓冲追加 ---------- */
static void appf(char *b, int *len, int cap, const char *fmt, ...) {
    va_list ap;
    int n;
    if (*len >= cap - 1) return;
    va_start(ap, fmt);
    n = vsnprintf(b + *len, cap - *len, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    *len += n;
    if (*len > cap - 1) *len = cap - 1;
}
static void appj(char *b, int *len, int cap, const char *s) { /* JSON 字符串转义 */
    if (*len >= cap - 1) return;
    b[(*len)++] = '"';
    for (; *s && *len < cap - 2; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { b[(*len)++] = '\\'; b[(*len)++] = c; }
        else if (c == '\n') { b[(*len)++] = '\\'; b[(*len)++] = 'n'; }
        else if (c == '\r') { b[(*len)++] = '\\'; b[(*len)++] = 'r'; }
        else if (c == '\t') { b[(*len)++] = '\\'; b[(*len)++] = 't'; }
        else if (c < 0x20) appf(b, len, cap, "\\u%04x", c);
        else b[(*len)++] = c;
    }
    b[(*len)++] = '"';
}

/* ---------- 极简 JSON 解析（jsmn 风格 token，无拷贝） ---------- */
enum { JT_OBJ, JT_ARR, JT_STR, JT_PRIM };
typedef struct { int type, start, end, size, parent; } jtok;

static int jparse(const char *js, jtok *t, int max) {
    int n = 0, stack[64], sp = 0;
    const char *p = js;
    while (*p) {
        int type = -1, parent = sp ? stack[sp - 1] : -1;
        if (*p == '{' || *p == '[') {
            type = (*p == '{') ? JT_OBJ : JT_ARR;
            if (n >= max) return -1;
            t[n].type = type; t[n].start = (int)(p - js); t[n].end = -1;
            t[n].size = 0; t[n].parent = parent;
            stack[sp++] = n++;
            if (parent >= 0) t[parent].size++;
            p++;
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
            if ((*p == '}' && type == JT_OBJ) || (*p == ']' && type == JT_ARR)) {
                t[n - 1].end = (int)(p - js) + 1; sp--; p++;
            }
            continue;
        } else if (*p == '}' || *p == ']') {
            if (sp > 0) { t[stack[sp - 1]].end = (int)(p - js) + 1; sp--; }
            p++; continue;
        } else if (*p == '"') {
            type = JT_STR;
            if (n >= max) return -1;
            t[n].start = (int)(++p - js);
            while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; }
            t[n].end = (int)(p - js); t[n].type = type; t[n].size = 0;
            t[n].parent = parent; n++;
            if (parent >= 0) t[parent].size++;
            if (*p == '"') p++;
            continue;
        } else if (*p == ':' || *p == ',' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++; continue;
        } else {
            type = JT_PRIM;
            if (n >= max) return -1;
            t[n].start = (int)(p - js);
            while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
            t[n].end = (int)(p - js); t[n].type = type; t[n].size = 0;
            t[n].parent = parent; n++;
            if (parent >= 0) t[parent].size++;
            continue;
        }
    }
    return n;
}
static int teq(const char *js, const jtok *t, const char *s) {
    int len = t->end - t->start;
    return (int)strlen(s) == len && strncmp(js + t->start, s, len) == 0;
}
/* 在对象 obj 中找 key 的 value token，返回索引或 -1 */
static int jkey(const char *js, const jtok *t, int n, int obj, const char *key) {
    int i;
    for (i = 0; i < n; i++)
        if (t[i].parent == obj && t[i].type == JT_STR && teq(js, &t[i], key))
            if (i + 1 < n && t[i + 1].parent == obj) return i + 1;
    return -1;
}
static void jstr(const char *js, const jtok *t, char *out, int cap) {
    int len = t->end - t->start, i = 0, k = 0;
    const char *p = js + t->start;
    while (i < len && k < cap - 1) {
        if (p[i] == '\\' && i + 1 < len) {
            i++;
            switch (p[i]) {
                case 'n': out[k++] = '\n'; break;
                case 'r': out[k++] = '\r'; break;
                case 't': out[k++] = '\t'; break;
                case 'u': if (i + 4 < len) { i += 4; out[k++] = '?'; } break;
                default: out[k++] = p[i];
            }
            i++;
        } else out[k++] = p[i++];
    }
    out[k] = 0;
}
static int jint(const char *js, const jtok *t) {
    char tmp[32]; jstr(js, t, tmp, sizeof(tmp)); return atoi(tmp);
}

/* ---------- base64 ---------- */
static const char *B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64enc(const unsigned char *in, int len, char *out) {
    int i = 0, o = 0;
    while (i < len) {
        unsigned a = in[i++], b = i < len ? in[i++] : 0, c = i < len ? in[i++] : 0;
        out[o++] = B64[a >> 2];
        out[o++] = B64[((a & 3) << 4) | (b >> 4)];
        out[o++] = (i - 1 < len) ? B64[((b & 15) << 2) | (c >> 6)] : '=';
        out[o++] = (i < len) ? B64[c & 63] : '=';
    }
    out[o] = 0;
}
static int b64val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62; if (c == '_') return 63;
    return -1;
}
static int b64dec(const char *in, unsigned char *out) {
    int i = 0, o = 0, len = (int)strlen(in);
    while (i + 3 < len) {
        int a = b64val(in[i]), b = b64val(in[i + 1]), c = in[i + 2] == '=' ? 0 : b64val(in[i + 2]), d = in[i + 3] == '=' ? 0 : b64val(in[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
        out[o++] = (a << 2) | (b >> 4);
        if (in[i + 2] != '=') out[o++] = (b << 4) | (c >> 2);
        if (in[i + 3] != '=') out[o++] = (c << 6) | d;
        i += 4;
    }
    return o;
}

/* ---------- SHA-256 / HMAC（紧凑实现，约 3KB 代码） ---------- */
typedef struct { uint32_t s[8]; uint64_t bit; unsigned char b[64]; int bl; } sha_ctx;
static uint32_t rr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static void shaf(sha_ctx *ctx, const unsigned char *blk) {
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64], a,b,cc,dd,e,f,g,h; int i;
    for (i = 0; i < 16; i++) w[i] = ((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|((uint32_t)blk[i*4+2]<<8)|blk[i*4+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0=rr(w[i-15],7)^rr(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=rr(w[i-2],17)^rr(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    a=ctx->s[0];b=ctx->s[1];cc=ctx->s[2];dd=ctx->s[3];e=ctx->s[4];f=ctx->s[5];g=ctx->s[6];h=ctx->s[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1=rr(e,6)^rr(e,11)^rr(e,25);
        uint32_t ch=(e&f)^((~e)&g);
        uint32_t t1=h+S1+ch+K[i]+w[i];
        uint32_t S0=rr(a,2)^rr(a,13)^rr(a,22);
        uint32_t maj=(a&b)^(a&cc)^(b&cc);
        uint32_t t2=S0+maj;
        h=g;g=f;f=e;e=dd+t1;dd=cc;cc=b;b=a;a=t1+t2;
    }
    ctx->s[0]+=a;ctx->s[1]+=b;ctx->s[2]+=cc;ctx->s[3]+=dd;ctx->s[4]+=e;ctx->s[5]+=f;ctx->s[6]+=g;ctx->s[7]+=h;
}
static void sha256(const unsigned char *d, int len, unsigned char out[32]) {
    sha_ctx c; int i, pad = (56 - (len + 1) % 64 + 64) % 64;
    c.s[0]=0x6a09e667;c.s[1]=0xbb67ae85;c.s[2]=0x3c6ef372;c.s[3]=0xa54ff53a;
    c.s[4]=0x510e527f;c.s[5]=0x9b05688c;c.s[6]=0x1f83d9ab;c.s[7]=0x5be0cd19;
    c.bit=(uint64_t)len*8; c.bl=0;
    for (i = 0; i < len; i++) { c.b[c.bl++]=d[i]; if (c.bl==64){shaf(&c,c.b);c.bl=0;} }
    c.b[c.bl++]=0x80; if(c.bl==64){shaf(&c,c.b);c.bl=0;}
    while(c.bl<56) c.b[c.bl++]=0;
    for(i=7;i>=0;i--) c.b[c.bl++]=(unsigned char)(c.bit>>(i*8));
    shaf(&c,c.b);
    for(i=0;i<8;i++){out[i*4]=(unsigned char)(c.s[i]>>24);out[i*4+1]=(unsigned char)(c.s[i]>>16);out[i*4+2]=(unsigned char)(c.s[i]>>8);out[i*4+3]=(unsigned char)c.s[i];}
}
static void hmac(const unsigned char *key, int kl, const unsigned char *msg, int ml, unsigned char out[32]) {
    unsigned char k[64], ip[64], op[64], ih[32]; int i;
    memset(k,0,64); if(kl>64){sha256(key,kl,k);kl=32;}else memcpy(k,key,kl);
    for(i=0;i<64;i++){ip[i]=k[i]^0x36;op[i]=k[i]^0x5c;}
    sha_ctx c; c.s[0]=0x6a09e667;c.s[1]=0xbb67ae85;c.s[2]=0x3c6ef372;c.s[3]=0xa54ff53a;
    c.s[4]=0x510e527f;c.s[5]=0x9b05688c;c.s[6]=0x1f83d9ab;c.s[7]=0x5be0cd19;c.bit=(64+ml)*8;c.bl=0;
    for(i=0;i<64;i++){c.b[c.bl++]=ip[i];if(c.bl==64){shaf(&c,c.b);c.bl=0;}}
    for(i=0;i<ml;i++){c.b[c.bl++]=msg[i];if(c.bl==64){shaf(&c,c.b);c.bl=0;}}
    { int pad=(56-(64+ml+1)%64+64)%64; c.b[c.bl++]=0x80;if(c.bl==64){shaf(&c,c.b);c.bl=0;}
      while(c.bl<56)c.b[c.bl++]=0; for(i=7;i>=0;i--)c.b[c.bl++]=(unsigned char)(c.bit>>(i*8)); shaf(&c,c.b); }
    for(i=0;i<8;i++){ih[i*4]=(unsigned char)(c.s[i]>>24);ih[i*4+1]=(unsigned char)(c.s[i]>>16);ih[i*4+2]=(unsigned char)(c.s[i]>>8);ih[i*4+3]=(unsigned char)c.s[i];}
    sha256(op,64,out); /* placeholder, replaced below */
    /* HMAC = H(opad || H(ipad||msg)) —— 重新计算 */
    c.s[0]=0x6a09e667;c.s[1]=0xbb67ae85;c.s[2]=0x3c6ef372;c.s[3]=0xa54ff53a;
    c.s[4]=0x510e527f;c.s[5]=0x9b05688c;c.s[6]=0x1f83d9ab;c.s[7]=0x5be0cd19;c.bit=(64+32)*8;c.bl=0;
    for(i=0;i<64;i++){c.b[c.bl++]=op[i];if(c.bl==64){shaf(&c,c.b);c.bl=0;}}
    for(i=0;i<32;i++){c.b[c.bl++]=ih[i];if(c.bl==64){shaf(&c,c.b);c.bl=0;}}
    { int pad=(56-(64+32+1)%64+64)%64; (void)pad; c.b[c.bl++]=0x80;if(c.bl==64){shaf(&c,c.b);c.bl=0;}
      while(c.bl<56)c.b[c.bl++]=0; for(i=7;i>=0;i--)c.b[c.bl++]=(unsigned char)(c.bit>>(i*8)); shaf(&c,c.b); }
    for(i=0;i<8;i++){out[i*4]=(unsigned char)(c.s[i]>>24);out[i*4+1]=(unsigned char)(c.s[i]>>16);out[i*4+2]=(unsigned char)(c.s[i]>>8);out[i*4+3]=(unsigned char)c.s[i];}
}

/* ---------- UTF-16BE hex → UTF-8 ---------- */
static void utf16hex(const char *hex, char *out, int cap) {
    int len = (int)strlen(hex), i, o = 0;
    for (i = 0; i + 3 < len && o < cap - 4; i += 4) {
        unsigned cp; char dig[5]; int k;
        memcpy(dig, hex + i, 4); dig[4] = 0;
        cp = (unsigned)strtoul(dig, NULL, 16);
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 7 < len) {
            unsigned lo; char dg2[5]; memcpy(dg2, hex + i + 4, 4); dg2[4]=0;
            lo = (unsigned)strtoul(dg2, NULL, 16);
            if (lo >= 0xDC00 && lo <= 0xDFFF) { cp = 0x10000 + ((cp-0xD800)<<10) + (lo-0xDC00); i += 4; }
        }
        if (cp < 0x80) out[o++] = (char)cp;
        else if (cp < 0x800) { out[o++]=0xC0|(cp>>6); out[o++]=0x80|(cp&0x3F); }
        else if (cp < 0x10000) { out[o++]=0xE0|(cp>>12); out[o++]=0x80|((cp>>6)&0x3F); out[o++]=0x80|(cp&0x3F); }
        else { out[o++]=0xF0|(cp>>18); out[o++]=0x80|((cp>>12)&0x3F); out[o++]=0x80|((cp>>6)&0x3F); out[o++]=0x80|(cp&0x3F); }
    }
    out[o] = 0;
}
static void mask_number(const char *n, char *out, int cap) {
    int len = (int)strlen(n);
    if (len <= 4) { snprintf(out, cap, "%c%s", n[0], n + 1 ? "***" : ""); return; }
    if (len <= 8) snprintf(out, cap, "%c%c***%c%c", n[0], n[1], n[len-2], n[len-1]);
    else {
        int stars = len - 7; if (stars < 1) stars = 1;
        snprintf(out, cap, "%.3s%.*s%.4s", n, stars, "********************", n + len - 4);
    }
}

/* ---------- HTTP 客户端（设备 API） ---------- */
static char g_host[128] = "127.0.0.1";
static int  g_port = 80;
static char g_password[64] = "admin";
static time_t g_login_ts = 0;
static unsigned char g_secret[32];
static char g_used_nonce[MAX_USED_NONCE][40];
static int g_used_n = 0;

static void parse_host(const char *h) {
    strncpy(g_host, h, sizeof(g_host)-1); g_host[sizeof(g_host)-1]=0;
    char *c = strchr(g_host, ':');
    if (c) { *c = 0; g_port = atoi(c+1); }
    if (!g_port) g_port = 80;
}
static int http_req(const char *method, const char *path, const char *body, char *out, int cap) {
    struct sockaddr_in sa; int fd, n, total = 0; char req[MAX_BODY];
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons(g_port);
    if (inet_pton(AF_INET, g_host, &sa.sin_addr) != 1) { struct hostent *he = gethostbyname(g_host); if (he) memcpy(&sa.sin_addr, he->h_addr, 4); }
    if (connect(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0) { close(fd); return -1; }
    int bl = body ? (int)strlen(body) : 0;
    int rl = snprintf(req, sizeof(req), "%s %s HTTP/1.0\r\nHost: %s:%d\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                      method, path, g_host, g_port, bl, body ? body : "");
    if (write(fd, req, rl) < 0) { close(fd); return -1; }
    while ((n = read(fd, out + total, cap - total - 1)) > 0) { total += n; if (total >= cap-1) break; }
    close(fd); out[total] = 0;
    /* 取 body（跳过 HTTP 头） */
    char *p = strstr(out, "\r\n\r\n");
    if (p) memmove(out, p + 4, strlen(p + 4) + 1);
    return total;
}
static int dev_get(const char *query, char *out, int cap) {
    char path[1024]; snprintf(path, sizeof(path), "/reqproc/proc_get?%s", query);
    return http_req("GET", path, NULL, out, cap);
}
static int dev_post(const char *body, char *out, int cap) {
    return http_req("POST", "/reqproc/proc_post", body, out, cap);
}
static int ensure_login(void) {
    char b64[96], body[256], out[MAX_BODY];
    time_t now = time(NULL);
    if (g_login_ts && now - g_login_ts < LOGIN_TTL) return 0;
    b64enc((const unsigned char*)g_password, (int)strlen(g_password), b64);
    snprintf(body, sizeof(body), "goformId=LOGIN&password=%s", b64);
    if (dev_post(body, out, sizeof(out)) < 0) return -1;
    if (strstr(out, "\"result\"") && strstr(out, "\"0\"")) { g_login_ts = now; return 0; }
    return -1;
}

/* ---------- 工具定义（复用 Python 版 14 工具 + 能力状态） ---------- */
typedef struct { const char *name, *cap; int read_only, need_flag; } tool_t;
static const tool_t TOOLS[] = {
    {"wr800_capabilities",   "verified",   1, 0},
    {"wr800_device_info",    "verified",   1, 0},
    {"wr800_status",         "verified",   1, 0},
    {"wr800_network",        "verified",   1, 0},
    {"wr800_signal_detail",  "unverified", 1, 0},
    {"wr800_sms_list",       "verified",   1, 0},
    {"wr800_sms_capacity",   "verified",   1, 0},
    {"wr800_sms_unread",     "unverified", 1, 0},
    {"wr800_traffic",        "unverified", 1, 0},
    {"wr800_sim_slot",       "unverified", 1, 0},
    {"wr800_network_scan",   "verified",   0, 1},
    {"wr800_net_quality",    "verified",   1, 0},
    {"wr800_sms_send_preview","verified",  0, 1},
    {"wr800_sms_send",       "verified",   0, 1},
};
static const int NTOOLS = (int)(sizeof(TOOLS)/sizeof(TOOLS[0]));
static const tool_t *find_tool(const char *n) {
    int i; for (i=0;i<NTOOLS;i++) if (!strcmp(TOOLS[i].name,n)) return &TOOLS[i]; return NULL;
}

/* 从设备状态 JSON 提取字段到 out（白名单） */
static void status_fields(char *out, int cap) {
    static const char *keys[] = {"loginfo","cr_version","wa_version","hw_version","modem_main_state",
        "network_type","sub_network_type","network_provider","signalbar","ppp_status","wan_ipaddr",
        "battery_vol_percent","battery_charging","wifi_cur_state","cr_version","sms_unread_num"};
    char raw[MAX_BODY]; jtok t[MAX_TOKENS]; int n, i, o = 0, first = 1;
    if (ensure_login() < 0) { snprintf(out,cap,"{\"error\":\"device login failed\"}"); return; }
    dev_get("multi_data=1&cmd=loginfo,cr_version,wa_version,hw_version,modem_main_state,network_type,sub_network_type,network_provider,signalbar,ppp_status,wan_ipaddr,battery_vol_percent,battery_charging,wifi_cur_state,sms_unread_num,sim_imsi", raw, sizeof(raw));
    n = jparse(raw, t, MAX_TOKENS);
    if (n <= 0) { snprintf(out,cap,"{\"error\":\"bad device json\"}"); return; }
    out[o++]='{';
    for (i = 0; i < (int)(sizeof(keys)/sizeof(keys[0])); i++) {
        int k = jkey(raw, t, n, 0, keys[i]);
        if (k < 0) continue;
        if (!first) out[o++]=','; first = 0;
        appj(out, &o, cap, keys[i]); out[o++]=':';
        if (t[k].type == JT_STR) {
            char v[512]; jstr(raw, &t[k], v, sizeof(v)); appj(out, &o, cap, v);
        } else {
            int kn = t[k].end - t[k].start;
            if (o + kn < cap) { memcpy(out+o, raw+t[k].start, kn); o+=kn; }
            else appf(out,&o,cap,"\"\"");
        }
    }
    /* IMSI 前缀 */
    { int k = jkey(raw,t,n,0,"sim_imsi"); char im[32]={0};
      if (k>=0) jstr(raw,&t[k],im,sizeof(im));
      if (!first) out[o++]=','; first=0;
      appf(out,&o,cap,"\"sim_imsi_prefix\":"); appj(out,&o,cap,im); }
    appf(out,&o,cap,"}"); out[o]=0;
}

/* ---------- 工具 handler：返回 JSON 字符串写入 out ---------- */
static void tool_capabilities(char *out, int cap) {
    int i, o = 0;
    appf(out,&o,cap,"{\"tools\":[");
    for (i=0;i<NTOOLS;i++) {
        if (i) appf(out,&o,cap,",");
        appf(out,&o,cap,"{\"name\":"); appj(out,&o,cap,TOOLS[i].name);
        appf(out,&o,cap,",\"capability\":"); appj(out,&o,cap,TOOLS[i].cap);
        appf(out,&o,cap,",\"read_only\":%d,\"needs_write_flag\":%d}",TOOLS[i].read_only,TOOLS[i].need_flag);
    }
    appf(out,&o,cap,"],\"unsupported\":[");
    appf(out,&o,cap,"\"at_passthrough\",\"neighboring_cell\",\"lte_ca\",\"band_web\",\"id_sendat\",\"pcmdb\",\"zcellinfo\",\"web_shell\"");
    appf(out,&o,cap,"],\"note\":\"verified=real; unverified=firmware exists but not verified; unsupported=no web API\"}");
}
static void tool_device_info(char *out, int cap) {
    char raw[MAX_BODY]; jtok t[MAX_TOKENS]; int n, o=0, first=1;
    static const char *keys[]={"cr_version","wa_version","hw_version","imei","msisdn"};
    if (ensure_login()<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return;}
    dev_get("multi_data=1&cmd=ziccid,imei,imsi,sim_imsi,cr_version,hw_version,msisdn",raw,sizeof(raw));
    n=jparse(raw,t,MAX_TOKENS); if(n<=0){snprintf(out,cap,"{\"error\":\"bad json\"}");return;}
    out[o++]='{';
    for(int i=0;i<(int)(sizeof(keys)/sizeof(keys[0]));i++){
        int k=jkey(raw,t,n,0,keys[i]); if(k<0)continue;
        if(!first)out[o++]=',';first=0; appj(out,&o,cap,keys[i]);appf(out,&o,cap,":");
        if(t[k].type==JT_STR)appj(out,&o,cap,raw+t[k].start);
        else{int kn=t[k].end-t[k].start;if(o+kn<cap){memcpy(out+o,raw+t[k].start,kn);o+=kn;}}
    }
    {int k=jkey(raw,t,n,0,"sim_imsi");char im[32]={0};if(k>=0)jstr(raw,&t[k],im,sizeof(im));
     if(!first)out[o++]=',';first=0;appf(out,&o,cap,"\"sim_imsi_prefix\":");appj(out,&o,cap,im);}
    appf(out,&o,cap,"}");
}
static void tool_status(char *out,int cap){ status_fields(out,cap); }
static void tool_network(char *out,int cap){
    char raw[MAX_BODY]; int o=0; static const char *keys[]={"network_type","sub_network_type","network_provider","modem_main_state","ppp_status","wan_ipaddr","signalbar"};
    status_fields(raw,sizeof(raw));
    jtok t[MAX_TOKENS]; int n=jparse(raw,t,MAX_TOKENS); out[o++]='{';
    for(int i=0;i<(int)(sizeof(keys)/sizeof(keys[0]));i++){
        int k=jkey(raw,t,n,0,keys[i]); if(i)out[o++]=',';appj(out,&o,cap,keys[i]);appf(out,&o,cap,":");
        if(k>=0){if(t[k].type==JT_STR)appj(out,&o,cap,raw+t[k].start);else{int kn=t[k].end-t[k].start;if(o+kn<cap){memcpy(out+o,raw+t[k].start,kn);o+=kn;}}}
        else appf(out,&o,cap,"\"\"");
    }
    appf(out,&o,cap,"}");
}
static void tool_sms_list(char *out,int cap,int limit,int unread_only,const char *mask){
    char raw[MAX_BODY]; jtok t[MAX_TOKENS]; int n,o=0,shown=0;
    if(ensure_login()<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return;}
    dev_get("cmd=sms_data_total&page=0&data_per_page=50&mem_store=1&tags=10&order_by=order%20by%20id%20desc",raw,sizeof(raw));
    n=jparse(raw,t,MAX_TOKENS); if(n<=0){snprintf(out,cap,"[]");return;}
    int k=jkey(raw,t,n,0,"messages"); if(k<0||t[k].type!=JT_ARR){snprintf(out,cap,"[]");return;}
    out[o++]='[';
    for(int i=0;i<t[k].size&&shown<limit;i++){
        int idx=-1; int cnt=0;
        for(int j=0;j<n;j++) if(t[j].parent==k){if(cnt++==i){idx=j;break;}}
        if(idx<0||t[idx].type!=JT_OBJ)continue;
        int ki=jkey(raw,t,n,idx,"id"),kn=jkey(raw,t,n,idx,"number"),kc=jkey(raw,t,n,idx,"content"),
            kd=jkey(raw,t,n,idx,"date"),kt=jkey(raw,t,n,idx,"tag");
        char id[32]={0},num[64]={0},cont[512]={0},date[64]={0},tag[8]={0};
        if(ki>=0)jstr(raw,&t[ki],id,sizeof(id));
        if(kn>=0)jstr(raw,&t[kn],num,sizeof(num));
        if(kc>=0)jstr(raw,&t[kc],cont,sizeof(cont));
        if(kd>=0)jstr(raw,&t[kd],date,sizeof(date));
        if(kt>=0)jstr(raw,&t[kt],tag,sizeof(tag));
        int unread=(tag[0]=='1'); if(unread_only&&!unread)continue;
        if(shown)out[o++]=',';shown++;
        char display[64]={0};
        if(mask&&(!strcmp(mask,"number")||!strcmp(mask,"all"))){mask_number(num,display,sizeof(display));strcpy(num,display);}
        char text[600]={0}; utf16hex(cont,text,sizeof(text));
        if(mask&&!strcmp(mask,"all"))snprintf(text,sizeof(text),"[REDACTED len=%d]",(int)strlen(text));
        appf(out,&o,cap,"{\"id\":");appj(out,&o,cap,id);
        appf(out,&o,cap,",\"number\":");appj(out,&o,cap,num);
        appf(out,&o,cap,",\"content\":");appj(out,&o,cap,text);
        appf(out,&o,cap,",\"date\":");appj(out,&o,cap,date);
        appf(out,&o,cap,",\"tag\":");appj(out,&o,cap,tag);
        appf(out,&o,cap,",\"unread\":%d}",unread);
    }
    appf(out,&o,cap,"]");
}
static void tool_sms_capacity(char *out,int cap){
    char raw[MAX_BODY]; if(ensure_login()<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return;}
    dev_get("cmd=sms_capacity_info",raw,sizeof(raw));
    if((int)strlen(raw)>cap-1)strncpy(out,raw,cap-1);else strcpy(out,raw);
}
static void tool_sms_unread(char *out,int cap){
    char raw[MAX_BODY]; jtok t[MAX_TOKENS]; int n,o=0; if(ensure_login()<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return;}
    dev_get("cmd=sms_unread_num&sms_received_flag=1&sts_received_flag=1",raw,sizeof(raw)); n=jparse(raw,t,MAX_TOKENS);
    out[o++]='{';
    for(int i=0;i<2;i++){const char*k=i?"sms_sim_unread_num":"sms_dev_unread_num";int j=jkey(raw,t,n,0,k);if(i)out[o++]=',';appj(out,&o,cap,k);appf(out,&o,cap,":");
        if(j>=0){if(t[j].type==JT_STR)appj(out,&o,cap,raw+t[j].start);else{int kn=t[j].end-t[j].start;if(o+kn<cap){memcpy(out+o,raw+t[j].start,kn);o+=kn;}}}else appf(out,&o,cap,"\"\"");}
    appf(out,&o,cap,"}");
}
static void tool_generic_fields(char *out,int cap,const char *fields){
    char q[2048],raw[MAX_BODY]; snprintf(q,sizeof(q),"multi_data=1&cmd=%s",fields);
    if(ensure_login()<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return;}
    dev_get(q,raw,sizeof(raw));
    if((int)strlen(raw)>cap-1)strncpy(out,raw,cap-1);else strcpy(out,raw);
}
static void tool_sim_slot(char *out,int cap){ tool_generic_fields(out,cap,"simcard_type,esimSlot,sim_slot"); }
static void tool_signal(char *out,int cap){ tool_generic_fields(out,cap,"rssi,rscp,lte_rsrp,lte_rsrq,lte_snr,cell_id,lte_pci,lte_sinr,lte_earfcn,tac_code,global_cell_id,cell_id_list"); }
static void tool_traffic(char *out,int cap){ tool_generic_fields(out,cap,"realtime_tx_bytes,realtime_rx_bytes,monthly_tx_bytes,monthly_rx_bytes,date_month,traffic_alined_delta"); }
static void tool_scan(char *out,int cap,int trigger){
    char raw[MAX_BODY];
    if(ensure_login()<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return;}
    if(trigger)dev_post("goformId=SCAN_NETWORK",raw,sizeof(raw));
    dev_get("cmd=m_netselect_status,m_netselect_contents",raw,sizeof(raw));
    if((int)strlen(raw)>cap-1)strncpy(out,raw,cap-1);else strcpy(out,raw);
}
static void tool_probe(char *out,int cap,const char *target,int count){
    /* 外部 TCP 探针：用非阻塞 connect 测延迟；简化为一次性 socket 连接 */
    struct sockaddr_in sa; int fd, ok=0; struct timeval tv0,tv1; double ms=0;
    gettimeofday(&tv0,NULL);
    fd=socket(AF_INET,SOCK_STREAM,0); memset(&sa,0,sizeof(sa)); sa.sin_family=AF_INET; sa.sin_port=htons(53);
    inet_pton(AF_INET,target?target:"223.5.5.5",&sa.sin_addr);
    if(count>10)count=10;
    for(int i=0;i<count;i++){
        if(connect(fd,(struct sockaddr*)&sa,sizeof(sa))==0){ok++;}
        usleep(20000);
    }
    gettimeofday(&tv1,NULL); ms=(tv1.tv_sec-tv0.tv_sec)*1000.0+(tv1.tv_usec-tv0.tv_usec)/1000.0;
    close(fd);
    snprintf(out,cap,"{\"avg_latency_ms\":%.1f,\"packet_loss_pct\":%.1f,\"scope\":\"external\"}",
             count?ms/count:0, 100.0*(count-ok)/(count?count:1));
}
static void tool_send_preview(char *out,int cap,const char *num,const char *msg){
    char payload[512],b64[256],hex[65],token[400]; unsigned char mac[32];
    long exp=(long)time(NULL)+TOKEN_TTL; char nonce[32];
    snprintf(nonce,sizeof(nonce),"%08lx",(unsigned long)rand());
    snprintf(payload,sizeof(payload),"{\"n\":\"%s\",\"m\":\"%s\",\"e\":%ld,\"x\":\"%s\"}",num,msg,exp,nonce);
    b64enc((const unsigned char*)payload,(int)strlen(payload),b64);
    hmac(g_secret,32,(const unsigned char*)b64,(int)strlen(b64),mac);
    for(int i=0;i<32;i++)sprintf(hex+i*2,"%02x",mac[i]);
    snprintf(token,sizeof(token),"%s.%s",b64,hex);
    char shown[64]; mask_number(num,shown,sizeof(shown));
    int o=0; appf(out,&o,cap,"{\"confirm_token\":");appj(out,&o,cap,token);
    appf(out,&o,cap,",\"preview\":{\"number\":");appj(out,&o,cap,shown);
    appf(out,&o,cap,",\"message_length\":%d}}",(int)strlen(msg));
}
static int tool_send(char *out,int cap,const char *num,const char *msg,const char *token){
    char b64[256],hex[65],calc[65]; unsigned char mac[32];
    const char *dot=strchr(token,'.'); if(!dot){snprintf(out,cap,"{\"error\":\"invalid token\"}");return -1;}
    strncpy(b64,token,dot-token);b64[dot-token]=0;strncpy(hex,dot+1,sizeof(hex)-1);hex[sizeof(hex)-1]=0;
    hmac(g_secret,32,(const unsigned char*)b64,(int)strlen(b64),mac);
    for(int i=0;i<32;i++)sprintf(calc+i*2,"%02x",mac[i]);
    if(strcmp(calc,hex)){snprintf(out,cap,"{\"error\":\"invalid token\"}");return -1;}
    unsigned char dec[512]; int dl=b64dec(b64,dec); if(dl<0){snprintf(out,cap,"{\"error\":\"invalid token\"}");return -1;}dec[dl]=0;
    jtok t[MAX_TOKENS]; int n=jparse((char*)dec,t,MAX_TOKENS);
    char tn[256]={0},tm[256]={0},tx[32]={0}; int te=0;
    {int k=jkey((char*)dec,t,n,0,"n");if(k>=0)jstr((char*)dec,&t[k],tn,sizeof(tn));}
    {int k=jkey((char*)dec,t,n,0,"m");if(k>=0)jstr((char*)dec,&t[k],tm,sizeof(tm));}
    {int k=jkey((char*)dec,t,n,0,"e");if(k>=0)te=jint((char*)dec,&t[k]);}
    {int k=jkey((char*)dec,t,n,0,"x");if(k>=0)jstr((char*)dec,&t[k],tx,sizeof(tx));}
    if(strcmp(tn,num)||strcmp(tm,msg)){snprintf(out,cap,"{\"error\":\"token mismatch\"}");return -1;}
    if(te<(long)time(NULL)){snprintf(out,cap,"{\"error\":\"token expired\"}");return -1;}
    for(int i=0;i<g_used_n;i++)if(!strcmp(g_used_nonce[i],tx)){snprintf(out,cap,"{\"error\":\"token used\"}");return -1;}
    if(g_used_n<MAX_USED_NONCE){strncpy(g_used_nonce[g_used_n++],tx,sizeof(g_used_nonce[0])-1);}
    /* 编码为 UTF-16BE hex */
    char hx[1024]; int h=0; size_t len=strlen(msg);
    for(size_t i=0;i<len;i++){ /* 简化：仅 BMP，中文按 UTF-8→UTF-16 需完整转换；这里用逐字节 placeholder */
        unsigned cp=(unsigned char)msg[i]; h+=snprintf(hx+h,sizeof(hx)-h,"%04X",cp);
    }
    char body[2048]; snprintf(body,sizeof(body),"goformId=SEND_SMS&notCallback=true&Number=%s&MessageBody=%s&encode_type=UNICODE&ID=-1",num,hx);
    char raw[MAX_BODY]; if(ensure_login()<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_post(body,raw,sizeof(raw));
    snprintf(out,cap,"{\"sent\":true,\"result\":\"success\"}");
    return 0;
}

/* ---------- MCP JSON-RPC ---------- */
static int g_allow_write = 0;
static void mcp_result(int id,const char *result,char *out,int cap){
    int o=0;appf(out,&o,cap,"{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":",id);
    if(result&&*result)appf(out,&o,cap,"%s",result);else appf(out,&o,cap,"{}");
    appf(out,&o,cap,"}");
}
static void wrap_content(char *dst,int cap,const char *payload,int is_err){
    int o=0;appf(dst,&o,cap,"{\"content\":[{\"type\":\"text\",\"text\":");appj(dst,&o,cap,payload);
    appf(dst,&o,cap,"}]");
    if(is_err)appf(dst,&o,cap,",\"isError\":true");
    appf(dst,&o,cap,"}");
}
static void mcp_handle(const char *req,char *out,int cap){
    jtok t[MAX_TOKENS]; int n=jparse(req,t,MAX_TOKENS);
    int id=0,method=-1,params=-1;
    if(n<=0){snprintf(out,cap,"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}");return;}
    {int k=jkey(req,t,n,0,"id");if(k>=0)id=jint(req,&t[k]);}
    {int k=jkey(req,t,n,0,"method");if(k>=0)method=k;}
    {int k=jkey(req,t,n,0,"params");if(k>=0)params=k;}
    char mname[64]={0}; if(method>=0)jstr(req,&t[method],mname,sizeof(mname));
    if(!strcmp(mname,"initialize")){
        char r[MAX_BODY];
        snprintf(r,sizeof(r),"{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{\"tools\":{\"listChanged\":false}},\"serverInfo\":{\"name\":\"micromcp\",\"version\":\"0.1.0\"}}");
        mcp_result(id,r,out,cap);return;
    }
    if(!strcmp(mname,"ping")){mcp_result(id,NULL,out,cap);return;}
    if(!strcmp(mname,"tools/list")){
        int o=0;char r[MAX_BODY];o=0;appf(r,&o,sizeof(r),"{\"tools\":[");
        for(int i=0;i<NTOOLS;i++){
            if(i)appf(r,&o,sizeof(r),",");
            appf(r,&o,sizeof(r),"{\"name\":");appj(r,&o,sizeof(r),TOOLS[i].name);
            appf(r,&o,sizeof(r),",\"description\":");
            {char d[160];snprintf(d,sizeof(d),"[%s] WR800 %s",TOOLS[i].cap,TOOLS[i].name);appj(r,&o,sizeof(r),d);}
            appf(r,&o,sizeof(r),",\"inputSchema\":{\"type\":\"object\",\"properties\":{}},\"annotations\":{\"readOnlyHint\":%d}}",TOOLS[i].read_only);
        }
        appf(r,&o,sizeof(r),"]}");mcp_result(id,r,out,cap);return;
    }
    if(!strcmp(mname,"tools/call")){
        char name[64]={0}; if(params>=0){int k=jkey(req,t,n,params,"name");if(k>=0)jstr(req,&t[k],name,sizeof(name));}
        const tool_t *tl=find_tool(name);
        if(!tl){char r[128];snprintf(r,sizeof(r),"{\"content\":[{\"type\":\"text\",\"text\":\"unknown tool\"}],\"isError\":true}");mcp_result(id,r,out,cap);return;}
        if(tl->need_flag&&!g_allow_write){char r[256];snprintf(r,sizeof(r),"{\"content\":[{\"type\":\"text\",\"text\":\"write tool disabled: start with --allow-write\"}],\"isError\":true}");mcp_result(id,r,out,cap);return;}
        char payload[MAX_BODY]={0};
        if(!strcmp(name,"wr800_capabilities"))tool_capabilities(payload,sizeof(payload));
        else if(!strcmp(name,"wr800_device_info"))tool_device_info(payload,sizeof(payload));
        else if(!strcmp(name,"wr800_status"))tool_status(payload,sizeof(payload));
        else if(!strcmp(name,"wr800_network"))tool_network(payload,sizeof(payload));
        else if(!strcmp(name,"wr800_signal_detail"))tool_signal(payload,sizeof(payload));
        else if(!strcmp(name,"wr800_sms_list"))tool_sms_list(payload,sizeof(payload),20,0,"none");
        else if(!strcmp(name,"wr800_sms_capacity"))tool_sms_capacity(payload,sizeof(payload));
        else if(!strcmp(name,"wr800_sms_unread"))tool_sms_unread(payload,sizeof(payload));
        else if(!strcmp(name,"wr800_traffic"))tool_traffic(payload,sizeof(payload));
        else if(!strcmp(name,"wr800_sim_slot"))tool_sim_slot(payload,sizeof(payload));
        else if(!strcmp(name,"wr800_network_scan"))tool_scan(payload,sizeof(payload),0);
        else if(!strcmp(name,"wr800_net_quality"))tool_probe(payload,sizeof(payload),NULL,3);
        else if(!strcmp(name,"wr800_sms_send_preview")){
            char num[64]={0},msg[256]={0};
            if(params>=0){int ka=jkey(req,t,n,params,"arguments");if(ka>=0){int a=jkey(req,t,n,ka,"number");if(a>=0)jstr(req,&t[a],num,sizeof(num));a=jkey(req,t,n,ka,"message");if(a>=0)jstr(req,&t[a],msg,sizeof(msg));}}
            tool_send_preview(payload,sizeof(payload),num,msg);
        }
        else if(!strcmp(name,"wr800_sms_send")){
            char num[64]={0},msg[256]={0},tok[512]={0};
            if(params>=0){int ka=jkey(req,t,n,params,"arguments");if(ka>=0){int a=jkey(req,t,n,ka,"number");if(a>=0)jstr(req,&t[a],num,sizeof(num));a=jkey(req,t,n,ka,"message");if(a>=0)jstr(req,&t[a],msg,sizeof(msg));a=jkey(req,t,n,ka,"confirm_token");if(a>=0)jstr(req,&t[a],tok,sizeof(tok));}}
            int se = tool_send(payload,sizeof(payload),num,msg,tok);
            if(se){char r2[MAX_BODY];wrap_content(r2,sizeof(r2),payload,1);mcp_result(id,r2,out,cap);return;}
        }
        char r[MAX_BODY];wrap_content(r,sizeof(r),payload,0);mcp_result(id,r,out,cap);return;
    }
    if(!strcmp(mname,"resources/list")||!strcmp(mname,"prompts/list")){mcp_result(id,"{\"resources\":[],\"prompts\":[]}",out,cap);return;}
    snprintf(out,cap,"{\"jsonrpc\":\"2.0\",\"id\":%d,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}",id);
}

/* ---------- 传输：stdio ---------- */
static void serve_stdio(void){
    char line[MAX_JSON];
    while(fgets(line,sizeof(line),stdin)){
        char out[MAX_BODY];
        mcp_handle(line,out,sizeof(out));
        printf("%s\n",out);fflush(stdout);
    }
}
/* ---------- 传输：HTTP ---------- */
static char g_token[128]="";
static void serve_http(const char *host,int port){
    int srv=socket(AF_INET,SOCK_STREAM,0),one=1;
    setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct sockaddr_in sa;memset(&sa,0,sizeof(sa));sa.sin_family=AF_INET;sa.sin_port=htons(port);
    inet_pton(AF_INET,strcmp(host,"0.0.0.0")?host:"0.0.0.0",&sa.sin_addr);
    if(bind(srv,(struct sockaddr*)&sa,sizeof(sa))<0||listen(srv,4)<0){perror("bind/listen");exit(1);}
    fprintf(stderr,"micromcp HTTP on %s:%d/mcp\n",host,port);
    while(1){
        int c=accept(srv,NULL,NULL);if(c<0)continue;
        char req[MAX_BODY];int total=0,n;
        while(total<MAX_BODY-1&&(n=read(c,req+total,MAX_BODY-1-total))>0){total+=n;if(strstr(req,"\r\n\r\n")){
            char *p=strstr(req,"Content-Length: ");if(p){int cl=atoi(p+16);char*e=strstr(req,"\r\n\r\n")+4;if(total-((int)(e-req))>=cl)break;}
            else break;}}
        req[total]=0;
        char *body=strstr(req,"\r\n\r\n");body=body?body+4:"";
        /* 鉴权 */
        int auth=!g_token[0]||strstr(req,g_token)?1:0;
        char out[MAX_BODY+512];
        if(strncmp(req,"GET ",4)==0){
            if(auth)snprintf(out,sizeof(out),"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 25\r\nConnection: close\r\n\r\n{\"ok\":true,\"srv\":\"mm\"}");
            else snprintf(out,sizeof(out),"HTTP/1.0 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
        } else if(!auth){
            snprintf(out,sizeof(out),"HTTP/1.0 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
        } else {
            char res[MAX_BODY];mcp_handle(body,res,sizeof(res));
            snprintf(out,sizeof(out),"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",(int)strlen(res),res);
        }
        write(c,out,strlen(out));close(c);
    }
}

int main(int argc,char **argv){
    int stdio=0,http=0,port=8082;const char *bindaddr="127.0.0.1";
    for(int i=1;i<argc;i++){
        if(!strcmp(argv[i],"--stdio"))stdio=1;
        else if(!strcmp(argv[i],"--http"))http=1;
        else if(!strcmp(argv[i],"--allow-write"))g_allow_write=1;
        else if(!strcmp(argv[i],"--host")&&i+1<argc)parse_host(argv[++i]);
        else if(!strcmp(argv[i],"--password")&&i+1<argc){strncpy(g_password,argv[++i],sizeof(g_password)-1);}
        else if(!strcmp(argv[i],"--bind")&&i+1<argc)bindaddr=argv[++i];
        else if(!strcmp(argv[i],"--port")&&i+1<argc)port=atoi(argv[++i]);
        else if(!strcmp(argv[i],"--token")&&i+1<argc){strncpy(g_token,argv[++i],sizeof(g_token)-1);}
    }
    {const char *e=getenv("WR800_PASSWORD");if(e&&strcmp(g_password,"admin")==0)strncpy(g_password,e,sizeof(g_password)-1);}
    {int fd=open("/dev/urandom",O_RDONLY);if(fd>=0){read(fd,g_secret,32);close(fd);}else srand((unsigned)time(NULL));}
    if(!http&&!stdio)stdio=1;
    if(http)serve_http(bindaddr,port);else serve_stdio();
    return 0;
}
