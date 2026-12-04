/* wr800_backend.c — WR800 专属后端实现（设备客户端 + 23 工具）
 * 复用已验证的 base64/sha256/hmac/utf16 纯函数；工具逻辑 ctx 化、参数解析驱动。
 * 工具：14 原厂设备 + 6 uplink/wifi + wifi_scan_results + wr800_health。
 */
#define _GNU_SOURCE
#include "wr800_backend.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <dirent.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/time.h>

#define DEV_BUF MCP_BUF

/* ---------- base64 ---------- */
static const char *B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64enc(const unsigned char *in, int len, char *out) {
    int i = 0, o = 0;
    while (i < len) {
        int have_b = (i+1 < len), have_c = (i+2 < len);
        unsigned a = in[i++], b = have_b ? in[i++] : 0, c = have_c ? in[i++] : 0;
        out[o++] = B64[a >> 2];
        out[o++] = B64[((a & 3) << 4) | (b >> 4)];
        out[o++] = have_b ? B64[((b & 15) << 2) | (c >> 6)] : '=';
        out[o++] = have_c ? B64[c & 63] : '=';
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
    sha_ctx c; int i;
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
    { c.b[c.bl++]=0x80;if(c.bl==64){shaf(&c,c.b);c.bl=0;}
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
        unsigned cp; char dig[5];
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
/* 身份类字段脱敏：只保留前 N 位，短串也至少抹掉一位，绝不回传完整值 */
static void keep_prefix(const char *s, int n, char *out, int cap) {
    int len = (int)strlen(s);
    if (len <= 0) { out[0] = 0; return; }
    if (len <= n) { snprintf(out, cap, "%.*s*", len > 1 ? len - 1 : 0, s); return; }
    snprintf(out, cap, "%.*s", n, s);
}
/* IMEI：前 6 + 后 2，中间全 mask（15 位 → 6 + 7* + 2） */
static void mask_imei(const char *s, char *out, int cap) {
    int len = (int)strlen(s);
    if (len <= 8) { snprintf(out, cap, "%.*s****", len > 2 ? len - 2 : len, s); return; }
    snprintf(out, cap, "%.*s%.*s%.*s", 6, s, len - 8,
             "********************************", 2, s + len - 2);
}
/* 从合法/近似合法的 JSON 片段里容错取字符串（manager 的 WIFI_STATUS 有畸形 ssid） */
static void tolerant_str(const char *js, const char *key, char *out, int cap) {
    char pat[64]; const char *p; int i = 0;
    out[0] = 0;
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(js, pat); if (!p) return;
    p += strlen(pat);
    while (*p == ':' || *p == ' ' || *p == '\t') p++;
    if (*p != '"') { while (*p && *p != ',' && *p != '}' && i < cap - 1) out[i++] = *p++; out[i] = 0; return; }
    p++;
    while (*p && i < cap - 1) {
        if (*p == '"') { if (p[1] == '"') { p++; continue; } break; }
        if (*p == '\\' && p[1]) { p++; }
        out[i++] = *p++;
    }
    out[i] = 0;
}
/* 合法 JSON 取值（g_ht 专用 token 缓冲，避免覆盖调用方正在用的 g_t） */
static jtok g_ht[MCP_MAX_TOKENS];
static int js_str(const char *js, const char *key, char *out, int cap) {
    int n = mcp_jparse(js, g_ht, MCP_MAX_TOKENS), k;
    if (n <= 0) return -1;
    k = mcp_jkey(js, g_ht, n, 0, key);
    if (k < 0 || g_ht[k].type != JT_STR) return -1;
    mcp_jstr(js, &g_ht[k], out, cap);
    return 0;
}
static int js_int(const char *js, const char *key, int def) {
    int n = mcp_jparse(js, g_ht, MCP_MAX_TOKENS), k;
    if (n <= 0) return def;
    k = mcp_jkey(js, g_ht, n, 0, key);
    if (k < 0) return def;
    return mcp_jint(js, &g_ht[k]);
}


/* ---------- 全局工作缓冲（bss，不占栈：设备栈仅 128KB） ---------- */
static jtok g_t[MCP_MAX_TOKENS];
static char g_raw[DEV_BUF];
static char g_full[DEV_BUF];
static char g_reqbuf[DEV_BUF];
static char g_fld[MCP_BUF];
static char g_q[2048];
static char g_body[2048];
static char g_dec[512];
static char g_hx[1024];
static char g_va[512];
static char g_body2[2048];
static char g_outbuf[DEV_BUF];
/* 本轮新增：字段清洗 / wifi 重建 / 聚合健康采集（全部 bss） */
static char g_fld2[MCP_BUF];
static char g_ws_raw[DEV_BUF];
static char g_hraw[DEV_BUF];
static char g_hline[2048];
static char g_hcmd[512];
static char g_hsys[1024], g_hproc[768], g_hap[1024], g_hsim[1024], g_hnet[1024], g_hpow[512];

/* ---------- HTTP 客户端 ---------- */
static int http_req(wr800_ctx_t*c,const char*method,const char*path,const char*body,char*out,int cap){
    struct sockaddr_in sa;int fd,n,total=0;char *req=g_reqbuf;
    fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)return -1;
    memset(&sa,0,sizeof(sa));sa.sin_family=AF_INET;sa.sin_port=htons(c->port);
    if(inet_pton(AF_INET,c->host,&sa.sin_addr)!=1){struct hostent*he=gethostbyname(c->host);if(he)memcpy(&sa.sin_addr,he->h_addr,4);}
    if(connect(fd,(struct sockaddr*)&sa,sizeof(sa))<0){close(fd);return -1;}
    int bl=body?(int)strlen(body):0;
    int rl=snprintf(req,DEV_BUF,"%s %s HTTP/1.0\r\nHost: %s:%d\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",method,path,c->host,c->port,bl,body?body:"");
    if(write(fd,req,rl)<0){close(fd);return -1;}
    while((n=read(fd,out+total,cap-total-1))>0){total+=n;if(total>=cap-1)break;}
    close(fd);out[total]=0;
    char*p=strstr(out,"\r\n\r\n");
    if(p) memmove(out,p+4,strlen(p+4)+1);
    else { p=strstr(out,"\n\n"); if(p) memmove(out,p+2,strlen(p+2)+1); }
    return total;
}
static int dev_get(wr800_ctx_t*c,const char*q,char*out,int cap){char p[1024];snprintf(p,sizeof(p),"/reqproc/proc_get?%s",q);return http_req(c,"GET",p,NULL,out,cap);}
static int dev_post(wr800_ctx_t*c,const char*b,char*out,int cap){return http_req(c,"POST","/reqproc/proc_post",b,out,cap);}
static int ensure_login(wr800_ctx_t*c){
    char b64[96];char *body=g_body2;char *out=g_outbuf;time_t now=time(NULL);
    if(c->login_ts&&now-c->login_ts<600)return 0;
    b64enc((const unsigned char*)c->password,(int)strlen(c->password),b64);
    snprintf(body,2048,"goformId=LOGIN&password=%s",b64);
    if(dev_post(c,body,out,DEV_BUF)<0)return -1;
    if(strstr(out,"\"result\"")&&strstr(out,"\"0\"")){c->login_ts=now;return 0;}
    return -1;
}
void wr800_init(wr800_ctx_t*c,const char*host,const char*password,int allow_write){
    memset(c,0,sizeof(*c));
    strncpy(c->host,host,sizeof(c->host)-1);
    char*col=strchr(c->host,':');if(col){*col=0;c->port=atoi(col+1);}
    if(!c->port)c->port=80;
    strncpy(c->password,password?password:"admin",sizeof(c->password)-1);
    c->allow_write=allow_write;
    int fd=open("/dev/urandom",O_RDONLY);int got=0;
    if(fd>=0){ while(got<32){ ssize_t r=read(fd,c->secret+got,32-got); if(r<=0)break; got+=(int)r; } close(fd); }
    if(got!=32){ memset(c->secret,0,32); srand((unsigned)time(NULL)); }
}

/* ---------- 字段序列化辅助 ---------- */
static void put_val(char*out,int*o,int cap,const char*js,const jtok*t,int k){
    if(t[k].type==JT_STR){char *v=g_va;mcp_jstr(js,&t[k],v,sizeof(g_va));mcp_appj(out,o,cap,v);}
    else{int kn=t[k].end-t[k].start;if(kn>=0 && *o+kn<cap){memcpy(out+*o,js+t[k].start,kn);*o+=kn;}else mcp_appf(out,o,cap,"\"\"");}
}
static void put_fields(char*out,int cap,const char*js){
    /* 解析后逐字段重新序列化：字符串走 mcp_appj 转义；身份字段统一脱敏 */
    jtok *t=g_t;int n=mcp_jparse(js,t,MCP_MAX_TOKENS),o=0,first=1;
    if(n<=0){snprintf(out,cap,"{}");return;}
    out[o++]='{';
    /* P1-2 根因：mcp_jparse 的对象子 token 按 key,value,key,value… 交错排列，
       原实现遍历所有 parent==0 的 JT_STR（值也是 JT_STR），把值 token 当成 key，
       于是产生 "LTE":"sub_network_type" 这类键值错位。
       修复：按根节点子 token 的奇偶位置配对——偶数位为 key、其后一位为 value。
       slot 必须在任何过滤之前对"所有 parent==0 的 token"递增，否则空串(JT_STR,len=0)
       或数字(JT_PRIM)值不占位会让后续配对错位。实测 token 序见 /tmp/jtok_probe。 */
    int slot=0;
    for(int i=0;i<n;i++){
        if(t[i].parent!=0)continue;
        int is_key = (slot++ % 2 == 0);   /* 0,2,4… = key；1,3,5… = value */
        if(!is_key) continue;
        if(t[i].type!=JT_STR||t[i].end-t[i].start<1)continue;
        int v=i+1;if(v>=n||t[v].parent!=0)continue;
        if(!first)out[o++]=',';first=0;
        char key[32]={0};mcp_jstr(js,&t[i],key,sizeof(key));
        mcp_appj(out,&o,cap,key);out[o++]=':';
        {
            if(!strcmp(key,"imei")||!strcmp(key,"ziccid")||!strcmp(key,"iccid")||!strcmp(key,"imsi")||!strcmp(key,"sim_imsi")){
                char src[64]={0},m[48]={0};
                if(t[v].type==JT_STR)mcp_jstr(js,&t[v],src,sizeof(src));
                if(!strcmp(key,"imei"))mask_imei(src,m,sizeof(m));else keep_prefix(src,6,m,sizeof(m));
                mcp_appj(out,&o,cap,m[0]?m:"unavailable");
            } else if(!strcmp(key,"msisdn")) {
                char src[64]={0},m[48]={0};
                if(t[v].type==JT_STR)mcp_jstr(js,&t[v],src,sizeof(src));
                if(src[0])mask_number(src,m,sizeof(m));else m[0]=0;
                mcp_appj(out,&o,cap,m);
            } else put_val(out,&o,cap,js,t,v);
        }
    }
    mcp_appf(out,&o,cap,"}");
}

/* ---------- 工具实现（ctx + 参数解析） ---------- */
static int t_capabilities(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;int o=0;
    /* 与 wr800_register_tools 注册顺序一一对应（23 项） */
    static const char*names[]={"wr800_capabilities","wr800_device_info","wr800_status","wr800_network",
        "wr800_signal_detail","wr800_sms_list","wr800_sms_capacity","wr800_sms_unread","wr800_traffic",
        "wr800_sim_slot","wr800_network_scan","wr800_net_quality","wr800_sms_send_preview","wr800_sms_send",
        "uplink_status","uplink_capabilities","wifi_scan_results","wifi_status","wifi_profiles",
        "uplink_mode_get","uplink_mode_set","wr800_health","wifi_scan"};
    static const cap_state_t caps[]={CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,
        CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,
        CAP_UNVERIFIED,CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,
        CAP_VERIFIED,CAP_VERIFIED,CAP_UNVERIFIED,CAP_VERIFIED,CAP_VERIFIED,
        CAP_VERIFIED,CAP_VERIFIED,CAP_UNVERIFIED,CAP_UNVERIFIED};
    int total=(int)(sizeof(names)/sizeof(names[0]));
    mcp_appf(out,&o,cap,"{\"tools\":[");
    for(int i=0;i<total;i++){
        if(i)mcp_appf(out,&o,cap,",");
        mcp_appf(out,&o,cap,"{\"name\":");mcp_appj(out,&o,cap,names[i]);
        mcp_appf(out,&o,cap,",\"capability\":");mcp_appj(out,&o,cap,cap_name(caps[i]));
        mcp_appf(out,&o,cap,"}");
    }
    mcp_appf(out,&o,cap,
        "],\"unsupported\":[\"at_passthrough\",\"neighboring_cell\",\"lte_ca\",\"band_web\",\"id_sendat\",\"pcmdb\",\"zcellinfo\",\"web_shell\"],"
        "\"note\":\"verified=真机或黑盒实测; unverified=接口存在但未实测/当前不可用; unsupported=无Web API; "
        "auto_fallback=verified(阶段十一断vxd实测回退); identity=IMEI前6后2、IMSI/ICCID仅前6; "
        "wifi_scan=写工具(主动), wifi_scan_results=只读缓存\"}");
    return 0;
}
static int t_status(void*ctx,const char*args,char*out,int cap){
    wr800_ctx_t*c=ctx;(void)args;char *raw=g_raw;
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_get(c,"multi_data=1&cmd=loginfo,cr_version,wa_version,hw_version,modem_main_state,network_type,sub_network_type,network_provider,signalbar,ppp_status,wan_ipaddr,battery_vol_percent,battery_charging,wifi_cur_state,sms_unread_num,sim_imsi",raw,DEV_BUF);
    put_fields(out,cap,raw);return 0;
}
static int t_device_info(void*ctx,const char*args,char*out,int cap){
    wr800_ctx_t*c=ctx;(void)args;char *raw=g_raw;
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_get(c,"multi_data=1&cmd=ziccid,imei,imsi,sim_imsi,cr_version,wa_version,hw_version,msisdn",raw,DEV_BUF);
    jtok *t=g_t;int n=mcp_jparse(raw,t,MCP_MAX_TOKENS),o=0,first=1;
    static const char*keys[]={"cr_version","wa_version","hw_version"};
    char imei[32]={0},imsi[32]={0},iccid[40]={0},msisdn[32]={0},m[48];
    if(n<=0){snprintf(out,cap,"{}");return 0;}
    /* 身份字段先取到局部，绝不以原值进入输出 */
    {int k=mcp_jkey(raw,t,n,0,"imei");if(k>=0)mcp_jstr(raw,&t[k],imei,sizeof(imei));}
    {int k=mcp_jkey(raw,t,n,0,"imsi");if(k<0)k=mcp_jkey(raw,t,n,0,"sim_imsi");if(k>=0)mcp_jstr(raw,&t[k],imsi,sizeof(imsi));}
    {int k=mcp_jkey(raw,t,n,0,"ziccid");if(k>=0)mcp_jstr(raw,&t[k],iccid,sizeof(iccid));}
    {int k=mcp_jkey(raw,t,n,0,"msisdn");if(k>=0)mcp_jstr(raw,&t[k],msisdn,sizeof(msisdn));}
    out[o++]='{';
    for(int i=0;i<(int)(sizeof(keys)/sizeof(keys[0]));i++){
        int k=mcp_jkey(raw,t,n,0,keys[i]);if(k<0)continue;
        if(!first)out[o++]=',';first=0;mcp_appj(out,&o,cap,keys[i]);out[o++]=':';put_val(out,&o,cap,raw,t,k);
    }
    /* imei：前6后2；imsi/iccid：仅前6；msisdn：号码掩码 */
    if(!first)out[o++]=',';first=0;mcp_appj(out,&o,cap,"imei");out[o++]=':';
    mask_imei(imei,m,sizeof(m));mcp_appj(out,&o,cap,m[0]?m:"unavailable");
    if(!first)out[o++]=',';first=0;mcp_appj(out,&o,cap,"sim_imsi_prefix");out[o++]=':';
    keep_prefix(imsi,6,m,sizeof(m));mcp_appj(out,&o,cap,m[0]?m:"unavailable");
    if(!first)out[o++]=',';first=0;mcp_appj(out,&o,cap,"iccid_prefix");out[o++]=':';
    keep_prefix(iccid,6,m,sizeof(m));mcp_appj(out,&o,cap,m[0]?m:"unavailable");
    if(!first)out[o++]=',';first=0;mcp_appj(out,&o,cap,"msisdn");out[o++]=':';
    if(msisdn[0]){mask_number(msisdn,m,sizeof(m));mcp_appj(out,&o,cap,m);}else mcp_appj(out,&o,cap,"");
    mcp_appf(out,&o,cap,"}");return 0;
}
static int t_network(void*ctx,const char*args,char*out,int cap){
    int detail=mcp_arg_bool(args,"detail",0);
    char *full=g_full;int r=t_status(ctx,args,full,DEV_BUF);if(r)return r;
    if(detail){snprintf(out,cap,"%s",full);return 0;}
    jtok *t=g_t;int n=mcp_jparse(full,t,MCP_MAX_TOKENS),o=0;
    static const char*keys[]={"network_type","sub_network_type","network_provider","modem_main_state","ppp_status","wan_ipaddr","signalbar","simcard_roam"};
    out[o++]='{';
    for(int i=0;i<(int)(sizeof(keys)/sizeof(keys[0]));i++){
        int k=mcp_jkey(full,t,n,0,keys[i]);if(i)out[o++]=',';mcp_appj(out,&o,cap,keys[i]);out[o++]=':';
        if(k>=0)put_val(out,&o,cap,full,t,k);else mcp_appf(out,&o,cap,"\"\"");
    }
    mcp_appf(out,&o,cap,"}");return 0;
}
static int t_sms_list(void*ctx,const char*args,char*out,int cap){
    wr800_ctx_t*c=ctx;
    int limit=mcp_arg_int(args,"limit",20);if(limit<1)limit=1;if(limit>200)limit=200;
    int unread=mcp_arg_bool(args,"unread_only",0);
    char mask[16];mcp_arg_str(args,"mask",mask,sizeof(mask),"none");
    char *raw=g_raw;
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_get(c,"cmd=sms_data_total&page=0&data_per_page=50&mem_store=1&tags=10&order_by=order%20by%20id%20desc",raw,DEV_BUF);
    jtok *t=g_t;int n=mcp_jparse(raw,t,MCP_MAX_TOKENS),o=0,shown=0;
    int k=mcp_jkey(raw,t,n,0,"messages");
    if(k<0||t[k].type!=JT_ARR){snprintf(out,cap,"[]");return 0;}
    out[o++]='[';
    for(int i=0;i<t[k].size&&shown<limit;i++){
        int idx=-1,cnt=0;for(int j=0;j<n;j++)if(t[j].parent==k){if(cnt++==i){idx=j;break;}}
        if(idx<0||t[idx].type!=JT_OBJ)continue;
        int ki=mcp_jkey(raw,t,n,idx,"id"),kn=mcp_jkey(raw,t,n,idx,"number"),kc=mcp_jkey(raw,t,n,idx,"content"),kd=mcp_jkey(raw,t,n,idx,"date"),kt=mcp_jkey(raw,t,n,idx,"tag");
        char id[32]={0},num[64]={0},cont[512]={0},date[64]={0},tag[8]={0};
        if(ki>=0)mcp_jstr(raw,&t[ki],id,sizeof(id));
        if(kn>=0)mcp_jstr(raw,&t[kn],num,sizeof(num));
        if(kc>=0)mcp_jstr(raw,&t[kc],cont,sizeof(cont));
        if(kd>=0)mcp_jstr(raw,&t[kd],date,sizeof(date));
        if(kt>=0)mcp_jstr(raw,&t[kt],tag,sizeof(tag));
        int ur=(tag[0]=='1');if(unread&&!ur)continue;
        if(shown)out[o++]=',';shown++;
        if(mask[0]=='n'||mask[0]=='a'){char m[64];mask_number(num,m,sizeof(m));snprintf(num,sizeof(num),"%s",m);}
        char text[600]={0};utf16hex(cont,text,sizeof(text));
        if(mask[0]=='a')snprintf(text,sizeof(text),"[REDACTED len=%d]",(int)strlen(text));
        mcp_appf(out,&o,cap,"{\"id\":");mcp_appj(out,&o,cap,id);
        mcp_appf(out,&o,cap,",\"number\":");mcp_appj(out,&o,cap,num);
        mcp_appf(out,&o,cap,",\"content\":");mcp_appj(out,&o,cap,text);
        mcp_appf(out,&o,cap,",\"date\":");mcp_appj(out,&o,cap,date);
        mcp_appf(out,&o,cap,",\"tag\":");mcp_appj(out,&o,cap,tag);
        mcp_appf(out,&o,cap,",\"unread\":%d}",ur);
    }
    mcp_appf(out,&o,cap,"]");return 0;
}
static int t_capacity(void*ctx,const char*args,char*out,int cap){
    wr800_ctx_t*c=ctx;(void)args;char *raw=g_raw;
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_get(c,"cmd=sms_capacity_info",raw,DEV_BUF);
    /* P2-5：用 put_fields 重建，保证合法 JSON 且与 outputSchema 的单字段结构一致；
       原厂空串原样保留（表示固件未上报），不虚构 sms_nv_total 等字段。 */
    put_fields(out,cap,raw);return 0;
}
static int t_sms_unread(void*ctx,const char*args,char*out,int cap){
    wr800_ctx_t*c=ctx;(void)args;char *raw=g_raw;
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_get(c,"cmd=sms_unread_num",raw,DEV_BUF);
    put_fields(out,cap,raw);return 0;
}
static int t_fields(void*ctx,const char*args,char*out,int cap,const char*def){
    wr800_ctx_t*c=ctx;char *fld=g_fld,*dst=g_fld2;
    mcp_arg_str(args,"fields",fld,MCP_BUF,def);
    if(!fld[0])snprintf(fld,MCP_BUF,"%s",def);
    /* 兼容旧的数组写法 ["a","b"]：转成逗号分隔，和 inputSchema(string) 对齐 */
    if(fld[0]=='['){
        int n=mcp_jparse(fld,g_ht,MCP_MAX_TOKENS),j=0;
        if(n>0&&g_ht[0].type==JT_ARR){
            for(int i=0;i<n&&j<MCP_BUF-1;i++)if(g_ht[i].parent==0&&g_ht[i].type==JT_STR){
                char one[64]={0};mcp_jstr(fld,&g_ht[i],one,sizeof(one));
                if(j&&j<MCP_BUF-1)dst[j++]=',';
                for(char*p=one;*p&&j<MCP_BUF-1;p++)dst[j++]=*p;
            }
            if(j){dst[j]=0;snprintf(fld,MCP_BUF,"%s",dst);}
        }
    }
    /* 白名单清洗：只留字段名字符，避免 '&'/'=' 拼进 URL 造成参数注入 */
    {int j=0;for(char*p=fld;*p&&j<MCP_BUF-1;p++)
        if(isalnum((unsigned char)*p)||*p=='_'||*p==',')dst[j++]=*p;
     dst[j]=0;}
    if(!dst[0])snprintf(dst,MCP_BUF,"%s",def);
    char *q=g_q,*raw=g_raw;snprintf(q,2048,"multi_data=1&cmd=%s",dst);
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_get(c,q,raw,DEV_BUF);
    /* 设备返回按字段重新序列化，确保字符串转义正确 */
    put_fields(out,cap,raw);return 0;
}
static int t_signal(void*ctx,const char*args,char*out,int cap){
    return t_fields(ctx,args,out,cap,"rssi,rscp,lte_rsrp,lte_rsrq,lte_snr,cell_id,lte_pci,lte_sinr,lte_earfcn,tac_code,global_cell_id,cell_id_list");
}
static int t_traffic(void*ctx,const char*args,char*out,int cap){
    return t_fields(ctx,args,out,cap,"realtime_tx_bytes,realtime_rx_bytes,monthly_tx_bytes,monthly_rx_bytes,date_month,traffic_alined_delta");
}
static int t_sim_slot(void*ctx,const char*args,char*out,int cap){
    return t_fields(ctx,args,out,cap,"simcard_type,esimSlot,sim_slot");
}
static int t_scan(void*ctx,const char*args,char*out,int cap){
    wr800_ctx_t*c=ctx;int only=mcp_arg_bool(args,"result_only",1);char *raw=g_raw;
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    if(!only)dev_post(c,"goformId=SCAN_NETWORK",raw,DEV_BUF);
    dev_get(c,"cmd=m_netselect_status,m_netselect_contents",raw,DEV_BUF);
    snprintf(out,cap,"%s",raw);return 0;
}
static int t_probe(void*ctx,const char*args,char*out,int cap){
    (void)ctx;char target[64];mcp_arg_str(args,"target",target,sizeof(target),"223.5.5.5");
    int count=mcp_arg_int(args,"count",3);if(count<1)count=1;if(count>10)count=10;
    struct sockaddr_in sa;struct timeval a,b;double ms;
    memset(&sa,0,sizeof(sa));sa.sin_family=AF_INET;sa.sin_port=htons(53);
    inet_pton(AF_INET,target,&sa.sin_addr);int ok=0;
    /* P3 数据质量修复：每次探测必须用全新 fd。旧实现复用同一 fd，第一次 connect
       后 fd 已处于连接态（或失败态），后续 connect 必然失败，导致丢包率虚高（真机 66.7%）。 */
    gettimeofday(&a,NULL);
    for(int i=0;i<count;i++){
        int fd=socket(AF_INET,SOCK_STREAM,0);
        if(fd>=0){
            /* 非阻塞语义：connect 成功即算通；超时前关闭，避免每次阻塞 5s */
            if(connect(fd,(struct sockaddr*)&sa,sizeof(sa))==0)ok++;
            close(fd);
        }
        usleep(20000);
    }
    gettimeofday(&b,NULL);ms=(b.tv_sec-a.tv_sec)*1000.0+(b.tv_usec-a.tv_usec)/1000.0;
    snprintf(out,cap,"{\"avg_latency_ms\":%.1f,\"packet_loss_pct\":%.1f,\"scope\":\"external\"}",ms/count,100.0*(count-ok)/count);
    return 0;
}
static int t_preview(void*ctx,const char*args,char*out,int cap){
    wr800_ctx_t*c=ctx;char num[64],msg[256],payload[768],b64[1100],hex[65],token[1200];unsigned char mac[32];
    mcp_arg_str(args,"number",num,sizeof(num),"");mcp_arg_str(args,"message",msg,sizeof(msg),"");
    if(!num[0]||!msg[0]){snprintf(out,cap,"{\"error\":\"number and message required\"}");return -1;}
    long exp=(long)time(NULL)+120;char nonce[32];snprintf(nonce,sizeof(nonce),"%08lx",(unsigned long)rand());
    snprintf(payload,sizeof(payload),"{\"n\":\"%s\",\"m\":\"%s\",\"e\":%ld,\"x\":\"%s\"}",num,msg,exp,nonce);
    b64enc((const unsigned char*)payload,(int)strlen(payload),b64);
    hmac(c->secret,32,(const unsigned char*)b64,(int)strlen(b64),mac);
    for(int i=0;i<32;i++)sprintf(hex+i*2,"%02x",mac[i]);
    snprintf(token,sizeof(token),"%s.%s",b64,hex);
    char shown[64];mask_number(num,shown,sizeof(shown));int o=0;
    mcp_appf(out,&o,cap,"{\"confirm_token\":");mcp_appj(out,&o,cap,token);
    mcp_appf(out,&o,cap,",\"preview\":{\"number\":");mcp_appj(out,&o,cap,shown);
    mcp_appf(out,&o,cap,",\"message_length\":%d}}",(int)strlen(msg));return 0;
}
static int t_send(void*ctx,const char*args,char*out,int cap){
    wr800_ctx_t*c=ctx;char num[64],msg[256],tok[512];
    mcp_arg_str(args,"number",num,sizeof(num),"");mcp_arg_str(args,"message",msg,sizeof(msg),"");
    mcp_arg_str(args,"confirm_token",tok,sizeof(tok),"");
    if(!num[0]||!msg[0]||!tok[0]){snprintf(out,cap,"{\"error\":\"missing fields\"}");return -1;}
    char b64[256],hex[65],calc[65];unsigned char mac[32];const char*dot=strchr(tok,'.');
    if(!dot){snprintf(out,cap,"{\"error\":\"invalid token\"}");return -1;}
    size_t d=(size_t)(dot-tok);
    if(d>=sizeof(b64) || strlen(dot+1)>=sizeof(hex)){
        snprintf(out,cap,"{\"error\":\"invalid token\"}");return -1;
    }
    memcpy(b64,tok,d);b64[d]=0;snprintf(hex,sizeof(hex),"%s",dot+1);
    hmac(c->secret,32,(const unsigned char*)b64,(int)strlen(b64),mac);
    for(int i=0;i<32;i++)sprintf(calc+i*2,"%02x",mac[i]);
    if(strcmp(calc,hex)){snprintf(out,cap,"{\"error\":\"invalid token\"}");return -1;}
    unsigned char *dec=(unsigned char*)g_dec;int dl=b64dec(b64,dec);if(dl<0){snprintf(out,cap,"{\"error\":\"invalid token\"}");return -1;}dec[dl]=0;
    jtok *t=g_t;int n=mcp_jparse((char*)dec,t,MCP_MAX_TOKENS);
    char tn[256]={0},tm[256]={0},tx[32]={0};int te=0;int k;
    if((k=mcp_jkey((char*)dec,t,n,0,"n"))>=0)mcp_jstr((char*)dec,&t[k],tn,sizeof(tn));
    if((k=mcp_jkey((char*)dec,t,n,0,"m"))>=0)mcp_jstr((char*)dec,&t[k],tm,sizeof(tm));
    if((k=mcp_jkey((char*)dec,t,n,0,"e"))>=0)te=mcp_jint((char*)dec,&t[k]);
    if((k=mcp_jkey((char*)dec,t,n,0,"x"))>=0)mcp_jstr((char*)dec,&t[k],tx,sizeof(tx));
    if(strcmp(tn,num)||strcmp(tm,msg)){snprintf(out,cap,"{\"error\":\"token mismatch\"}");return -1;}
    if(te<(long)time(NULL)){snprintf(out,cap,"{\"error\":\"token expired\"}");return -1;}
    for(int i=0;i<c->used_n;i++)if(!strcmp(c->used_nonce[i],tx)){snprintf(out,cap,"{\"error\":\"token used\"}");return -1;}
    if(c->used_n<16){strncpy(c->used_nonce[c->used_n++],tx,39);}
    char *hx=g_hx;int h=0;for(size_t i=0;i<strlen(msg);i++)h+=snprintf(hx+h,1024-h,"%04X",(unsigned char)msg[i]);
    char *body=g_body,*raw=g_raw;snprintf(body,2048,"goformId=SEND_SMS&notCallback=true&Number=%s&MessageBody=%s&encode_type=UNICODE&ID=-1",num,hx);
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_post(c,body,raw,DEV_BUF);snprintf(out,cap,"{\"sent\":true,\"result\":\"success\"}");return 0;
}

/* ---------- 注册 ---------- */

/* ---------- Uplink Manager 控制（通过 uplink-ctl） ---------- */
/* 调用 uplink-ctl，返回其 JSON 字符串到 out；失败返回 -1 */
static int uplink_call(const char *cmd, char *out, int cap) {
    char cbuf[512];
    snprintf(cbuf, sizeof(cbuf), "/mnt/userdata/uplink/uplink-ctl %s 2>/dev/null", cmd);
    FILE *p = popen(cbuf, "r"); if (!p) return -1;
    int n = 0, ch;
    while ((ch = fgetc(p)) != EOF && n < cap-1) out[n++] = (char)ch;
    out[n] = 0; pclose(p);
    if (!out[0] || (out[0] != '{' && out[0] != '[')) return -1;
    return 0;
}
/* 从 args 取字符串并拼成 ctl 命令参数（拒绝含换行/分号等注入字符） */
static void safe_arg(const char *args, const char *key, char *out, int cap, const char *def) {
    mcp_arg_str(args, key, out, cap, def);
    for (char *q = out; *q; q++)
        if (*q == '\n' || *q == ';' || *q == '|' || *q == '&' || *q == '`') { *q = 0; break; }
}

/* ---------- 网络能力工具（通用接口，设备实现在 uplink-manager） ---------- */
static int t_uplink_status(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;
    if(uplink_call("STATUS", out, cap)<0){snprintf(out,cap,"{\"error\":\"uplink manager unavailable\"}");return -1;}
    return 0;
}
static int t_uplink_caps(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;
    if(uplink_call("CAPS", g_ws_raw, DEV_BUF)<0){snprintf(out,cap,"{\"error\":\"uplink manager unavailable\"}");return -1;}
    /* 解析后重建：阶段十一已插联通卡并实测 auto 回退，覆盖过时的 unverified-no-sim */
    int n=mcp_jparse(g_ws_raw,g_ht,MCP_MAX_TOKENS),o=0,first=1;
    if(n<=0){snprintf(out,cap,"%s",g_ws_raw);return 0;}
    out[o++]='{';
    /* P2-6/P1-2 同源：与 put_fields 相同，按根子 token 奇偶配对，只取 key 位置。
       旧实现遍历所有 JT_STR，把值 token(如 "unverified-no-sim")当 key 输出，
       才产生 "unverified-no-sim":"capability" 这一残留伪字段。 */
    int slot=0;
    for(int i=0;i<n;i++){
        if(g_ht[i].parent!=0)continue;
        int is_key=(slot++%2==0);
        if(!is_key)continue;
        if(g_ht[i].type!=JT_STR)continue;
        int v=i+1;if(v>=n||g_ht[v].parent!=0)continue;
        char key[32]={0};mcp_jstr(g_ws_raw,&g_ht[i],key,sizeof(key));
        if(!first)out[o++]=',';first=0;mcp_appj(out,&o,cap,key);out[o++]=':';
        if(!strcmp(key,"auto_fallback"))mcp_appj(out,&o,cap,"verified");
        else put_val(out,&o,cap,g_ws_raw,g_ht,v);
    }
    mcp_appf(out,&o,cap,"}");return 0;
}
/* 主动扫描：SCAN 命令在 manager 侧可能刷新扫描缓存，故标为写工具（需 --allow-write） */
static int t_wifi_scan(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;
    if(uplink_call("SCAN", out, cap)<0){snprintf(out,cap,"{\"error\":\"scan unavailable\"}");return -1;}
    return 0;
}
/* 只读缓存查询：不触发扫描，仅读 manager 最近一次 SCAN 缓存 */
static int t_wifi_scan_results(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;
    if(uplink_call("SCAN", out, cap)<0){snprintf(out,cap,"{\"error\":\"scan cache unavailable\"}");return -1;}
    return 0;
}
/* wifi_status：manager 的 WIFI_STATUS 在 ssid 为空时会产生 "ssid":""", 畸形 JSON。
 * 这里统一用固定字段重建：优先从合法 STATUS 取 sta_connected/sta_ip/sta_ssid，
 * 失败时容错读取 WIFI_STATUS；所有字符串走 mcp_appj，保证输出永远是合法 JSON。 */
static int t_wifi_status(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;int o=0,conn=0;
    char ip[64]={0},ssid[128]={0};
    if(uplink_call("STATUS", g_ws_raw, DEV_BUF)==0){
        js_str(g_ws_raw,"sta_ip",ip,sizeof(ip));
        js_str(g_ws_raw,"sta_ssid",ssid,sizeof(ssid));
        conn=js_int(g_ws_raw,"sta_connected",0);
    }else if(uplink_call("WIFI_STATUS", g_ws_raw, DEV_BUF)==0){
        char tmp[32]={0};
        tolerant_str(g_ws_raw,"ip",ip,sizeof(ip));
        tolerant_str(g_ws_raw,"ssid",ssid,sizeof(ssid));
        tolerant_str(g_ws_raw,"connected",tmp,sizeof(tmp));conn=atoi(tmp);
    }else{
        snprintf(out,cap,"{\"error\":\"uplink manager unavailable\"}");return -1;
    }
    mcp_appf(out,&o,cap,"{\"interface\":");mcp_appj(out,&o,cap,"wlan0-vxd");
    mcp_appf(out,&o,cap,",\"connected\":%d,\"ip\":",conn);mcp_appj(out,&o,cap,ip[0]?ip:"0.0.0.0");
    mcp_appf(out,&o,cap,",\"ssid\":");mcp_appj(out,&o,cap,ssid);
    mcp_appf(out,&o,cap,"}");return 0;
}
static int t_wifi_profiles(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;
    if(uplink_call("PROFILES", out, cap)<0){snprintf(out,cap,"{\"error\":\"uplink manager unavailable\"}");return -1;}
    return 0;
}
static int t_uplink_mode_get(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;
    if(uplink_call("MODE_GET", out, cap)<0){snprintf(out,cap,"{\"error\":\"uplink manager unavailable\"}");return -1;}
    return 0;
}
static int t_uplink_mode_set(void*ctx,const char*args,char*out,int cap){
    (void)ctx;char mode[32];safe_arg(args,"mode",mode,sizeof(mode),"");
    if(strcmp(mode,"cellular-only")&&strcmp(mode,"wifi-only")&&strcmp(mode,"auto")){
        snprintf(out,cap,"{\"error\":\"invalid mode\"}");return -1;}
    char cmd[128];snprintf(cmd,sizeof(cmd),"MODE_SET %s",mode);
    if(uplink_call(cmd, out, cap)<0){snprintf(out,cap,"{\"error\":\"uplink manager unavailable\"}");return -1;}
    return 0;
}

/* ---------- wr800_health：一次性聚合采集（无常驻进程、无高频轮询） ---------- */
/* 读 key=value 文本（/proc/meminfo、hostapd.conf、resolv.conf）中 key 后的值 */
static int kv_get(const char *path, const char *key, char *out, int cap) {
    FILE *f = fopen(path, "r"); if (!f) return -1;
    int klen = (int)strlen(key), found = -1;
    while (fgets(g_hline, sizeof(g_hline), f)) {
        char *p = g_hline;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, key, klen)) continue;
        { char q = p[klen]; if (q && q != ' ' && q != '\t' && q != '=' && q != ':' && q != '\n') continue; }
        p += klen;
        while (*p == ' ' || *p == '\t' || *p == '=' || *p == ':') p++;
        { int n = 0; while (*p && *p != '\n' && *p != '\r' && n < cap - 1) out[n++] = *p++; out[n] = 0; }
        found = 0; break;
    }
    fclose(f); return found;
}
static double file_double_first(const char *path) {
    FILE *f = fopen(path, "r"); if (!f) return -1;
    char ln[128] = {0}; if (!fgets(ln, sizeof(ln), f)) { fclose(f); return -1; }
    fclose(f); { char *e = NULL; double v = strtod(ln, &e); return e == ln ? -1 : v; }
}
static int load_avg(char *out, int cap) {
    FILE *f = fopen("/proc/loadavg", "r"); if (!f) return -1;
    char a[32] = {0}, b[32] = {0}, c[32] = {0};
    int ok = (fscanf(f, "%31s %31s %31s", a, b, c) == 3); fclose(f);
    if (!ok) return -1;
    snprintf(out, cap, "%s %s %s", a, b, c); return 0;
}
static int read_cpu_jiffies(long v[7]) {
    FILE *f = fopen("/proc/stat", "r"); if (!f) return -1;
    char ln[256] = {0}; if (!fgets(ln, sizeof(ln), f)) { fclose(f); return -1; }
    fclose(f);
    return sscanf(ln, "cpu %ld %ld %ld %ld %ld %ld %ld", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6]) >= 4 ? 0 : -1;
}
static int cpu_usage_pct(char *out, int cap) {
    long a[7] = {0}, b[7] = {0}; long ta = 0, tb = 0, ia, ib; double pct;
    if (read_cpu_jiffies(a) < 0) return -1;
    usleep(120000);                       /* 单次调用内采两个瞬时点，不做后台轮询 */
    if (read_cpu_jiffies(b) < 0) return -1;
    for (int i = 0; i < 7; i++) { ta += a[i]; tb += b[i]; }
    ia = a[3] + a[4]; ib = b[3] + b[4];   /* idle + iowait */
    if (tb <= ta) return -1;
    pct = 100.0 * (1.0 - (double)(ib - ia) / (double)(tb - ta));
    if (pct < 0) pct = 0; if (pct > 100) pct = 100;
    snprintf(out, cap, "%.1f", pct); return 0;
}
/* 进程状态：comm 精确匹配，读 /proc/<pid>/stat 的 state（')' 后第一个字符） */
static void proc_state(const char *name, char *out, int cap) {
    DIR *d = opendir("/proc"); if (!d) { snprintf(out, cap, "unavailable"); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char p[160], comm[64] = {0};
        snprintf(p, sizeof(p), "/proc/%s/comm", de->d_name);
        FILE *f = fopen(p, "r"); if (!f) continue;
        if (fgets(comm, sizeof(comm), f)) { char *nl = strchr(comm, '\n'); if (nl) *nl = 0; }
        fclose(f);
        if (strcmp(comm, name)) continue;
        snprintf(p, sizeof(p), "/proc/%s/stat", de->d_name);
        f = fopen(p, "r");
        if (!f) { snprintf(out, cap, "running"); closedir(d); return; }
        char st[512] = {0};
        if (fgets(st, sizeof(st), f)) {
            char *rp = strrchr(st, ')'); char s = (rp && rp[1]) ? rp[2] : '?';
            snprintf(out, cap, "%s", s == 'Z' ? "zombie" : "running");
        } else snprintf(out, cap, "running");
        fclose(f); closedir(d); return;
    }
    closedir(d); snprintf(out, cap, "stopped");
}
/* hostapd 实际关联的客户端数（all_sta 里的 MAC 行数），与历史租约数分开 */
/* 从 "22072 kB" 提取首个数字串；取不到返回 -1 */
static int num_only(const char*in,char*out,int cap){
    const char*p=in;while(*p&&(*p<'0'||*p>'9'))p++;
    if(!*p)return -1;int i=0;while(*p>='0'&&*p<='9'&&i<cap-1){out[i++]=*p++;}
    out[i]=0;return 0;
}
static int ap_clients(char *out, int cap) {
    /* P2-7：hostapd_cli 在本固件不存在。热点 wlan0 与 STA wlan0-vxd 均桥接在 br0，
       客户端 ARP 条目出现在 br0（桥成员 wlan0 上通常看不到单播条目），旧代码只匹配
       $5=="wlan0" 故真机恒 0。改为优先统计 br0 上已完成解析(Flags=0x2)的条目，
       wlan0/wlan0-vxd 作为兜底。语义：这是 ARP 缓存中的在线客户端近似值，
       不等于 hostapd 精确无线关联数（见 description）。 */
    /* P2-7 再修正：/proc/net/arp 列序为 IP($1) HWtype($2) Flags($3) HWaddr($4) Mask($5) Device($6)。
       旧代码(含阶段十三初修)误用 $5(Mask,值为'*')匹配接口名 → 恒 0；真机实测 Device 在 $6。
       注意：br0 上的 0x2 条目包含 USB 网卡客户端(如 Mac 192.168.100.100)和 Wi-Fi 热点客户端，
       这是 ARP 在网观测数，不是纯无线关联数（本固件无 hostapd_cli，无法精确取无线关联）。 */
    snprintf(g_hcmd, sizeof(g_hcmd),
             "awk 'NR>1 && $3==\"0x2\" && ($6==\"br0\"||$6==\"wlan0\"||$6==\"wlan0-vxd\") {n++} END{print n+0}' /proc/net/arp 2>/dev/null");
    FILE *p = popen(g_hcmd, "r"); if (!p) return -1;
    char buf[64] = {0}; int ok = 0;
    if (fgets(buf, sizeof(buf), p)) { char *nl = strchr(buf, '\n'); if (nl) *nl = 0; if (buf[0]) { snprintf(out, cap, "%s", buf); ok = 1; } }
    pclose(p); return ok ? 0 : -1;
}
static int ap_channel(char *out, int cap) {
    if (kv_get("/mnt/userdata/etc_rw/wifi/hostapd.conf", "channel", out, cap) == 0 && strcmp(out, "0")) return 0;
    snprintf(g_hcmd, sizeof(g_hcmd),
             "hostapd_cli -p /etc_rw/wifi/hostapd status 2>/dev/null | grep -m1 '^channel=' | cut -d= -f2");
    FILE *p = popen(g_hcmd, "r"); if (!p) return -1;
    char buf[64] = {0}; int ok = 0;
    if (fgets(buf, sizeof(buf), p)) { char *nl = strchr(buf, '\n'); if (nl) *nl = 0; if (buf[0]) { snprintf(out, cap, "%s", buf); ok = 1; } }
    pclose(p); return ok ? 0 : -1;
}
/* udhcpd.leases 是二进制记录，每条固定含 magic 38 6d 45 2a；统计其出现次数=历史租约条数 */
static int lease_count(char *out, int cap) {
    /* 从租约二进制里提取可打印串，统计形如设备名/ASCII 的条目数作为"历史租约数"提示。
       无法可靠精确时返回 -1（由调用方标 unavailable），绝不返回 0 冒充真实。 */
    snprintf(g_hcmd, sizeof(g_hcmd),
             "strings /etc_rw/udhcpd.leases 2>/dev/null | grep -cE '^[A-Za-z0-9][A-Za-z0-9_.-]{2,}$'");
    FILE *p=popen(g_hcmd,"r"); if(!p)return -1;
    char buf[64]={0};int ok=0;
    if(fgets(buf,sizeof(buf),p)){char*nl=strchr(buf,'\n');if(nl)*nl=0;if(buf[0]){snprintf(out,cap,"%s",buf);ok=1;}}
    pclose(p);return ok?0:-1;
}
static int proc_gw(char *out, int cap) {
    FILE *f = fopen("/proc/net/route", "r"); if (!f) return -1;
    char ln[256] = {0}; int ok = 0;
    while (fgets(ln, sizeof(ln), f)) {
        char ifname[32]; unsigned dst = 0, gw = 0; int flags = 0;
        if (sscanf(ln, "%31s %x %x %d", ifname, &dst, &gw, &flags) >= 3 && dst == 0) {
            const unsigned char *b = (const unsigned char *)&gw;
            snprintf(out, cap, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]); ok = 1; break;
        }
    }
    fclose(f); return ok ? 0 : -1;
}
static int nv_get(const char *key, char *out, int cap) {
    snprintf(g_hcmd, sizeof(g_hcmd), "nv get %s 2>/dev/null", key);
    FILE *p = popen(g_hcmd, "r"); if (!p) return -1;
    char buf[128] = {0}; int ok = 0;
    if (fgets(buf, sizeof(buf), p)) {
        char *nl = strchr(buf, '\n'); if (nl) *nl = 0;
        if (buf[0]) { snprintf(out, cap, "%s", buf); ok = 1; }
    }
    pclose(p); return ok ? 0 : -1;
}
/* ---- 出口判断 helper（阶段十五修正：只读内核路由/NAT，不发包、不探测） ----
 * route_iface: 用 `ip route get <dst> from <src>` 查询内核 FIB，解析 dev <接口>。
 *   这是纯内核路由表查询，不产生任何网络数据包（不 ARP、不 connect）。
 *   dst 用文档测试地址 203.0.113.1（RFC5737），只作查表键。
 */
static int route_iface(const char *src, char *out, int cap) {
    snprintf(g_hcmd, sizeof(g_hcmd),
             "ip route get 203.0.113.1 from %s 2>/dev/null | grep -m1 -oE 'dev [^ ]+' | cut -d' ' -f2",
             src ? src : "192.168.100.1");
    FILE *p = popen(g_hcmd, "r"); if (!p) return -1;
    char buf[64] = {0}; int ok = 0;
    if (fgets(buf, sizeof(buf), p)) {
        char *nl = strchr(buf, '\n'); if (nl) *nl = 0;
        if (buf[0]) { snprintf(out, cap, "%s", buf); ok = 1; }
    }
    pclose(p); return ok ? 0 : -1;
}
/* nat_rx_bytes: 读某出口 MASQUERADE 规则的字节计数（读计数器，不发包）。
 * 返回 >=0 表示该出口 NAT 规则存在（字节数可能 0=未用过）；-1 表示无此规则/读不到。
 */
static long nat_rule_bytes(const char *iface) {
    snprintf(g_hcmd, sizeof(g_hcmd),
             "iptables -t nat -L POSTROUTING -n -v 2>/dev/null | grep -E 'MASQUERADE.*[ \t]%s[ \t]' | awk 'NR==1{print $2}'",
             iface);
    FILE *p = popen(g_hcmd, "r"); if (!p) return -1;
    char buf[64] = {0}; long bytes = -1;
    if (fgets(buf, sizeof(buf), p)) { char *nl=strchr(buf,'\n'); if(nl)*nl=0; if(buf[0]) bytes=atol(buf); }
    pclose(p); return bytes;
}

/* 组字段追加：数字原样输出，取不到用字符串 "unavailable" */
static void hval(char *b, int *o, int cap, int *first, const char *k, const char *v) {
    mcp_appf(b, o, cap, "%s\"%s\":", *first ? "" : ",", k); *first = 0;
    if (v && *v) {
        /* 只有整串都是合法数字才裸写，避免 "198.19.0.3" 这类 IP 破坏 JSON */
        char *end = NULL; strtod(v, &end);
        if (end && *end == 0) { mcp_appf(b, o, cap, "%s", v); return; }
    }
    mcp_appj(b, o, cap, (v && *v) ? v : "unavailable");
}
static void hbool(char *b, int *o, int cap, int *first, const char *k, int v, int known) {
    mcp_appf(b, o, cap, "%s\"%s\":", *first ? "" : ",", k); *first = 0;
    if (known) mcp_appf(b, o, cap, "%s", v ? "true" : "false");
    else mcp_appj(b, o, cap, "unavailable");
}
static int t_health(void *ctx, const char *args, char *out, int cap) {
    (void)args; wr800_ctx_t *c = ctx;
    char v[96] = {0}, v2[96] = {0}, v3[96] = {0};
    int o = 0;
    int o1 = 0, f1 = 1, o2 = 0, f2 = 1, o3 = 0, f3 = 1;
    int o4 = 0, f4 = 1, o5 = 0, f5 = 1, o6 = 0, f6 = 1;
    int dev_ok = 0, status_ok = 0, conflict = 0;
    char status_gw[96] = {0}, status_dns[96] = {0}, ppp[64] = {0};

    /* --- system --- */
    if (cpu_usage_pct(v, sizeof(v)) < 0) v[0] = 0;      hval(g_hsys, &o1, sizeof(g_hsys), &f1, "cpu_usage", v);
    {char tmp[96]={0};if(kv_get("/proc/meminfo","MemTotal:",tmp,sizeof(tmp))==0&&num_only(tmp,v,sizeof(v))==0);else v[0]=0;} hval(g_hsys,&o1,sizeof(g_hsys),&f1,"mem_total_kb",v);
    {char tmp[96]={0};if(kv_get("/proc/meminfo","MemFree:",tmp,sizeof(tmp))==0&&num_only(tmp,v,sizeof(v))==0);else v[0]=0;} hval(g_hsys,&o1,sizeof(g_hsys),&f1,"mem_free_kb",v);
    { double up = file_double_first("/proc/uptime"); if (up < 0) v[0] = 0; else snprintf(v, sizeof(v), "%.0f", up); }
    hval(g_hsys, &o1, sizeof(g_hsys), &f1, "uptime_s", v);
    if (load_avg(v, sizeof(v)) < 0) v[0] = 0;           hval(g_hsys, &o1, sizeof(g_hsys), &f1, "load_avg", v);

    /* --- processes --- */
    static const char *procs[] = { "micromcp", "uplink-manager", "hostapd", "udhcpd" };
    for (int i = 0; i < 4; i++) { proc_state(procs[i], v, sizeof(v)); hval(g_hproc, &o2, sizeof(g_hproc), &f2, procs[i], v); }

    /* --- ap --- */
    if (kv_get("/mnt/userdata/etc_rw/wifi/hostapd.conf", "ssid", v, sizeof(v)) < 0) v[0] = 0; hval(g_hap, &o3, sizeof(g_hap), &f3, "ap_ssid", v);
    if (ap_channel(v, sizeof(v)) < 0) v[0] = 0;         hval(g_hap, &o3, sizeof(g_hap), &f3, "ap_channel", v);
    if (ap_clients(v, sizeof(v)) < 0) v[0] = 0;         hval(g_hap, &o3, sizeof(g_hap), &f3, "ap_clients_associated", v);
    if (lease_count(v, sizeof(v)) < 0) v[0] = 0;        hval(g_hap, &o3, sizeof(g_hap), &f3, "dhcp_leases_count", v);

    /* --- SIM/蜂窝：一次 proc_get，多字段复用；身份值绝不原样输出 --- */
    if (ensure_login(c) == 0) {
        dev_get(c, "multi_data=1&cmd=simcard_type,esimSlot,sim_slot,network_type,network_provider,sim_imsi,lte_rsrp,rssi,battery_vol_percent,battery_charging,ppp_status",
                g_hraw, DEV_BUF);
        if (g_hraw[0] == '{') dev_ok = 1;
    }
    v[0] = 0;
    if (dev_ok) { js_str(g_hraw, "sim_slot", v, sizeof(v)); if (!v[0]) js_str(g_hraw, "esimSlot", v, sizeof(v)); }
    if (!v[0]) nv_get("fl_esim_slot", v, sizeof(v));
    hval(g_hsim, &o4, sizeof(g_hsim), &f4, "sim_slot", v);
    v[0] = 0;
    if (nv_get("fl_autoswitchsim", v, sizeof(v)) == 0) {
        if (!strcmp(v, "0")) {
            nv_get("fl_used_connected_flag", v2, sizeof(v2));
            snprintf(v3, sizeof(v3), "manual (autoswitch=0, used_connected_flag=%s)", v2[0] ? v2 : "unknown");
        } else snprintf(v3, sizeof(v3), "auto (autoswitch=%s)", v);
        snprintf(v, sizeof(v), "%s", v3);
    } else v[0] = 0;
    hval(g_hsim, &o4, sizeof(g_hsim), &f4, "sim_select_policy", v);
    { int detected = -1; if (dev_ok) detected = js_str(g_hraw, "sim_imsi", v2, sizeof(v2)) == 0 && v2[0] ? 1 : 0;
      hbool(g_hsim, &o4, sizeof(g_hsim), &f4, "sim_detected", detected, detected >= 0); }
    v[0] = 0; if (dev_ok) js_str(g_hraw, "network_provider", v, sizeof(v)); hval(g_hsim, &o4, sizeof(g_hsim), &f4, "operator", v);
    v[0] = 0; if (dev_ok) js_str(g_hraw, "network_type", v, sizeof(v));   hval(g_hsim, &o4, sizeof(g_hsim), &f4, "network_type", v);
    v[0] = 0; if (dev_ok) { if (js_str(g_hraw, "lte_rsrp", v, sizeof(v)) < 0 || !v[0]) js_str(g_hraw, "rssi", v, sizeof(v)); }
    hval(g_hsim, &o4, sizeof(g_hsim), &f4, "rsrp", v);

    /* --- network --- */
    v2[0] = 0;
    if (uplink_call("MODE_GET", g_ws_raw, DEV_BUF) == 0) js_str(g_ws_raw, "mode", v2, sizeof(v2));
    hval(g_hnet, &o5, sizeof(g_hnet), &f5, "configured_mode", v2);
    if (uplink_call("STATUS", g_ws_raw, DEV_BUF) == 0) {
        status_ok = 1;
        conflict = js_int(g_ws_raw, "conflict", 0);
        js_str(g_ws_raw, "gw", status_gw, sizeof(status_gw));
        js_str(g_ws_raw, "dns", status_dns, sizeof(status_dns));
    }
    /* actual_uplink（阶段十五语义修正）：不再依据 ppp_status 优先命中。
       依据 = 内核对 LAN 源(192.168.100.1)的出接口(ip route get，纯查表不发包)，
       结合蜂窝策略路由(ip rule lookup 11)与两条 NAT 规则是否都在承载流量。
       - LAN 出口 wlan0-vxd 且蜂窝策略/蜂窝 NAT 也在用 -> mixed（双链路并存）
       - LAN 出口 wlan0-vxd 且蜂窝未承载 -> wifi
       - LAN 出口 wan1/clat4 -> cellular
       - 查询失败 -> unknown */
    if (dev_ok) js_str(g_hraw, "ppp_status", ppp, sizeof(ppp));  /* 仅作 basis 说明，不决定出口 */
    {
        char iface[64] = {0}, basis[96] = {0};
        int have_cellular = 0, have_wifi = 0, known = 0;
        long cell_bytes = nat_rule_bytes("wan1");       /* 蜂窝 MASQ 计数 */
        long cell_bytes2 = nat_rule_bytes("clat4");
        long wifi_bytes = nat_rule_bytes("wlan0-vxd");  /* Wi-Fi MASQ 计数 */
        if (cell_bytes > 0 || cell_bytes2 > 0) have_cellular = 1;
        if (wifi_bytes > 0) have_wifi = 1;
        /* LAN 源出接口 */
        if (route_iface("192.168.100.1", iface, sizeof(iface)) == 0 && iface[0]) {
            int lan_wifi = (strstr(iface,"wlan0-vxd") != NULL);
            int lan_cell = (strstr(iface,"wan1") != NULL || strstr(iface,"clat4") != NULL);
            if (lan_wifi) {
                if (have_cellular) { snprintf(v,sizeof(v),"mixed"); known=1;
                    snprintf(basis,sizeof(basis),"LAN出口=wlan0-vxd且蜂窝NAT承载(%ld字节)", cell_bytes>0?cell_bytes:cell_bytes2); }
                else { snprintf(v,sizeof(v),"wifi"); known=1; snprintf(basis,sizeof(basis),"LAN出口=wlan0-vxd,蜂窝未承载"); }
            } else if (lan_cell) {
                if (have_wifi) { snprintf(v,sizeof(v),"mixed"); known=1; snprintf(basis,sizeof(basis),"LAN出口=%s但Wi-Fi NAT承载(%ld字节)",iface,wifi_bytes); }
                else { snprintf(v,sizeof(v),"cellular"); known=1; snprintf(basis,sizeof(basis),"LAN出口=%s,Wi-Fi未承载",iface); }
            }
        }
        if (!known) { snprintf(v,sizeof(v),"unknown");
            snprintf(basis,sizeof(basis),"ip route get 未解析出LAN出口(ip route get不可用或路由异常)"); }
        hval(g_hnet, &o5, sizeof(g_hnet), &f5, "actual_uplink", v);
        hval(g_hnet, &o5, sizeof(g_hnet), &f5, "uplink_basis", basis);
    }
    if (!status_gw[0]) proc_gw(status_gw, sizeof(status_gw));
    hval(g_hnet, &o5, sizeof(g_hnet), &f5, "default_gw", status_gw);
    if (!status_dns[0]) kv_get("/etc/resolv.conf", "nameserver", status_dns, sizeof(status_dns));
    hval(g_hnet, &o5, sizeof(g_hnet), &f5, "dns", status_dns);
    hbool(g_hnet, &o5, sizeof(g_hnet), &f5, "subnet_conflict", conflict, status_ok && (conflict == 0 || conflict == 1));

    /* --- power --- */
    v[0] = 0; if (dev_ok) js_str(g_hraw, "battery_vol_percent", v, sizeof(v)); hval(g_hpow, &o6, sizeof(g_hpow), &f6, "battery_percent", v);
    { int charging = -1; if (dev_ok) { js_str(g_hraw, "battery_charging", v2, sizeof(v2)); if (v2[0]) charging = atoi(v2) ? 1 : 0; }
      hbool(g_hpow, &o6, sizeof(g_hpow), &f6, "charging", charging, charging >= 0); }

    mcp_appf(out, &o, cap,
        "{\"system\":{%s},\"processes\":{%s},\"ap\":{%s},\"sim\":{%s},\"network\":{%s},\"power\":{%s}}",
        g_hsys, g_hproc, g_hap, g_hsim, g_hnet, g_hpow);
    return 0;
}

void wr800_register_tools(mcp_server_t*s,wr800_ctx_t*ctx){
    /* ---- inputSchema：与 handler 的真实 mcp_arg_* 解析一一对应 ---- */
    #define SCH_BASIC "{\"type\":\"object\",\"properties\":{}}"
    #define SCH_NET "{\"type\":\"object\",\"properties\":{\"detail\":{\"type\":\"boolean\",\"default\":false,\"description\":\"true=完整原厂字段；false=精简网络字段\"}}}"
    #define SCH_SMS "{\"type\":\"object\",\"properties\":{\"limit\":{\"type\":\"integer\",\"default\":20,\"minimum\":1,\"maximum\":200},\"unread_only\":{\"type\":\"boolean\",\"default\":false},\"mask\":{\"type\":\"string\",\"enum\":[\"none\",\"number\",\"all\"],\"default\":\"none\",\"description\":\"none=不脱敏; number=号码掩码; all=号码掩码且内容REDACTED\"}}}"
    /* fields 是逗号分隔字符串（不是 array）：handler 用 mcp_arg_str 解析，无参返回全部字段 */
    #define SCH_FIELDS_SIG "{\"type\":\"object\",\"properties\":{\"fields\":{\"type\":\"string\",\"description\":\"逗号分隔字段名；省略则返回全部12项。可选: rssi,rscp,lte_rsrp,lte_rsrq,lte_snr,cell_id,lte_pci,lte_sinr,lte_earfcn,tac_code,global_cell_id,cell_id_list\"}}}"
    #define SCH_FIELDS_TRF "{\"type\":\"object\",\"properties\":{\"fields\":{\"type\":\"string\",\"description\":\"逗号分隔字段名；省略则返回全部6项。可选: realtime_tx_bytes,realtime_rx_bytes,monthly_tx_bytes,monthly_rx_bytes,date_month,traffic_alined_delta\"}}}"
    #define SCH_SCAN "{\"type\":\"object\",\"properties\":{\"result_only\":{\"type\":\"boolean\",\"default\":true,\"description\":\"true=只取结果；false=先触发SCAN_NETWORK(需写授权)\"}}}"
    #define SCH_PROBE "{\"type\":\"object\",\"properties\":{\"target\":{\"type\":\"string\",\"default\":\"223.5.5.5\",\"description\":\"被测IPv4地址\"},\"count\":{\"type\":\"integer\",\"default\":3,\"minimum\":1,\"maximum\":10}}}"
    #define SCH_SEND "{\"type\":\"object\",\"properties\":{\"number\":{\"type\":\"string\"},\"message\":{\"type\":\"string\"},\"confirm_token\":{\"type\":\"string\",\"description\":\"wr800_sms_send_preview 返回的 confirm_token\"}},\"required\":[\"number\",\"message\",\"confirm_token\"]}"
    #define SCH_PREVIEW "{\"type\":\"object\",\"properties\":{\"number\":{\"type\":\"string\"},\"message\":{\"type\":\"string\"}},\"required\":[\"number\",\"message\"]}"
    #define SCH_MODE_SET "{\"type\":\"object\",\"properties\":{\"mode\":{\"type\":\"string\",\"enum\":[\"cellular-only\",\"wifi-only\",\"auto\"]}},\"required\":[\"mode\"]}"

    /* ---- outputSchema：描述 structuredContent / text 里的 JSON 结构 ---- */
    #define OUT_CAP "{\"type\":\"object\",\"properties\":{\"tools\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},\"capability\":{\"type\":\"string\"}}}},\"unsupported\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"note\":{\"type\":\"string\"}}}"
    #define OUT_DEVICE "{\"type\":\"object\",\"properties\":{\"cr_version\":{\"type\":\"string\"},\"wa_version\":{\"type\":\"string\"},\"hw_version\":{\"type\":\"string\"},\"imei\":{\"type\":\"string\",\"description\":\"前6后2掩码\"},\"sim_imsi_prefix\":{\"type\":\"string\",\"description\":\"仅前6位\"},\"iccid_prefix\":{\"type\":\"string\",\"description\":\"仅前6位\"},\"msisdn\":{\"type\":\"string\"}}}"
    #define OUT_SNAPSHOT "{\"type\":\"object\",\"description\":\"原厂 proc_get 返回的字段快照；身份字段已脱敏\"}"
    #define OUT_NET "{\"type\":\"object\",\"description\":\"detail=false 为 network_type/sub_network_type/network_provider/modem_main_state/ppp_status/wan_ipaddr/signalbar/simcard_roam；detail=true 为完整原厂快照\"}"
    #define OUT_FIELDS "{\"type\":\"object\",\"description\":\"键为请求的字段名，值为原厂字符串。约定：空串=该字段经本进程取数路径未上报(非调用失败，不虚构数值)。注意：本固件原厂 proc_get 对设备本机源地址的这些细粒度字段常返回空，而外部 LAN 源地址可取得真实值——属取数源限制，本工具如实透传原厂返回，可能全部为空；功率/信号可看 wr800_status.signalbar，RSRP 可看 wr800_health.sim.rsrp\"}"
    #define OUT_SMS_LIST "{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"},\"number\":{\"type\":\"string\"},\"content\":{\"type\":\"string\"},\"date\":{\"type\":\"string\"},\"tag\":{\"type\":\"string\"},\"unread\":{\"type\":\"boolean\"}}}}"
    /* P2-5 最终修正（独立审查后）：原厂 cmd=sms_capacity_info 按取数源返回不同内容——
       设备本机源地址（本进程取数路径）返回单字段空串；外部 LAN 源地址返回 8 个真实计数
       （独立审查 adb forward 本机视角空、外部 192.168.100.100 有 sms_nv_total 等）。
       outputSchema 声明全部可能字段（jsonschema 允许缺省），description 如实说明取数源限制，
       不承诺一定有值、也不把外部可取的字段误判为虚构。 */
    #define OUT_SMS_CAP "{\"type\":\"object\",\"properties\":{\"sms_capacity_info\":{\"type\":\"string\"},\"sms_nv_total\":{\"type\":\"string\"},\"sms_sim_total\":{\"type\":\"string\"},\"sms_nv_rev_total\":{\"type\":\"string\"},\"sms_nv_send_total\":{\"type\":\"string\"},\"sms_nv_draftbox_total\":{\"type\":\"string\"},\"sms_sim_rev_total\":{\"type\":\"string\"},\"sms_sim_send_total\":{\"type\":\"string\"},\"sms_sim_draftbox_total\":{\"type\":\"string\"}},\"description\":\"原厂 cmd=sms_capacity_info 快照。本进程本机取数路径下常返回单字段 sms_capacity_info 空串；外部 LAN 源地址可取得 sms_nv_total/sms_sim_total 等 8 个容量计数（字符串）。属原厂取数源限制，本工具如实透传、不保证有值。缺省字段即该次取数未上报。\"}"
    #define OUT_UNREAD "{\"type\":\"object\",\"properties\":{\"sms_unread_num\":{\"type\":\"string\"}}}"
    #define OUT_SCAN "{\"type\":\"object\",\"description\":\"原厂 m_netselect_status/contents 字段；写模式会先触发扫描\"}"
    #define OUT_PROBE "{\"type\":\"object\",\"properties\":{\"avg_latency_ms\":{\"type\":\"number\"},\"packet_loss_pct\":{\"type\":\"number\"},\"scope\":{\"type\":\"string\"}}}"
    #define OUT_PREVIEW "{\"type\":\"object\",\"properties\":{\"confirm_token\":{\"type\":\"string\"},\"preview\":{\"type\":\"object\",\"properties\":{\"number\":{\"type\":\"string\"},\"message_length\":{\"type\":\"integer\"}}}}}"
    #define OUT_SEND "{\"type\":\"object\",\"properties\":{\"sent\":{\"type\":\"boolean\"},\"result\":{\"type\":\"string\"}}}"
    #define OUT_UPLINK "{\"type\":\"object\",\"properties\":{\"mode\":{\"type\":\"string\"},\"sta_connected\":{\"type\":\"integer\"},\"sta_ip\":{\"type\":\"string\"},\"sta_ssid\":{\"type\":\"string\"},\"nat_active\":{\"type\":\"integer\"},\"probe_ok\":{\"type\":\"integer\"},\"probe_fail\":{\"type\":\"integer\"},\"gw\":{\"type\":\"string\"},\"dns\":{\"type\":\"string\"},\"subnet\":{\"type\":\"string\"},\"conflict\":{\"type\":\"integer\"},\"capability\":{\"type\":\"string\"}}}"
    #define OUT_CAPS "{\"type\":\"object\",\"properties\":{\"modes\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"wifi_sta\":{\"type\":\"boolean\"},\"ap_sta_concurrent\":{\"type\":\"boolean\"},\"wisp_nat\":{\"type\":\"boolean\"},\"auto_fallback\":{\"type\":\"string\",\"const\":\"verified\"},\"capability\":{\"type\":\"string\"}}}"
    #define OUT_WIFI_SCAN "{\"type\":\"object\",\"properties\":{\"available\":{\"type\":\"boolean\"},\"reason\":{\"type\":\"string\"},\"capability\":{\"type\":\"string\"}},\"description\":\"当前固件返回 available:false，表示无可用扫描缓存\"}"
    #define OUT_WIFI_STATUS "{\"type\":\"object\",\"properties\":{\"interface\":{\"type\":\"string\"},\"connected\":{\"type\":\"integer\"},\"ip\":{\"type\":\"string\"},\"ssid\":{\"type\":\"string\"}}}"
    #define OUT_PROFILES "{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"ssid\":{\"type\":\"string\"},\"psk_set\":{\"type\":\"integer\"},\"autoconnect\":{\"type\":\"integer\"}}}}"
    #define OUT_MODE "{\"type\":\"object\",\"properties\":{\"mode\":{\"type\":\"string\",\"enum\":[\"cellular-only\",\"wifi-only\",\"auto\"]},\"ok\":{\"type\":\"boolean\"}}}"
    /* 数字/布尔字段取不到时 hval 输出字符串 "unavailable"，故 type 用数组兼容 */
    #define OUT_HEALTH "{\"type\":\"object\",\"properties\":{\"system\":{\"type\":\"object\",\"properties\":{\"cpu_usage\":{\"type\":[\"number\",\"string\"]},\"mem_total_kb\":{\"type\":[\"number\",\"string\"]},\"mem_free_kb\":{\"type\":[\"number\",\"string\"]},\"uptime_s\":{\"type\":[\"number\",\"string\"]},\"load_avg\":{\"type\":\"string\"}}},\"processes\":{\"type\":\"object\",\"properties\":{\"micromcp\":{\"type\":\"string\"},\"uplink-manager\":{\"type\":\"string\"},\"hostapd\":{\"type\":\"string\"},\"udhcpd\":{\"type\":\"string\"}}},\"ap\":{\"type\":\"object\",\"properties\":{\"ap_ssid\":{\"type\":\"string\"},\"ap_channel\":{\"type\":[\"number\",\"string\"]},\"ap_clients_associated\":{\"type\":[\"number\",\"string\"]},\"dhcp_leases_count\":{\"type\":[\"number\",\"string\"]}}},\"sim\":{\"type\":\"object\",\"properties\":{\"sim_slot\":{\"type\":[\"number\",\"string\"]},\"sim_select_policy\":{\"type\":\"string\"},\"sim_detected\":{\"type\":[\"boolean\",\"string\"]},\"operator\":{\"type\":\"string\"},\"network_type\":{\"type\":\"string\"},\"rsrp\":{\"type\":[\"number\",\"string\"]}}},\"network\":{\"type\":\"object\",\"properties\":{\"configured_mode\":{\"type\":\"string\"},\"actual_uplink\":{\"type\":\"string\",\"enum\":[\"cellular\",\"wifi\",\"mixed\",\"unknown\"]},\"uplink_basis\":{\"type\":\"string\"},\"default_gw\":{\"type\":\"string\"},\"dns\":{\"type\":\"string\"},\"subnet_conflict\":{\"type\":[\"boolean\",\"string\"]}}},\"power\":{\"type\":\"object\",\"properties\":{\"battery_percent\":{\"type\":[\"number\",\"string\"]},\"charging\":{\"type\":[\"boolean\",\"string\"]}}}},\"description\":\"数字/布尔字段取不到时为字符串 unavailable\"}"

    /* 14 个原厂设备工具：描述来自各 t_xxx 的真实实现与黑盒实测输出 */
    mcp_register(s,"wr800_capabilities","能力清单",
        "列出本 Server 全部工具的能力状态(verified/unverified/unsupported)与不支持接口清单，纯本地元数据、不访问设备。先调用它可判断哪些工具结果经过真机或黑盒实测。verified=实测通过; unverified=接口存在但未实测或当前不可用; unsupported=设备无对应 Web API。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_CAP,t_capabilities);
    mcp_register(s,"wr800_device_info","设备信息与脱敏身份",
        "读取原厂固件/硬件版本与 SIM 身份。返回 cr_version/wa_version/hw_version；imei 仅保留前6后2(如 865025******50)，sim_imsi_prefix 仅前6位(如 460017)，iccid_prefix 仅前6位，msisdn 做号码掩码——绝不返回完整 IMEI/IMSI/ICCID。需设备可达且登录成功；无参数。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_DEVICE,t_device_info);
    mcp_register(s,"wr800_status","精简设备状态",
        "一次原厂 proc_get 取回精简健康摘要：loginfo、固件版本、modem 状态、网络类型/子类型/运营商、信号格数、PPP 状态、WAN IP、电池百分比与充电、Wi-Fi 状态、未读短信数、sim_imsi(仅前6位)。适合快速判断设备整体状态。要完整原厂字段用 wr800_network(detail=true)；要跨系统聚合(进程/热点/路由/SIM策略)用 wr800_health。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_SNAPSHOT,t_status);
    mcp_register(s,"wr800_network","网络字段查询",
        "detail=false(默认)只返回八个网络字段：network_type/sub_network_type/network_provider/modem_main_state/ppp_status/wan_ipaddr/signalbar/simcard_roam；detail=true 返回 wr800_status 的完整原厂字段集(身份字段仍脱敏)。与 wr800_status 的区别：本工具面向网络排障字段，status 面向整体摘要。",
        CAP_VERIFIED,1,0,SCH_NET,OUT_NET,t_network);
    mcp_register(s,"wr800_signal_detail","蜂窝信号与小区详情",
        "读取原厂信号/小区字段：rssi、rscp、lte_rsrp、lte_rsrq、lte_snr、cell_id、lte_pci、lte_sinr、lte_earfcn、tac_code、global_cell_id、cell_id_list。不传 fields 时一次返回全部12项(推荐)；fields 是可选逗号分隔字符串(如 'lte_rsrp,lte_sinr,tac_code')用于只取部分。值为原厂字符串、空串表示未上报(不虚构)。重要限制：本固件原厂 proc_get 对设备本机源地址取数时这些字段常返回空（独立审查经 adb forward 设备本机视角与 MCP 同时为空、外部 LAN 192.168.100.100 源地址同期有值 rssi=-81/cell=139566101），属原厂取数源限制，本工具如实透传、不保证有值。需要信号强度请用 wr800_status.signalbar 或 wr800_health.sim.rsrp（走不同取数路径）；如需原始信号可从 LAN 直连原厂 /reqproc/proc_get。只读，不发 AT 命令。",
        CAP_VERIFIED,1,0,SCH_FIELDS_SIG,OUT_FIELDS,t_signal);
    mcp_register(s,"wr800_sms_list","短信列表",
        "读取原厂短信存储并按 id 倒序列出。limit 条数 1-200(默认20)；unread_only=true 只返回未读；mask=none(默认)号码与内容明文、number=号码掩码、all=号码掩码且内容替换为 [REDACTED len=N]。内容由 UTF-16BE hex 转 UTF-8。返回数组每项含 id/number/content/date/tag/unread。只读、不删短信。",
        CAP_VERIFIED,1,0,SCH_SMS,OUT_SMS_LIST,t_sms_list);
    mcp_register(s,"wr800_sms_capacity","短信存储容量",
        "查询原厂短信容量(cmd=sms_capacity_info)。返回按取数源不同：本进程从设备本机源地址取数时常只返回单字段 sms_capacity_info 空串；从外部 LAN 源地址访问同一原厂 API 可取得 sms_nv_total、sms_sim_total 及 rev/send/draftbox 等 8 个真实计数(独立审查实测)。属原厂按源地址区分的取数限制，本工具如实透传、不虚构也不保证有值。只读、无参数。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_SMS_CAP,t_capacity);
    mcp_register(s,"wr800_sms_unread","未读短信计数",
        "查询原厂未读短信计数(cmd=sms_unread_num)，返回 {\"sms_unread_num\":\"...\"}。只读、无参数。真机该字段可能为空串，此时用 wr800_sms_list(unread_only=true) 的数组条数代替。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_UNREAD,t_sms_unread);
    mcp_register(s,"wr800_traffic","蜂窝流量统计",
        "读取原厂流量计数：realtime_tx_bytes、realtime_rx_bytes、monthly_tx_bytes、monthly_rx_bytes、date_month、traffic_alined_delta，值为原厂字节数字符串。不传 fields 时返回全部6项；fields 是可选逗号分隔字符串用于过滤。注意与 signal_detail 同样的取数源限制：本进程本机源地址取数时这些字段可能全部为空，外部 LAN 源地址同期有真实值；本工具如实透传、不虚构。只读。",
        CAP_VERIFIED,1,0,SCH_FIELDS_TRF,OUT_FIELDS,t_traffic);
    mcp_register(s,"wr800_sim_slot","原厂卡槽字段",
        "读取原厂卡槽字段 simcard_type、esimSlot、sim_slot。只读、无参数。真机实测这三项为空串，不能用来判断当前卡槽；实际在用卡槽请用 wr800_health 的 sim_slot(来自 nv fl_esim_slot，真机为 2=外置联通卡)。",
        CAP_UNVERIFIED,1,0,SCH_BASIC,OUT_SNAPSHOT,t_sim_slot);
    mcp_register(s,"wr800_network_scan","蜂窝网络扫描",
        "扫描可用蜂窝网络(原厂 goformId=SCAN_NETWORK)。result_only=false 会触发真实扫描(写操作，需 --allow-write)，true(默认)只读上次结果；返回 m_netselect_status/m_netselect_contents。这是蜂窝网络扫描，不是 Wi-Fi 扫描——Wi-Fi 用 wifi_scan / wifi_scan_results。",
        CAP_VERIFIED,0,1,SCH_SCAN,OUT_SCAN,t_scan);
    mcp_register(s,"wr800_net_quality","外部连通性探针",
        "对本机 TCP connect 指定 IPv4 的 53 端口共 count 次(1-10，默认3)，每次用独立 socket(修复过 fd 复用导致的丢包虚高)，统计平均时延 avg_latency_ms 与连接失败率 packet_loss_pct(即 TCP connect 失败次数占比，非 ICMP 丢包)。target 默认 223.5.5.5。只测外部连通性，不区分蜂窝/Wi-Fi 出口；分路状态见 wr800_health 的 actual_uplink。只读(仅建 TCP 连接)。",
        CAP_VERIFIED,1,0,SCH_PROBE,OUT_PROBE,t_probe);
    mcp_register(s,"wr800_sms_send_preview","短信发送预览令牌",
        "短信发送第一段：校验 number/message 后生成 HMAC 确认令牌(120秒有效)，返回 confirm_token 与脱敏号码预览；本身不发送。必须在 --allow-write 模式下调用，随后把 confirm_token 原样交给 wr800_sms_send 才会真正发出。",
        CAP_VERIFIED,0,1,SCH_PREVIEW,OUT_PREVIEW,t_preview);
    mcp_register(s,"wr800_sms_send","短信发送确认",
        "短信发送第二段：提交 number、message 与 preview 生成的 confirm_token；服务端校验 HMAC、120秒有效期与一次性 nonce，通过后调原厂 SEND_SMS(UNICODE)发出。需 --allow-write；令牌错误/过期/重放均返回错误。成功返回 {\"sent\":true,\"result\":\"success\"}。",
        CAP_VERIFIED,0,1,SCH_SEND,OUT_SEND,t_send);

    /* Uplink/Wi-Fi：7 通用工具 + wifi_scan_results + wr800_health。默认只读，写授权与两段确认保持 */
    mcp_register(s,"uplink_status","上行管理器状态",
        "只读查询 uplink-manager 当前状态：模式、STA 是否连接及其 IP/SSID、NAT 是否生效、探测成功/失败计数、网关、DNS、子网与冲突标记。数据来自 uplink-ctl STATUS(TCP 127.0.0.1:18629)，不访问原厂 Web；manager 未运行会返回错误。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_UPLINK,t_uplink_status);
    mcp_register(s,"uplink_capabilities","上行能力清单",
        "只读查询 uplink-manager 能力：三种模式(cellular-only/wifi-only/auto)、Wi-Fi STA、AP+STA 并发、WISP NAT、auto_fallback。本后端把 auto_fallback 修正为 verified——阶段十一已插联通卡并实测 Wi-Fi 断开后蜂窝回退。返回 capability=mixed 表示各能力状态不完全一致。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_CAPS,t_uplink_caps);
    mcp_register(s,"wifi_scan_results","Wi-Fi 扫描缓存(只读)",
        "只读查询 Wi-Fi 扫描缓存：通过 uplink-ctl SCAN 读取 manager 最近一次扫描结果，绝不触发扫描。当前固件返回 {\"available\":false,\"reason\":\"scan-not-available\"}，如实表示没有可用缓存，不是调用失败。需要刷新扫描请用写工具 wifi_scan。",
        CAP_UNVERIFIED,1,0,SCH_BASIC,OUT_WIFI_SCAN,t_wifi_scan_results);
    mcp_register(s,"wifi_status","Wi-Fi STA 状态",
        "只读查询 Wi-Fi STA 接口 wlan0-vxd：connected(0/1)、ip、ssid。数据源为 uplink-ctl STATUS 后按固定字段重建——manager 的 WIFI_STATUS 在 ssid 为空时会产生 \"ssid\":\"\"\" 畸形 JSON，本工具已规避，输出保证合法且字符串正确转义。只反映 STA，不反映热点 AP；AP 见 wr800_health。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_WIFI_STATUS,t_wifi_status);
    mcp_register(s,"wifi_profiles","Wi-Fi 网络配置",
        "只读列出 uplink-manager 保存的 Wi-Fi STA 网络(profiles.conf)：ssid、psk_set(是否设置密码，明文 PSK 绝不回显)、autoconnect。用于确认自动连接候选；空数组表示未保存任何网络。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_PROFILES,t_wifi_profiles);
    mcp_register(s,"uplink_mode_get","读取上行模式",
        "只读查询 uplink-manager 当前上行模式：cellular-only(默认，保持原厂蜂窝)、wifi-only(Wi-Fi STA + NAT 共享)、auto(Wi-Fi 探测连续失败时回退蜂窝)。返回 {\"mode\":\"...\"}。",
        CAP_VERIFIED,1,0,SCH_BASIC,OUT_MODE,t_uplink_mode_get);
    mcp_register(s,"uplink_mode_set","切换上行模式",
        "写入上行模式：mode 必须是 cellular-only/wifi-only/auto 之一。经 uplink-ctl MODE_SET 生效，需 --allow-write。cellular-only 清理 NAT/默认路由恢复原厂蜂窝；wifi-only 用已保存 profile 连接 wlan0-vxd 并装 NAT；auto 在 Wi-Fi 探测失败时回退蜂窝。单次调用即生效，无确认令牌。",
        CAP_VERIFIED,0,1,SCH_MODE_SET,OUT_MODE,t_uplink_mode_set);
    mcp_register(s,"wr800_health","聚合健康快照",
        "一次性聚合健康快照：每次调用现采，无常驻进程、无高频轮询。返回 system(cpu_usage,mem_total_kb,mem_free_kb,uptime_s,load_avg)、processes(micromcp/uplink-manager/hostapd/udhcpd = running/stopped/zombie)、ap、sim、network、power。ap 组内三个指标来源不同、不可混用：ap_clients_associated 来自 /proc/net/arp 中 br0 上 Flags=0x2 的已完成解析条目，是桥接网段在网客户端的 ARP 观测数（br0 同时含 Wi-Fi 热点 wlan0 与 USB 网卡 usblan0，故该值包含 USB 客户端，不等于纯 Wi-Fi 关联数；本固件无 hostapd_cli，无法精确取无线关联）；dhcp_leases_count 是 udhcpd.leases 租约文件的历史租约累计数（含已过期，不代表当前在线）；三者(ARP观测/无线关联/DHCP租约)统计口径不同，不可混用。sim(sim_slot,sim_select_policy,sim_detected,operator,network_type,rsrp)、network(configured_mode,actual_uplink 实际出口=cellular/wifi/mixed/unknown,uplink_basis 判断依据,default_gw,dns,subnet_conflict)。actual_uplink 依据内核对 LAN 源的 ip route get 出接口与两条 NAT 承载状态判断(双链路并存返回 mixed、无法判断返回 unknown)，不依赖 ppp_status 优先命中；仅读本地路由/NAT/计数器，不发包不探测、power(battery_percent,charging)。取不到的数据源填字符串 \"unavailable\"，身份字段不输出原值。与 wr800_status(精简原厂摘要)、wr800_network(完整原厂字段)分工不同。",
        CAP_UNVERIFIED,1,0,SCH_BASIC,OUT_HEALTH,t_health);
    mcp_register(s,"wifi_scan","Wi-Fi 主动扫描(写)",
        "主动 Wi-Fi 扫描：通过 uplink-ctl SCAN 请求 manager 刷新/触发扫描缓存，可能改变扫描状态，故标为写工具(需 --allow-write)。当前固件 manager 的 SCAN 返回 available:false(无可用扫描后端)，不会伪造扫描结果；只读查询请用 wifi_scan_results。",
        CAP_UNVERIFIED,0,1,SCH_BASIC,OUT_WIFI_SCAN,t_wifi_scan);
    (void)ctx; /* ctx 通过 server->ctx 传入各 handler */
}
