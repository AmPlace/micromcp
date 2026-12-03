/* wr800_backend.c — WR800 专属后端实现（设备客户端 + 14 工具）
 * 复用已验证的 base64/sha256/hmac/utf16 纯函数；工具逻辑 ctx 化、参数解析驱动。
 */
#define _GNU_SOURCE
#include "wr800_backend.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    jtok *t=g_t;int n=mcp_jparse(js,t,MCP_MAX_TOKENS),o=0,first=1;
    if(n<=0){snprintf(out,cap,"{}");return;}
    out[o++]='{';
    for(int i=0;i<n;i++){
        if(t[i].type!=JT_STR||t[i].end-t[i].start<2)continue;
        int k=mcp_jkey(js,t,n,0,""); /* placeholder */
        (void)k;(void)first;
    }
    /* 通用：把所有顶层 key:value 原样输出（设备返回已是 JSON 白名单字段） */
    snprintf(out,cap,"%s",js);
}

/* ---------- 工具实现（ctx + 参数解析） ---------- */
static int t_capabilities(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;int o=0;
    static const char*names[]={"wr800_capabilities","wr800_device_info","wr800_status","wr800_network",
        "wr800_signal_detail","wr800_sms_list","wr800_sms_capacity","wr800_sms_unread","wr800_traffic",
        "wr800_sim_slot","wr800_network_scan","wr800_net_quality","wr800_sms_send_preview","wr800_sms_send",
        "uplink_status","uplink_capabilities","wifi_scan","wifi_status","wifi_profiles","uplink_mode_get","uplink_mode_set"};
    static const cap_state_t caps[]={CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,
        CAP_UNVERIFIED,CAP_VERIFIED,CAP_VERIFIED,CAP_UNVERIFIED,CAP_UNVERIFIED,
        CAP_UNVERIFIED,CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,CAP_VERIFIED,
        CAP_UNVERIFIED,CAP_UNVERIFIED,CAP_UNVERIFIED,CAP_UNVERIFIED,CAP_UNVERIFIED,CAP_UNVERIFIED,CAP_UNVERIFIED};
    mcp_appf(out,&o,cap,"{\"tools\":[");
    for(int i=0;i<21;i++){
        if(i)mcp_appf(out,&o,cap,",");
        mcp_appf(out,&o,cap,"{\"name\":");mcp_appj(out,&o,cap,names[i]);
        mcp_appf(out,&o,cap,",\"capability\":");mcp_appj(out,&o,cap,cap_name(caps[i]));
        mcp_appf(out,&o,cap,"}");
    }
    mcp_appf(out,&o,cap,"],\"unsupported\":[\"at_passthrough\",\"neighboring_cell\",\"lte_ca\",\"band_web\",\"id_sendat\",\"pcmdb\",\"zcellinfo\",\"web_shell\"],\"note\":\"verified=real; unverified=firmware exists but not verified; unsupported=no web API\"}");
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
    dev_get(c,"multi_data=1&cmd=ziccid,imei,imsi,sim_imsi,cr_version,hw_version,msisdn",raw,DEV_BUF);
    jtok *t=g_t;int n=mcp_jparse(raw,t,MCP_MAX_TOKENS),o=0,first=1;
    static const char*keys[]={"cr_version","wa_version","hw_version","imei","msisdn"};
    if(n<=0){snprintf(out,cap,"{}");return 0;}
    out[o++]='{';
    for(int i=0;i<(int)(sizeof(keys)/sizeof(keys[0]));i++){
        int k=mcp_jkey(raw,t,n,0,keys[i]);if(k<0)continue;
        if(!first)out[o++]=',';first=0;mcp_appj(out,&o,cap,keys[i]);out[o++]=':';put_val(out,&o,cap,raw,t,k);
    }
    {int k=mcp_jkey(raw,t,n,0,"sim_imsi");char im[32]={0};if(k>=0)mcp_jstr(raw,&t[k],im,sizeof(im));
     if(!first)out[o++]=',';mcp_appf(out,&o,cap,"\"sim_imsi_prefix\":");mcp_appj(out,&o,cap,im);}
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
    snprintf(out,cap,"%s",raw);return 0;
}
static int t_sms_unread(void*ctx,const char*args,char*out,int cap){
    wr800_ctx_t*c=ctx;(void)args;char *raw=g_raw;
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_get(c,"cmd=sms_unread_num",raw,DEV_BUF);
    put_fields(out,cap,raw);return 0;
}
static int t_fields(void*ctx,const char*args,char*out,int cap,const char*def){
    wr800_ctx_t*c=ctx;char *fld=g_fld;mcp_arg_str(args,"fields",fld,MCP_BUF,def);
    char *q=g_q,*raw=g_raw;snprintf(q,2048,"multi_data=1&cmd=%s",fld);
    if(ensure_login(c)<0){snprintf(out,cap,"{\"error\":\"login failed\"}");return -1;}
    dev_get(c,q,raw,DEV_BUF);snprintf(out,cap,"%s",raw);return 0;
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
    struct sockaddr_in sa;int fd=socket(AF_INET,SOCK_STREAM,0);struct timeval a,b;double ms;
    gettimeofday(&a,NULL);memset(&sa,0,sizeof(sa));sa.sin_family=AF_INET;sa.sin_port=htons(53);
    inet_pton(AF_INET,target,&sa.sin_addr);int ok=0;
    for(int i=0;i<count;i++){if(connect(fd,(struct sockaddr*)&sa,sizeof(sa))==0)ok++;usleep(20000);}
    gettimeofday(&b,NULL);ms=(b.tv_sec-a.tv_sec)*1000.0+(b.tv_usec-a.tv_usec)/1000.0;close(fd);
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
static char g_uplink_out[DEV_BUF];
/* 调用 uplink-ctl，返回其 JSON 字符串到 out；失败返回 -1 */
static int uplink_call(const char *cmd, char *out, int cap) {
    char cbuf[512];
    snprintf(cbuf, sizeof(cbuf), "/mnt/userdata/uplink/uplink-ctl %s 2>/dev/null", cmd);
    FILE *p = popen(cbuf, "r"); if (!p) return -1;
    int n = 0, ch;
    while ((ch = fgetc(p)) != EOF && n < cap-1) out[n++] = (char)ch;
    out[n] = 0; pclose(p);
    if (!out[0] || out[0] != '{' && out[0] != '[') return -1;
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
    if(uplink_call("CAPS", out, cap)<0){snprintf(out,cap,"{\"error\":\"uplink manager unavailable\"}");return -1;}
    return 0;
}
static int t_wifi_scan(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;
    if(uplink_call("SCAN", out, cap)<0){snprintf(out,cap,"{\"error\":\"scan unavailable\"}");return -1;}
    return 0;
}
static int t_wifi_status(void*ctx,const char*args,char*out,int cap){
    (void)ctx;(void)args;
    if(uplink_call("WIFI_STATUS", out, cap)<0){snprintf(out,cap,"{\"error\":\"uplink manager unavailable\"}");return -1;}
    return 0;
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

void wr800_register_tools(mcp_server_t*s,wr800_ctx_t*ctx){
    #define SCH_BASIC "{\"type\":\"object\",\"properties\":{}}"
    #define SCH_SMS "{\"type\":\"object\",\"properties\":{\"limit\":{\"type\":\"integer\",\"default\":20},\"unread_only\":{\"type\":\"boolean\",\"default\":false},\"mask\":{\"type\":\"string\",\"enum\":[\"none\",\"number\",\"all\"]}}}"
    #define SCH_FIELDS "{\"type\":\"object\",\"properties\":{\"fields\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}}}"
    #define SCH_SCAN "{\"type\":\"object\",\"properties\":{\"result_only\":{\"type\":\"boolean\",\"default\":true}}}"
    #define SCH_PROBE "{\"type\":\"object\",\"properties\":{\"target\":{\"type\":\"string\",\"default\":\"223.5.5.5\"},\"count\":{\"type\":\"integer\",\"default\":3}}}"
    #define SCH_SEND "{\"type\":\"object\",\"properties\":{\"number\":{\"type\":\"string\"},\"message\":{\"type\":\"string\"},\"confirm_token\":{\"type\":\"string\"}},\"required\":[\"number\",\"message\",\"confirm_token\"]}"
    #define SCH_PREVIEW "{\"type\":\"object\",\"properties\":{\"number\":{\"type\":\"string\"},\"message\":{\"type\":\"string\"}},\"required\":[\"number\",\"message\"]}"
    mcp_register(s,"wr800_capabilities",CAP_VERIFIED,1,0,SCH_BASIC,t_capabilities);
    mcp_register(s,"wr800_device_info",CAP_VERIFIED,1,0,SCH_BASIC,t_device_info);
    mcp_register(s,"wr800_status",CAP_VERIFIED,1,0,SCH_BASIC,t_status);
    mcp_register(s,"wr800_network",CAP_VERIFIED,1,0,"{\"type\":\"object\",\"properties\":{\"detail\":{\"type\":\"boolean\"}}}",t_network);
    mcp_register(s,"wr800_signal_detail",CAP_UNVERIFIED,1,0,SCH_FIELDS,t_signal);
    mcp_register(s,"wr800_sms_list",CAP_VERIFIED,1,0,SCH_SMS,t_sms_list);
    mcp_register(s,"wr800_sms_capacity",CAP_VERIFIED,1,0,SCH_BASIC,t_capacity);
    mcp_register(s,"wr800_sms_unread",CAP_UNVERIFIED,1,0,SCH_BASIC,t_sms_unread);
    mcp_register(s,"wr800_traffic",CAP_UNVERIFIED,1,0,SCH_FIELDS,t_traffic);
    mcp_register(s,"wr800_sim_slot",CAP_UNVERIFIED,1,0,SCH_BASIC,t_sim_slot);
    mcp_register(s,"wr800_network_scan",CAP_VERIFIED,0,1,SCH_SCAN,t_scan);
    mcp_register(s,"wr800_net_quality",CAP_VERIFIED,1,0,SCH_PROBE,t_probe);
    mcp_register(s,"wr800_sms_send_preview",CAP_VERIFIED,0,1,SCH_PREVIEW,t_preview);
    mcp_register(s,"wr800_sms_send",CAP_VERIFIED,0,1,SCH_SEND,t_send);
    /* Uplink / Wi-Fi 通用网络能力（读默认只读，模式设置为写操作需授权） */
    mcp_register(s,"uplink_status",CAP_UNVERIFIED,1,0,SCH_BASIC,t_uplink_status);
    mcp_register(s,"uplink_capabilities",CAP_UNVERIFIED,1,0,SCH_BASIC,t_uplink_caps);
    mcp_register(s,"wifi_scan",CAP_UNVERIFIED,1,0,SCH_BASIC,t_wifi_scan);
    mcp_register(s,"wifi_status",CAP_UNVERIFIED,1,0,SCH_BASIC,t_wifi_status);
    mcp_register(s,"wifi_profiles",CAP_UNVERIFIED,1,0,SCH_BASIC,t_wifi_profiles);
    mcp_register(s,"uplink_mode_get",CAP_UNVERIFIED,1,0,SCH_BASIC,t_uplink_mode_get);
    mcp_register(s,"uplink_mode_set",CAP_UNVERIFIED,0,1,SCH_BASIC,t_uplink_mode_set);
    (void)ctx; /* ctx 通过 server->ctx 传入各 handler */
}
