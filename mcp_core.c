/* mcp_core.c — 通用 MCP 协议层实现：JSON / JSON-RPC / tool 注册 / 传输 */
#define _GNU_SOURCE
#include "mcp_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/time.h>

/* ---------- 全局工作缓冲（bss，不占栈：设备栈仅 128KB） ---------- */
static jtok g_arg_tokens[MCP_MAX_TOKENS];
static char g_r[MCP_BUF+512];
static char g_args[MCP_BUF];
static char g_payload[MCP_BUF];
static char g_wrapped[MCP_BUF+512];
static char g_line[MCP_BUF];
static char g_req[MCP_BUF];
static char g_res[MCP_BUF];
static char g_r2[MCP_BUF+512];
static char g_out[MCP_BUF+512];

/* ---------- 缓冲追加 ---------- */
void mcp_appf(char *b, int *len, int cap, const char *fmt, ...) {
    va_list ap; int n;
    if (*len >= cap - 1) return;
    va_start(ap, fmt); n = vsnprintf(b + *len, cap - *len, fmt, ap); va_end(ap);
    if (n < 0) return;
    *len += n; if (*len > cap - 1) *len = cap - 1;
}
void mcp_appj(char *b, int *len, int cap, const char *s) {
    if (*len >= cap - 1) return;
    b[(*len)++] = '"';
    for (; *s && *len < cap - 2; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { b[(*len)++] = '\\'; b[(*len)++] = c; }
        else if (c == '\n') { b[(*len)++] = '\\'; b[(*len)++] = 'n'; }
        else if (c == '\r') { b[(*len)++] = '\\'; b[(*len)++] = 'r'; }
        else if (c == '\t') { b[(*len)++] = '\\'; b[(*len)++] = 't'; }
        else if (c < 0x20) mcp_appf(b, len, cap, "\\u%04x", c);
        else b[(*len)++] = c;
    }
    if (*len < cap - 1) b[(*len)++] = '"';
}

/* ---------- JSON token ---------- */
static int g_parse_stack[MCP_MAX_TOKENS];  /* 解析栈移入 bss，避免栈溢出（设备栈仅128KB） */
int mcp_jparse(const char *js, jtok *t, int max) {
    if (max > MCP_MAX_TOKENS) return -1;
    int n = 0, *stack = g_parse_stack, sp = 0; const char *p = js;
    while (*p) {
        int type = -1, parent = sp ? stack[sp - 1] : -1;
        if (*p == '{' || *p == '[') {
            type = (*p == '{') ? JT_OBJ : JT_ARR;
            if (n >= max) return -1;
            t[n].type = type; t[n].start = (int)(p - js); t[n].end = -1;
            t[n].size = 0; t[n].parent = parent;
            if (sp >= max) return -1;
            stack[sp++] = n++;
            if (parent >= 0) t[parent].size++;
            p++;
            while (*p==' '||*p=='\t'||*p=='\r'||*p=='\n') p++;
            if ((*p=='}'&&type==JT_OBJ)||(*p==']'&&type==JT_ARR)) {
                t[n-1].end=(int)(p-js)+1; sp--; p++;
            }
            continue;
        } else if (*p=='}'||*p==']') {
            if (sp>0){t[stack[sp-1]].end=(int)(p-js)+1;sp--;} p++; continue;
        } else if (*p=='"') {
            if (n>=max) return -1;
            t[n].start=(int)(++p-js);
            while(*p&&*p!='"'){if(*p=='\\'&&p[1])p++;p++;}
            t[n].end=(int)(p-js);t[n].type=JT_STR;t[n].size=0;t[n].parent=parent;n++;
            if(parent>=0)t[parent].size++;
            if(*p=='"')p++; continue;
        } else if (*p==':'||*p==','||*p==' '||*p=='\t'||*p=='\r'||*p=='\n'){p++;continue;}
        else {
            if(n>=max)return -1;
            t[n].start=(int)(p-js);
            while(*p&&*p!=','&&*p!='}'&&*p!=']'&&*p!=' '&&*p!='\t'&&*p!='\r'&&*p!='\n')p++;
            t[n].end=(int)(p-js);t[n].type=JT_PRIM;t[n].size=0;t[n].parent=parent;n++;
            if(parent>=0)t[parent].size++; continue;
        }
    }
    return n;
}
int mcp_teq(const char*js,const jtok*t,const char*s){int len=t->end-t->start;if(len<0)return 0;return (int)strlen(s)==len&&strncmp(js+t->start,s,len)==0;}
int mcp_jkey(const char*js,const jtok*t,int n,int obj,const char*key){
    int i;
    for(i=0;i<n;i++) if(t[i].parent==obj && t[i].type==JT_STR && mcp_teq(js,&t[i],key))
        if(i+1<n && t[i+1].parent==obj) return i+1;
    return -1;
}
void mcp_jstr(const char*js,const jtok*t,char*out,int cap){
    int len=t->end-t->start,i=0,k=0;const char*p=js+t->start;
    if(len<0){out[0]=0;return;}
    while(i<len&&k<cap-1){
        if(p[i]=='\\'&&i+1<len){i++;switch(p[i]){case 'n':out[k++]='\n';break;case 'r':out[k++]='\r';break;case 't':out[k++]='\t';break;case 'u':if(i+4<len){i+=4;out[k++]='?';}break;default:out[k++]=p[i];}i++;}
        else out[k++]=p[i++];
    }
    out[k]=0;
}
int mcp_jint(const char*js,const jtok*t){char tmp[32];mcp_jstr(js,t,tmp,sizeof(tmp));return atoi(tmp);}

/* 参数解析（设备无关） */
static int arg_token(const char*args,const char*key,jtok*t,int*nt){
    *nt=mcp_jparse(args,t,MCP_MAX_TOKENS);
    if(*nt<=0)return -1;
    return mcp_jkey(args,t,*nt,0,key);
}
int mcp_arg_int(const char*args,const char*key,int def){
    jtok *t=g_arg_tokens;int n=0,k;
    k=arg_token(args,key,t,&n); if(k<0)return def;
    return mcp_jint(args,&t[k]);
}
int mcp_arg_bool(const char*args,const char*key,int def){
    jtok *t=g_arg_tokens;int n=0,k=arg_token(args,key,t,&n);char v[16]={0};
    if(k<0)return def; mcp_jstr(args,&t[k],v,sizeof(v));
    if(!strcmp(v,"true")||!strcmp(v,"1"))return 1;
    if(!strcmp(v,"false")||!strcmp(v,"0"))return 0;
    return def;
}
void mcp_arg_str(const char*args,const char*key,char*out,int cap,const char*def){
    jtok *t=g_arg_tokens;int n=0,k=arg_token(args,key,t,&n);
    if(k<0){snprintf(out,cap,"%s",def?def:"");return;}
    mcp_jstr(args,&t[k],out,cap);
}

/* ---------- 工具注册 ---------- */
const char *cap_name(cap_state_t c){
    return c==CAP_VERIFIED?"verified":c==CAP_UNVERIFIED?"unverified":"unsupported";
}
void mcp_register(mcp_server_t*s,const char*name,cap_state_t cap,int ro,int need_write,
                  const char*schema,int(*call)(void*,const char*,char*,int)){
    if(s->ntools>=64)return;
    mcp_tool_t*t=&s->tools[s->ntools++];
    t->name=name;t->cap=cap;t->read_only=ro;t->need_write_flag=need_write;
    t->schema=schema?schema:"{\"type\":\"object\",\"properties\":{}}";t->call=call;
}
int mcp_find_tool(mcp_server_t*s,const char*name){
    int i;for(i=0;i<s->ntools;i++)if(!strcmp(s->tools[i].name,name))return i;return -1;
}

/* ---------- JSON-RPC ---------- */
static void rpc_ok(int id,const char*result,char*out,int cap){
    int o=0;mcp_appf(out,&o,cap,"{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":",id);
    mcp_appf(out,&o,cap,"%s",result&&*result?result:"{}");
    mcp_appf(out,&o,cap,"}");
}
static void wrap_content(char*dst,int cap,const char*payload,int is_err){
    int o=0;mcp_appf(dst,&o,cap,"{\"content\":[{\"type\":\"text\",\"text\":");
    mcp_appj(dst,&o,cap,payload);mcp_appf(dst,&o,cap,"}]");
    if(is_err)mcp_appf(dst,&o,cap,",\"isError\":true");
    mcp_appf(dst,&o,cap,"}");
}
void mcp_handle(mcp_server_t*s,const char*req,char*out,int cap){
    jtok *t=g_arg_tokens;int n=mcp_jparse(req,t,MCP_MAX_TOKENS);
    int id=0,has_id=0,params=-1;char mname[64]={0};
    if(n<=0){snprintf(out,cap,"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}");return;}
    {int k=mcp_jkey(req,t,n,0,"id");if(k>=0){id=mcp_jint(req,&t[k]);has_id=1;}}
    {int k=mcp_jkey(req,t,n,0,"method");if(k>=0)mcp_jstr(req,&t[k],mname,sizeof(mname));}
    {int k=mcp_jkey(req,t,n,0,"params");if(k>=0)params=k;}
    /* MCP 规范：notification（无 id）不产生响应 */
    if(!has_id){out[0]=0;return;}

    if(!strcmp(mname,"initialize")){
        char *r=g_r;int o=0;
        /* 版本协商：客户端请求的版本若受支持则回显 */
        char ver[32]="2024-11-05";
        if(params>=0){int k=mcp_jkey(req,t,n,params,"protocolVersion");
            if(k>=0){char pv[32]={0};mcp_jstr(req,&t[k],pv,sizeof(pv));
                if(!strcmp(pv,"2025-06-18")||!strcmp(pv,"2025-03-26")||!strcmp(pv,"2024-11-05")||!strcmp(pv,"2024-10-07"))
                    snprintf(ver,sizeof(ver),"%s",pv);}}
        snprintf(s->protocol,sizeof(s->protocol),"%s",ver);
        mcp_appf(r,&o,MCP_BUF,"{\"protocolVersion\":\"%s\",\"capabilities\":{\"tools\":{\"listChanged\":false}},\"serverInfo\":{\"name\":\"micromcp\",\"version\":\"0.2.0\"},\"instructions\":\"WR800 read-only node; call wr800_capabilities first.\"}",ver);
        rpc_ok(id,r,out,cap);return;
    }
    if(!strcmp(mname,"ping")){rpc_ok(id,NULL,out,cap);return;}
    if(!strcmp(mname,"tools/list")){
        char *r=g_r;int o=0;mcp_appf(r,&o,MCP_BUF,"{\"tools\":[");
        for(int i=0;i<s->ntools;i++){
            mcp_tool_t*tl=&s->tools[i];
            if(i)mcp_appf(r,&o,MCP_BUF,",");
            mcp_appf(r,&o,MCP_BUF,"{\"name\":");mcp_appj(r,&o,MCP_BUF,tl->name);
            mcp_appf(r,&o,MCP_BUF,",\"description\":");
            {char d[200];snprintf(d,sizeof(d),"[%s] WR800 %s",cap_name(tl->cap),tl->name);mcp_appj(r,&o,MCP_BUF,d);}
            mcp_appf(r,&o,MCP_BUF,",\"inputSchema\":");mcp_appf(r,&o,MCP_BUF,"%s",tl->schema);
            mcp_appf(r,&o,MCP_BUF,",\"annotations\":{\"readOnlyHint\":%d,\"destructiveHint\":false}}",tl->read_only);
        }
        mcp_appf(r,&o,MCP_BUF,"]}");rpc_ok(id,r,out,cap);return;
    }
    if(!strcmp(mname,"tools/call")){
        char name[64]={0};char *args=g_args;
        if(params>=0){
            int k=mcp_jkey(req,t,n,params,"name");if(k>=0)mcp_jstr(req,&t[k],name,sizeof(name));
            k=mcp_jkey(req,t,n,params,"arguments");
            if(k>=0){ /* 把 arguments 对象原文拷出 */
                int st=t[k].start,en=t[k].end;if(en>=st && en-st<(int)MCP_BUF){memcpy(args,req+st,en-st);args[en-st]=0;}else args[0]=0;}
        }
        int ti=mcp_find_tool(s,name);
        if(ti<0){char r[160];snprintf(r,sizeof(r),"{\"content\":[{\"type\":\"text\",\"text\":\"unknown tool\"}],\"isError\":true}");rpc_ok(id,r,out,cap);return;}
        mcp_tool_t*tl=&s->tools[ti];
        if(tl->need_write_flag&&!s->allow_write){
            char r[256];snprintf(r,sizeof(r),"{\"content\":[{\"type\":\"text\",\"text\":\"write tool disabled: start with --allow-write\"}],\"isError\":true}");rpc_ok(id,r,out,cap);return;}
        char *payload=g_payload;payload[0]=0;int err=tl->call(s->ctx,args,payload,MCP_BUF);
        char *r=g_r2;
        if(err){snprintf(r,MCP_BUF,"%s",payload);}
        else{
            /* 在结果对象末尾 } 前插入 _capability 标记 */
            int e=(int)strlen(payload);while(e>0&&(payload[e-1]==' '||payload[e-1]=='\n'))e--;
            if(e>0&&payload[0]=='{'&&payload[e-1]=='}'){
                snprintf(r,MCP_BUF,"%.*s,\"_capability\":\"%s\"}",e-1,payload,cap_name(tl->cap));
            } else snprintf(r,MCP_BUF,"%s",payload);
        }
        char *wrapped=g_wrapped;wrap_content(wrapped,sizeof(g_wrapped),r,err);
        rpc_ok(id,wrapped,out,cap);return;
    }
    if(!strcmp(mname,"resources/list")||!strcmp(mname,"prompts/list")){
        rpc_ok(id,"{\"resources\":[],\"prompts\":[]}",out,cap);return;
    }
    snprintf(out,cap,"{\"jsonrpc\":\"2.0\",\"id\":%d,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}",id);
}

/* ---------- 传输 ---------- */
void mcp_serve_stdio(mcp_server_t*s){
    char *line=g_line;
    while(fgets(line,MCP_BUF,stdin)){
        char *out=g_out;out[0]=0;mcp_handle(s,line,out,MCP_BUF+512);
        if(out[0]){printf("%s\n",out);fflush(stdout);}
    }
}
/* 严格解析 Authorization: Bearer <token> 请求头（大小写不敏感 header 名） */
static int check_bearer(const char *req, const char *expect) {
    if (!expect || !expect[0]) return 1;              /* 未配置 token：不鉴权 */
    const char *p = req;
    while ((p = strstr(p, "\n")) != NULL) {
        p++;
        if (*p == '\r') p++;
        if (!*p || p[0]=='\n' || (p[0]=='\r' && p[1]=='\n')) break; /* 到 header 末尾 */
        /* 匹配 "Authorization:" 大小写不敏感 */
        static const char *h = "authorization:";
        int i;
        for (i = 0; h[i] && ((p[i]>=0x41&&p[i]<=0x5a)?(p[i]|0x20):p[i])==h[i]; i++) {}
        if (h[i]==0) {
            const char *v = p + i;
            while (*v==' '||*v=='\t') v++;
            static const char *b = "Bearer ";
            int j;
            for (j = 0; b[j] && ((v[j]>=0x41&&v[j]<=0x5a)?(v[j]|0x20):v[j])==((b[j]>=0x41&&b[j]<=0x5a)?(b[j]|0x20):b[j]); j++) {}
            if (b[j]==0) {
                const char *tok = v + j;
                const char *e = tok;
                while (*e && *e!='\r' && *e!='\n' && *e!=' ') e++;
                int len = (int)(e - tok);
                if (len == (int)strlen(expect) && strncmp(tok, expect, len)==0) return 1;
            }
        }
    }
    return 0;
}

void mcp_serve_http(mcp_server_t*s,const char*host,int port){
    int srv=socket(AF_INET,SOCK_STREAM,0),one=1;
    setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    /* 网卡级隔离：绑定物理接口，IP 属于主机，仅绑 IP 不足以限制其它接口 */
    if(s->iface[0]){
        if(setsockopt(srv,SOL_SOCKET,SO_BINDTODEVICE,s->iface,strlen(s->iface)+1)<0){
            perror("SO_BINDTODEVICE"); close(srv); return;
        }
        fprintf(stderr,"micromcp bound to iface %s\n",s->iface);
    }
    struct sockaddr_in sa;memset(&sa,0,sizeof(sa));sa.sin_family=AF_INET;sa.sin_port=htons(port);
    inet_pton(AF_INET,host,&sa.sin_addr);
    if(bind(srv,(struct sockaddr*)&sa,sizeof(sa))<0||listen(srv,4)<0){perror("bind/listen");close(srv);return;}
    fprintf(stderr,"micromcp HTTP on %s:%d/mcp\n",host,port);
    while(1){
        int c=accept(srv,NULL,NULL);if(c<0)continue;
        /* 加固：连接收发超时，异常/半开连接不会永久阻塞单线程服务 */
        struct timeval tv; tv.tv_sec=5; tv.tv_usec=0;
        setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
        setsockopt(c,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
        char *req=g_req;int total=0,n;
        while(total<MCP_BUF-1&&(n=read(c,req+total,MCP_BUF-1-total))>0){
            total+=n;
            char*p=strstr(req,"\r\n\r\n");
            if(!p) p=strstr(req,"\n\n");   /* 兼容真机 LFLF 分隔 */
            if(p){char*cl=strstr(req,"Content-Length: ");
                if(cl){int want=atoi(cl+16);
                    if(want<0||want>MCP_BUF) { break; } /* 异常长度：停止读取，后面按短请求处理 */
                    int hlen=(int)(p+4-req); if(p>=req+2 && p[-1]=='\n'&&p[-2]!='\r')hlen=(int)(p+2-req);
                    if(total-hlen>=want)break;
                }else break;}
        }
        if(total<=0){close(c);continue;}
        req[total]=0;
        char*body=strstr(req,"\r\n\r\n");
        if(body) body+=4;
        else { char*q=strstr(req,"\n\n"); body=q?q+2:""; }   /* LFLF 兼容 (P2-3) */
        int auth=check_bearer(req, s->token);
        char *out=g_out;
        if(strncmp(req,"GET ",4)==0){
            int is_health = (strstr(req,"GET /health ")!=NULL || strstr(req,"GET /health HTTP")!=NULL);
            if(!auth) snprintf(out,MCP_BUF+512,"HTTP/1.0 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
            else if(is_health){
                const char *hb = "{\"ok\":true,\"srv\":\"mm\"}";
                snprintf(out,MCP_BUF+512,"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",(int)strlen(hb),hb);
            } else snprintf(out,MCP_BUF+512,"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }else if(!auth){
            snprintf(out,MCP_BUF+512,"HTTP/1.0 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
        }else{
            char *res=g_res;mcp_handle(s,body,res,MCP_BUF);
            snprintf(out,MCP_BUF+512,"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",(int)strlen(res),res);
        }
        size_t wr=0,total_w=strlen(out);
        while(wr<total_w){ ssize_t w=write(c,out+wr,total_w-wr); if(w<=0)break; wr+=(size_t)w; }
        close(c);
    }
}
