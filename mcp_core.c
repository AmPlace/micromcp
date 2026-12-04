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
    if (*len < cap) b[*len] = 0;   /* 保证 null 结尾，避免复用缓冲时旧字节残留 (阶段12) */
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
void mcp_register(mcp_server_t*s,const char*name,const char*title,const char*description,
                  cap_state_t cap,int ro,int need_write,const char*schema,
                  const char*output_schema,int(*call)(void*,const char*,char*,int)){
    if(s->ntools>=64)return;
    mcp_tool_t*t=&s->tools[s->ntools++];
    t->name=name;t->title=title;t->description=description;t->cap=cap;
    t->read_only=ro;t->need_write_flag=need_write;
    t->schema=schema?schema:"{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false}";
    t->output_schema=output_schema;t->call=call;
}
int mcp_find_tool(mcp_server_t*s,const char*name){
    int i;for(i=0;i<s->ntools;i++)if(!strcmp(s->tools[i].name,name))return i;return -1;
}

/* ---------- JSON-RPC 2.0 / MCP 2026-07-28 ---------- */
/* rpc_ok 产生 result 信封；result 必须自带 resultType，serverInfo 盖章在 _meta */
static void rpc_ok(int id,const char*result,int http_err,char*out,int cap){
    int o=0;
    mcp_appf(out,&o,cap,"{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":",id);
    if(result&&*result) mcp_appf(out,&o,cap,"%s",result);
    else mcp_appf(out,&o,cap,"{\"resultType\":\"complete\"}");
    mcp_appf(out,&o,cap,"}");
    (void)http_err;
}
/* 错误响应：code/message/data；本函数把 http_err 写到全局供传输层用 */
static int g_http_status;   /* 200/400/404，由 handle 设置 */
static void rpc_err(int id,int code,const char*msg,const char*data,char*out,int cap){
    int o=0;
    g_http_status=(code==ERR_METHOD_NOT_FOUND)?404:400;
    mcp_appf(out,&o,cap,"{\"jsonrpc\":\"2.0\",\"id\":%d,\"error\":{\"code\":%d,\"message\":",id,code);
    mcp_appj(out,&o,cap,msg);
    if(data&&*data) mcp_appf(out,&o,cap,",\"data\":%s",data);
    mcp_appf(out,&o,cap,"}}");
}
/* 结果体统一尾部：resultType + _meta.serverInfo + 缓存提示 */
static void result_tail(char*b,int*o,int cap,int with_cache){
    if(with_cache) mcp_appf(b,o,cap,",\"ttlMs\":%d,\"cacheScope\":\"%s\"",MCP_TTL_MS,MCP_CACHE_SCOPE);
    mcp_appf(b,o,cap,",\"_meta\":{\"" MCP_META_SINFO_KEY "\":{\"name\":\"micromcp\",\"version\":\"0.2.0\"}}}");
}
/* 从 params._meta 读协议版本；缺失返回空。校验在 handle 内 */
static void get_meta_version(const char*req,jtok*t,int n,int params,char*ver,int cap){
    ver[0]=0;
    if(params<0)return;
    int k=mcp_jkey(req,t,n,params,"_meta");if(k<0)return;
    int m=k;
    int v=mcp_jkey(req,t,n,m,MCP_META_VERSION_KEY);
    if(v>=0)mcp_jstr(req,&t[v],ver,cap);
}
/* server/discover 结果 */
static void do_discover(int id,char*out,int cap){
    char*r=g_r;int o=0;
    mcp_appf(r,&o,MCP_BUF,"{\"resultType\":\"complete\",\"supportedVersions\":[\"" MCP_VERSION "\"],"
             "\"capabilities\":{\"tools\":{\"listChanged\":false}},"
             "\"instructions\":\"WR800 embedded node; call wr800_health for aggregated status; write tools require --allow-write\"");
    result_tail(r,&o,MCP_BUF,1);
    rpc_ok(id,r,0,out,cap);
}
/* tools/list 结果：完整描述+schema+outputSchema+annotations */
static void do_tools_list(mcp_server_t*s,int id,char*out,int cap){
    char*r=g_r;int o=0;mcp_appf(r,&o,MCP_BUF,"{\"resultType\":\"complete\",\"tools\":[");
    for(int i=0;i<s->ntools;i++){
        mcp_tool_t*tl=&s->tools[i];
        if(i)mcp_appf(r,&o,MCP_BUF,",");
        mcp_appf(r,&o,MCP_BUF,"{\"name\":");mcp_appj(r,&o,MCP_BUF,tl->name);
        if(tl->title&&*tl->title){mcp_appf(r,&o,MCP_BUF,",\"title\":");mcp_appj(r,&o,MCP_BUF,tl->title);}
        mcp_appf(r,&o,MCP_BUF,",\"description\":");mcp_appj(r,&o,MCP_BUF,tl->description?tl->description:"");
        mcp_appf(r,&o,MCP_BUF,",\"inputSchema\":");mcp_appf(r,&o,MCP_BUF,"%s",tl->schema);
        if(tl->output_schema&&*tl->output_schema){mcp_appf(r,&o,MCP_BUF,",\"outputSchema\":");mcp_appf(r,&o,MCP_BUF,"%s",tl->output_schema);}
        mcp_appf(r,&o,MCP_BUF,",\"annotations\":{\"readOnlyHint\":%d,\"destructiveHint\":%s}}",
                 tl->read_only,tl->need_write_flag?"true":"false");
    }
    mcp_appf(r,&o,MCP_BUF,"]");
    result_tail(r,&o,MCP_BUF,1);
    rpc_ok(id,r,0,out,cap);
}

void mcp_handle(mcp_server_t*s,const char*req,char*out,int cap,
                const char*hdr_ver,const char*hdr_method){
    g_http_status=200;
    jtok*t=g_arg_tokens;int n=mcp_jparse(req,t,MCP_MAX_TOKENS);
    int id=0,has_id=0,params=-1;char mname[64]={0};
    if(n<=0){rpc_err(0,ERR_PARSE,"Parse error",NULL,out,cap);return;}
    {int k=mcp_jkey(req,t,n,0,"id");if(k>=0){id=mcp_jint(req,&t[k]);has_id=1;}}
    {int k=mcp_jkey(req,t,n,0,"method");if(k>=0)mcp_jstr(req,&t[k],mname,sizeof(mname));}
    {int k=mcp_jkey(req,t,n,0,"params");if(k>=0)params=k;}
    /* notification（无 id）不产生响应 */
    if(!has_id){out[0]=0;return;}

    /* 2026-07-28 无状态：每个请求 _meta 必带协议版本；不支持 → -32022 */
    char ver[32]={0};get_meta_version(req,t,n,params,ver,sizeof(ver));

    /* P1-3：MCP 2026-07-28 校验阶梯 rung-2 —— 传输层 header 与 body 信封一致性。
       规范顺序：rung-1(_meta 完整) → rung-2(header 一致) → rung-3(supported version)。
       header 与 body 不一致 → -32020（HeaderMismatch），HTTP 400。
       只在 body 版本非空时比对；缺失版本由下方 rung-3 报 -32022，避免掩盖缺 _meta。
       不改变协议方向：仍只接受 2026-07-28，不引入任何旧协议兼容层。 */
    if(ver[0]){
        if(hdr_ver&&*hdr_ver&&strcmp(hdr_ver,ver)){
            char data[160];int d=0;
            mcp_appf(data,&d,sizeof(data),"{\"supported\":[\"" MCP_VERSION "\"],\"requested\":");
            mcp_appj(data,&d,sizeof(data),hdr_ver);
            mcp_appf(data,&d,sizeof(data),",\"bodyVersion\":");
            mcp_appj(data,&d,sizeof(data),ver);
            mcp_appf(data,&d,sizeof(data),"}");
            rpc_err(id,ERR_HEADER_MISMATCH,"Protocol version header mismatch",data,out,cap);
            return;
        }
        if(hdr_method&&*hdr_method&&strcmp(hdr_method,mname)){
            rpc_err(id,ERR_HEADER_MISMATCH,"Method header mismatch",NULL,out,cap);
            return;
        }
    }
    if(!ver[0]||strcmp(ver,MCP_VERSION)){
        char data[128];snprintf(data,sizeof(data),"{\"supported\":[\"" MCP_VERSION "\"],\"requested\":");
        int o=(int)strlen(data);mcp_appj(data,&o,sizeof(data),ver[0]?ver:"");
        mcp_appf(data,&o,sizeof(data),"}>");data[o-1]=0;  /* 用 } 收尾 */
        rpc_err(id,ERR_UNSUPPORTED_VERSION,"Unsupported protocol version",data,out,cap);
        return;
    }

    if(!strcmp(mname,"server/discover")){do_discover(id,out,cap);return;}
    if(!strcmp(mname,"tools/list")){do_tools_list(s,id,out,cap);return;}
    /* 2026-07-28 已移除 initialize/ping/resources/prompts；未知方法一律 -32601 */
    if(!strcmp(mname,"tools/call")){
        char name[64]={0};char*args=g_args;args[0]=0;
        if(params>=0){
            int k=mcp_jkey(req,t,n,params,"name");if(k<0){rpc_err(id,ERR_INVALID_PARAMS,"missing tool name",NULL,out,cap);return;}
            mcp_jstr(req,&t[k],name,sizeof(name));
            k=mcp_jkey(req,t,n,params,"arguments");
            if(k>=0){int st=t[k].start,en=t[k].end;if(en>=st&&en-st<(int)MCP_BUF){memcpy(args,req+st,en-st);args[en-st]=0;}}
        } else {rpc_err(id,ERR_INVALID_PARAMS,"missing params",NULL,out,cap);return;}
        int ti=mcp_find_tool(s,name);
        if(ti<0){rpc_err(id,ERR_METHOD_NOT_FOUND,"Tool not found",NULL,out,cap);return;}
        mcp_tool_t*tl=&s->tools[ti];
        if(tl->need_write_flag&&!s->allow_write){
            /* 权限拒绝是工具执行错误 → isError:true，不是协议错误 */
            char r[512];int o=0;
            mcp_appf(r,&o,sizeof(r),"{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":");
            mcp_appj(r,&o,sizeof(r),"write tool disabled: start with --allow-write");
            mcp_appf(r,&o,sizeof(r),"}],\"isError\":true");result_tail(r,&o,sizeof(r),0);
            rpc_ok(id,r,0,out,cap);return;
        }
        char*payload=g_payload;payload[0]=0;int err=tl->call(s->ctx,args,payload,MCP_BUF);
        /* payload 是工具返回的 result 体（可能含 content 或纯 JSON）。
           构造 CallToolResult：resultType + content[text] + structuredContent(若为对象) + isError */
        char*r=g_r2;int o=0;
        mcp_appf(r,&o,MCP_BUF,"{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":");
        mcp_appj(r,&o,MCP_BUF,payload);mcp_appf(r,&o,MCP_BUF,"}]");
        /* structuredContent：2026-07-28 允许任意 JSON。对象和数组型工具结果都必须带，
           否则声明了 outputSchema 的数组工具(wr800_sms_list/wifi_profiles)会被严格 SDK
           判为 "has an output schema but did not return structured content"（P1-1）。 */
        int pl=(int)strlen(payload);
        int isjson = pl>1 && ((payload[0]=='{')||(payload[0]=='['));
        if(isjson&&!err){mcp_appf(r,&o,MCP_BUF,",\"structuredContent\":");mcp_appf(r,&o,MCP_BUF,"%s",payload);}
        if(err)mcp_appf(r,&o,MCP_BUF,",\"isError\":true");
        result_tail(r,&o,MCP_BUF,0);
        rpc_ok(id,r,0,out,cap);return;
    }
    rpc_err(id,ERR_METHOD_NOT_FOUND,"Method not found",NULL,out,cap);
}

/* ---------- 传输 ---------- */
void mcp_serve_stdio(mcp_server_t*s){
    char *line=g_line;
    while(fgets(line,MCP_BUF,stdin)){
        char *out=g_out;out[0]=0;mcp_handle(s,line,out,MCP_BUF+512,NULL,NULL);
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
/* 大小写不敏感地提取一个 HTTP 请求头的值到 out（P1-3）：找不到/空值返回 0。
   与 check_bearer 同一套逐字符小写比较，兼容真机 LFLF 分隔。 */
static int get_header(const char *req, const char *name, char *out, int cap) {
    const char *p = req;
    static const char *sep[2] = {"\r\n", "\n"};
    for (int s = 0; s < 2; s++) {
        p = req;
        while ((p = strstr(p, sep[s])) != NULL) {
            p += strlen(sep[s]);
            if (!*p) break;
            int i = 0;
            for (; name[i] && p[i]; i++) {
                char c = p[i]; if (c >= 0x41 && c <= 0x5a) c |= 0x20;
                if (c != name[i]) break;
            }
            if (name[i] == 0 && p[i] == ':') {
                const char *v = p + i + 1;
                while (*v == ' ' || *v == '\t') v++;
                int k = 0; while (*v && *v != '\r' && *v != '\n' && k < cap - 1) out[k++] = *v++;
                out[k] = 0; return 1;
            }
        }
    }
    out[0] = 0; return 0;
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
            /* P1-3：提取传输层协议头，交给 handle 做 rung-2 一致性校验 */
            char hv[64]={0},hm[64]={0};
            get_header(req,"mcp-protocol-version",hv,sizeof(hv));
            get_header(req,"mcp-method",hm,sizeof(hm));
            char *res=g_res;mcp_handle(s,body,res,MCP_BUF,
                                       hv[0]?hv:NULL, hm[0]?hm:NULL);
            const char*hs = g_http_status==404?"404 Not Found":g_http_status==400?"400 Bad Request":"200 OK";
            snprintf(out,MCP_BUF+512,"HTTP/1.0 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",hs,(int)strlen(res),res);
        }
        size_t wr=0,total_w=strlen(out);
        while(wr<total_w){ ssize_t w=write(c,out+wr,total_w-wr); if(w<=0)break; wr+=(size_t)w; }
        close(c);
    }
}
