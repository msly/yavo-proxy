/* Linux test-only harness for an already tested proxy executable.
 * No network configuration or device operations. The wrapper must prove a
 * separate user/net namespace with only lo, then assign documentation IPs.
 * Each socket is limited to that fixture, and the two hops implement only
 * the expected SOCKS greeting/request and exact byte exchange for a test.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { LIMIT_MS = 4000 };
typedef struct { int af; uint8_t ip[16]; uint16_t port; } Endpoint;
static pid_t child = -1;
static int out_fd = -1, err_fd = -1;
static char config_path[64];
static unsigned checks;

static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void cleanup(void) {
    if (child > 0) {
        (void)kill(child, SIGKILL); // only the exact owned fixture child
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
        child = -1;
    }
    if (out_fd >= 0) close(out_fd);
    if (err_fd >= 0) close(err_fd);
    if (config_path[0]) unlink(config_path);
}
static void die(const char *expr, int line) {
    int saved = errno;
    if (err_fd >= 0) {
        char b[1024];
        int flags = fcntl(err_fd,F_GETFL);
        if (flags >= 0 && fcntl(err_fd,F_SETFL,flags|O_NONBLOCK) == 0) {
            ssize_t got = read(err_fd,b,sizeof b);
            if (got > 0) (void)write(STDERR_FILENO,b,(size_t)got);
        }
    }
    fprintf(stderr,"fixture failed at %d: %s (errno %d)\n",line,expr,saved);
    fprintf(stdout,"{\"status\":\"failed\",\"checks\":%u}\n",checks);
    exit(1);
}
#define MUST(expr) do { if (!(expr)) die(#expr,__LINE__); } while(0)

static int ready(int fd, short events, int64_t end) {
    for (;;) {
        int64_t n=now_ms();
        MUST(n >= 0);
        if (n >= end) return 0;
        struct pollfd p={.fd=fd,.events=events};
        int rc=poll(&p,1,(int)(end-n));
        if (rc<0 && errno==EINTR) continue;
        MUST(rc>=0);
        if (!rc) return 0;
        MUST(!(p.revents&POLLNVAL));
        return p.revents;
    }
}
static int64_t deadline(void) {
    int64_t n=now_ms();MUST(n>=0);return n+LIMIT_MS;
}
static void send_bytes(int fd, const void *data, size_t n) {
    const uint8_t *p=data;
    int64_t end=deadline();
    while(n) {
        MUST(ready(fd,POLLOUT,end));
        ssize_t w=send(fd,p,n,MSG_NOSIGNAL|MSG_DONTWAIT);
        if (w<0 && (errno==EINTR || errno==EAGAIN)) continue;
        MUST(w>0 && (size_t)w<=n);p+=w;n-=(size_t)w;
    }
}
static void read_bytes(int fd, void *data, size_t n) {
    uint8_t *p=data;
    int64_t end=deadline();
    while(n) {
        MUST(ready(fd,POLLIN,end));
        ssize_t r=recv(fd,p,n,MSG_DONTWAIT);
        if (r<0 && (errno==EINTR || errno==EAGAIN)) continue;
        MUST(r>0 && (size_t)r<=n);p+=r;n-=(size_t)r;
    }
}
static void eof(int fd) {
    uint8_t byte;
    int64_t end=deadline();
    for (;;) {
        MUST(ready(fd,POLLIN,end));
        ssize_t r=recv(fd,&byte,1,MSG_DONTWAIT);
        if (r<0 && (errno==EINTR || errno==EAGAIN)) continue;
        MUST(r==0);return;
    }
}
static void expect_idle(int fd) {
    struct pollfd p={.fd=fd,.events=POLLIN};
    int rc;
    do { rc=poll(&p,1,120); } while(rc<0 && errno==EINTR);
    MUST(rc==0);
}

static Endpoint ep(int af,const char *text,uint16_t port) {
    Endpoint e={.af=af,.port=port};
    MUST(inet_pton(af,text,e.ip)==1);
    return e;
}
static bool eq(Endpoint a,Endpoint b) {
    return a.af==b.af && a.port==b.port &&
      !memcmp(a.ip,b.ip,a.af==AF_INET?4u:16u);
}
static void authority(Endpoint a,char b[80]) {
    char ip[INET6_ADDRSTRLEN];
    MUST(inet_ntop(a.af,a.ip,ip,sizeof ip)!=NULL);
    int n=snprintf(b,80,a.af==AF_INET?"%s:%u":"[%s]:%u",ip,(unsigned)a.port);
    MUST(n>0 && n<80);
}
static socklen_t sockaddr_for(Endpoint e,struct sockaddr_storage *s) {
    memset(s,0,sizeof *s);
    if(e.af==AF_INET) {
        struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(e.port)};
        memcpy(&a.sin_addr,e.ip,4);memcpy(s,&a,sizeof a);return sizeof a;
    }
    MUST(e.af==AF_INET6);
    struct sockaddr_in6 a={.sin6_family=AF_INET6,.sin6_port=htons(e.port)};
    memcpy(&a.sin6_addr,e.ip,16);memcpy(s,&a,sizeof a);return sizeof a;
}
static Endpoint socket_ep(int fd,bool peer) {
    struct sockaddr_storage s={0};socklen_t n=sizeof s;
    MUST((peer?getpeername(fd,(struct sockaddr *)&s,&n):getsockname(fd,(struct sockaddr *)&s,&n))==0);
    Endpoint e={.af=s.ss_family};
    if(e.af==AF_INET) {
        struct sockaddr_in a;MUST(n>=sizeof a);memcpy(&a,&s,sizeof a);
        memcpy(e.ip,&a.sin_addr,4);e.port=ntohs(a.sin_port);
    } else {
        struct sockaddr_in6 a;MUST(e.af==AF_INET6 && n>=sizeof a);memcpy(&a,&s,sizeof a);
        memcpy(e.ip,&a.sin6_addr,16);e.port=ntohs(a.sin6_port);
    }
    return e;
}
static int listen_at(Endpoint *e) {
    int fd=socket(e->af,SOCK_STREAM|SOCK_CLOEXEC,0);MUST(fd>=0);
    if(e->af==AF_INET6) {int one=1;MUST(setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&one,sizeof one)==0);}
    struct sockaddr_storage a;socklen_t n=sockaddr_for(*e,&a);
    MUST(bind(fd,(struct sockaddr *)&a,n)==0 && listen(fd,8)==0);
    *e=socket_ep(fd,false);MUST(e->port>0);return fd;
}
static int dial(Endpoint e) {
    int fd=socket(e.af,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);MUST(fd>=0);
    struct sockaddr_storage a;socklen_t n=sockaddr_for(e,&a);
    if(connect(fd,(struct sockaddr *)&a,n)!=0) {
        MUST(errno==EINPROGRESS && ready(fd,POLLOUT,deadline()));
        int error;socklen_t sz=sizeof error;
        MUST(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&sz)==0 && error==0);
    }
    return fd;
}
static int accept_one(int listener,Endpoint expected) {
    MUST(ready(listener,POLLIN,deadline()));
    int fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    MUST(fd>=0 && eq(socket_ep(fd,false),expected));return fd;
}
static void check_local_peer(int fd) {
    Endpoint p=socket_ep(fd,true);
    const Endpoint allowed4[]={ep(AF_INET,"127.0.0.1",p.port),ep(AF_INET,"192.0.2.1",p.port),
        ep(AF_INET,"192.0.2.2",p.port),ep(AF_INET,"192.0.2.9",p.port)};
    const Endpoint allowed6[]={ep(AF_INET6,"::1",p.port),ep(AF_INET6,"2001:db8::1",p.port),
        ep(AF_INET6,"2001:db8::2",p.port),ep(AF_INET6,"2001:db8::9",p.port)};
    bool ok=false;
    for(size_t i=0;i<sizeof allowed4/sizeof allowed4[0];i++) if(eq(p,allowed4[i]))ok=true;
    for(size_t i=0;i<sizeof allowed6/sizeof allowed6[0];i++) if(eq(p,allowed6[i]))ok=true;
    MUST(ok);
}

static void pipe_line(int fd,char *buf,size_t cap) {
    int64_t end=deadline();size_t i=0;
    while(i+1<cap) {
        MUST(ready(fd,POLLIN,end));
        ssize_t r=read(fd,buf+i,1);if(r<0 && errno==EINTR)continue;
        MUST(r==1);if(buf[i++]=='\n'){buf[i]=0;return;}
    }
    die("readiness bound",__LINE__);
}
static uint16_t parse_port(const char *line,const char *prefix) {
    size_t n=strlen(prefix);MUST(!strncmp(line,prefix,n));
    const char *p=line+n;unsigned port=0;
    MUST(*p>='1'&&*p<='9');
    while(*p>='0'&&*p<='9'){port=port*10+(unsigned)(*p++-'0');MUST(port<=65535);}
    MUST(*p=='\n'&&p[1]==0&&port>0);return (uint16_t)port;
}
static void start_proxy(const char *exe,const char *body,bool multiple,Endpoint *web,Endpoint *socks) {
    MUST(child==-1 && out_fd==-1 && err_fd==-1 && config_path[0]==0);
    strcpy(config_path,"nonloopback-policy-XXXXXX");
    int file=mkstemp(config_path);MUST(file>=0);
    FILE *w=fdopen(file,"w");MUST(w!=NULL);
    MUST(fputs(body,w)>=0 && fclose(w)==0);
    int out[2],err[2];
    MUST(pipe2(out,O_CLOEXEC)==0 && pipe2(err,O_CLOEXEC)==0);
    child=fork();MUST(child>=0);
    if(child==0) {
        int null=open("/dev/null",O_RDONLY|O_CLOEXEC);
        if(null<0 || dup2(null,0)<0 || dup2(out[1],1)<0 || dup2(err[1],2)<0)_exit(126);
        struct rlimit limits;
        if(getrlimit(RLIMIT_NOFILE,&limits)!=0)_exit(126);
        limits.rlim_cur=limits.rlim_max<12?limits.rlim_max:12;
        if(setrlimit(RLIMIT_NOFILE,&limits)!=0)_exit(126);
        char *const args[]={(char *)exe,"--config",config_path,NULL};
        char *const env[]={"PATH=/usr/bin:/bin","LANG=C.UTF-8",NULL};
        execve(exe,args,env);
        _exit(127);
    }
    close(out[1]);close(err[1]);out_fd=out[0];err_fd=err[0];
    char line[128];pipe_line(out_fd,line,sizeof line);
    *web=ep(AF_INET,"127.0.0.1",parse_port(line,multiple?"listen.web=127.0.0.1:":"listen=127.0.0.1:"));
    if(multiple){pipe_line(out_fd,line,sizeof line);*socks=ep(AF_INET6,"::1",parse_port(line,"listen.socks=[::1]:"));}
}
static void stop_proxy(void) {
    MUST(child>0 && kill(child,SIGTERM)==0);
    int status=0;int64_t end=deadline();
    for(;;) {
        pid_t p=waitpid(child,&status,WNOHANG);
        if(p<0 && errno==EINTR)continue;
        MUST(p>=0);
        if(p==child)break;
        MUST(now_ms()<end);struct timespec t={.tv_nsec=10000000};nanosleep(&t,NULL);
    }
    child=-1;
    MUST(WIFSIGNALED(status)&&WTERMSIG(status)==SIGTERM);
    char byte;MUST(read(out_fd,&byte,1)==0 && read(err_fd,&byte,1)==0);
    close(out_fd);close(err_fd);out_fd=err_fd=-1;
    MUST(unlink(config_path)==0);config_path[0]=0;
}
static void packet(int fd,uint8_t command,Endpoint e) {
    uint8_t b[22]={5,command,0,e.af==AF_INET?1:4};
    size_t n=e.af==AF_INET?4:16;memcpy(b+4,e.ip,n);
    b[n+4]=(uint8_t)(e.port>>8);b[n+5]=(uint8_t)e.port;
    send_bytes(fd,b,n+6);
}
static Endpoint receive_packet(int fd,uint8_t expected_code) {
    uint8_t hdr[4],p[18];read_bytes(fd,hdr,4);
    MUST(hdr[0]==5&&hdr[1]==expected_code&&hdr[2]==0&&(hdr[3]==1||hdr[3]==4));
    size_t n=hdr[3]==1?4:16;read_bytes(fd,p,n+2);
    Endpoint e={.af=hdr[3]==1?AF_INET:AF_INET6,.port=(uint16_t)(((unsigned)p[n]<<8)|p[n+1])};
    memcpy(e.ip,p,n);return e;
}
static int begin(Endpoint front,Endpoint target,bool socks,const char *alias) {
    int fd=dial(front);
    char name[80];
    if(alias){int n=snprintf(name,sizeof name,"%s:%u",alias,(unsigned)target.port);MUST(n>0&&n<(int)sizeof name);}
    else authority(target,name);
    if(!socks) {
        char b[256];int n=snprintf(b,sizeof b,"CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n",name,name);
        MUST(n>0&&n<(int)sizeof b);send_bytes(fd,b,(size_t)n);
    } else {
        static const uint8_t hello[]={5,1,0};
        uint8_t ack[2];send_bytes(fd,hello,sizeof hello);read_bytes(fd,ack,2);
        MUST(ack[0]==5&&ack[1]==0);
        if(alias) {
            size_t len=strlen(alias);uint8_t b[260]={5,1,0,3};
            MUST(len>0&&len<=253);b[4]=(uint8_t)len;memcpy(b+5,alias,len);
            b[len+5]=(uint8_t)(target.port>>8);b[len+6]=(uint8_t)target.port;
            send_bytes(fd,b,len+7);
        } else packet(fd,1,target);
    }
    return fd;
}
static void http_result(int fd,int expected) {
    char b[4097]={0};size_t i=0;int64_t end=deadline();
    while(i+1<sizeof b) {
        MUST(ready(fd,POLLIN,end));
        ssize_t r=recv(fd,b+i,1,MSG_DONTWAIT);
        if(r<0&&(errno==EINTR||errno==EAGAIN))continue;
        MUST(r==1);i++;
        if(i>=4&&!memcmp(b+i-4,"\r\n\r\n",4))break;
    }
    MUST(i>=4&&!memcmp(b+i-4,"\r\n\r\n",4));int code;
    MUST(sscanf(b,"HTTP/1.%*d %d",&code)==1&&code==expected);
}
static void expect_bytes(int fd,const uint8_t *data,size_t n) {
    uint8_t b[64];MUST(n<=sizeof b);read_bytes(fd,b,n);MUST(!memcmp(b,data,n));
}
static void direct(Endpoint front,Endpoint target,int backend,bool socks,uint8_t tag) {
    int c=begin(front,target,socks,NULL);Endpoint bound={0};
    if(socks)bound=receive_packet(c,0);else http_result(c,200);
    int origin=accept_one(backend,target);check_local_peer(origin);
    if(socks)MUST(eq(bound,socket_ep(origin,true)));
    uint8_t a[]={1,tag,0,255,10},b[]={2,tag,255,0,13};
    send_bytes(c,a,sizeof a);expect_bytes(origin,a,sizeof a);
    send_bytes(origin,b,sizeof b);expect_bytes(c,b,sizeof b);
    MUST(shutdown(c,SHUT_WR)==0);eof(origin);
    MUST(shutdown(origin,SHUT_WR)==0);eof(c);
    close(origin);close(c);checks++;
}
static void chain(Endpoint front,Endpoint target,int backend,Endpoint hop,int hop_listener,
                  bool socks,const char *alias,bool refuse,uint8_t tag) {
    int c=begin(front,target,socks,alias),h=accept_one(hop_listener,hop);check_local_peer(h);
    const uint8_t hello[]={5,1,0},ack[]={5,0};expect_bytes(h,hello,3);send_bytes(h,ack,2);
    MUST(eq(receive_packet(h,1),target)); // independently observe exact selected numeric target
    if(refuse) {
        packet(h,5,ep(AF_INET,"0.0.0.0",0));
        if(socks)(void)receive_packet(c,1);else http_result(c,502);
        eof(c);close(h);close(c);expect_idle(backend);checks++;return;
    }
    int bridge=dial(target),origin=accept_one(backend,target);check_local_peer(origin);
    Endpoint bound=socket_ep(bridge,false);MUST(eq(bound,socket_ep(origin,true)));
    packet(h,0,bound);
    if(socks)MUST(eq(receive_packet(c,0),bound));else http_result(c,200);
    uint8_t a[]={3,tag,0,255,11},b[]={4,tag,255,0,12};
    send_bytes(c,a,sizeof a);expect_bytes(h,a,sizeof a);send_bytes(bridge,a,sizeof a);expect_bytes(origin,a,sizeof a);
    send_bytes(origin,b,sizeof b);expect_bytes(bridge,b,sizeof b);send_bytes(h,b,sizeof b);expect_bytes(c,b,sizeof b);
    MUST(shutdown(c,SHUT_WR)==0);eof(h);MUST(shutdown(bridge,SHUT_WR)==0);eof(origin);
    MUST(shutdown(origin,SHUT_WR)==0);eof(bridge);MUST(shutdown(h,SHUT_WR)==0);eof(c);
    close(origin);close(bridge);close(h);close(c);checks++;
}
static void reject_named(Endpoint front,Endpoint target,bool socks,int backend,const char *alias) {
    int c=begin(front,target,socks,alias);
    if(socks)(void)receive_packet(c,2);else http_result(c,403);
    eof(c);close(c);expect_idle(backend);checks++;
}
static void reject(Endpoint front,Endpoint target,bool socks,int backend) {
    reject_named(front,target,socks,backend,NULL);
}
static void verify_namespace(const char *parent) {
    char current[128],ancestor[128],proc[64];
    ssize_t n=readlink("/proc/self/ns/net",current,sizeof current-1);
    MUST(n>0 && n<(ssize_t)sizeof current-1);current[n]=0;
    // The outer wrapper captured its own namespace before unshare and the
    // inner shell verified a different namespace and no default routes.
    // Keep that shell alive as our SAME-namespace parent. Never read the
    // outer parent across the user namespace boundary.
    MUST(strcmp(parent,current)!=0 && !strncmp(parent,"net:[",5));
    int z=snprintf(proc,sizeof proc,"/proc/%ld/ns/net",(long)getppid());
    MUST(z>0&&z<(int)sizeof proc);
    n=readlink(proc,ancestor,sizeof ancestor-1);
    MUST(n>0&&n<(ssize_t)sizeof ancestor-1);ancestor[n]=0;
    MUST(!strcmp(current,ancestor));
    // Independently verify the actual namespace's interface and exact
    // address inventory before binding any test or proxy socket. An
    // arbitrary string cannot turn a normal host into an allowed fixture.
    Endpoint expected[]={
        ep(AF_INET,"127.0.0.1",0),
        ep(AF_INET,"192.0.2.1",0),ep(AF_INET,"192.0.2.2",0),ep(AF_INET,"192.0.2.9",0),
        ep(AF_INET6,"::1",0),
        ep(AF_INET6,"2001:db8::1",0),ep(AF_INET6,"2001:db8::2",0),ep(AF_INET6,"2001:db8::9",0)
    };
    struct ifaddrs *all=NULL;
    MUST(getifaddrs(&all)==0);
    unsigned seen=0;
    for(struct ifaddrs *it=all;it;it=it->ifa_next) {
        MUST(it->ifa_name && !strcmp(it->ifa_name,"lo") && (it->ifa_flags&IFF_LOOPBACK));
        if(!it->ifa_addr)continue;
        int af=it->ifa_addr->sa_family;
        if(af==AF_PACKET)continue;
        MUST(af==AF_INET || af==AF_INET6);
        Endpoint e={.af=af};
        if(af==AF_INET)memcpy(e.ip,&((struct sockaddr_in *)it->ifa_addr)->sin_addr,4);
        else memcpy(e.ip,&((struct sockaddr_in6 *)it->ifa_addr)->sin6_addr,16);
        unsigned bit=0;
        for(size_t i=0;i<sizeof expected/sizeof expected[0];i++) {
            if(eq(e,expected[i])){bit=1u<<i;break;}
        }
        MUST(bit && !(seen&bit));
        seen|=bit;
    }
    freeifaddrs(all);
    MUST(seen==0xffu);
}
int main(int argc,char **argv) {
    if(argc==2&&!strcmp(argv[1],"--selftest")) {
        Endpoint a=ep(AF_INET,"192.0.2.1",443),b=ep(AF_INET6,"2001:db8::1",443);
        char name[80];authority(a,name);MUST(!strcmp(name,"192.0.2.1:443"));
        authority(b,name);MUST(!strcmp(name,"[2001:db8::1]:443"));
        MUST(!eq(a,b)&&eq(a,a)&&eq(b,b));
        printf("{\"status\":\"passed\",\"scope\":\"static executable pure address helper selftest; no proxy or network workload\"}\n");
        return 0;
    }
    MUST(argc==3);verify_namespace(argv[2]);MUST(atexit(cleanup)==0);
    Endpoint a=ep(AF_INET,"192.0.2.1",0);int fa=listen_at(&a);
    Endpoint b=ep(AF_INET,"192.0.2.2",a.port),denied=ep(AF_INET,"192.0.2.9",a.port);
    Endpoint six=ep(AF_INET6,"2001:db8::1",a.port),seven=ep(AF_INET6,"2001:db8::2",a.port),denied6=ep(AF_INET6,"2001:db8::9",a.port);
    Endpoint old=ep(AF_INET,"127.0.0.1",a.port);
    int fb=listen_at(&b),fd=listen_at(&denied),f6=listen_at(&six),f7=listen_at(&seven),fd6=listen_at(&denied6),fo=listen_at(&old);
    Endpoint wrong_port=ep(AF_INET,"192.0.2.1",0);int fw=listen_at(&wrong_port);MUST(wrong_port.port!=a.port);
    Endpoint hop_a=ep(AF_INET,"127.0.0.1",0),hop_b=ep(AF_INET,"127.0.0.1",0);
    int ha=listen_at(&hop_a),hb=listen_at(&hop_b);
    char config[4096];unsigned port=a.port;
    int n=snprintf(config,sizeof config,
        "{\"version\":2,\"ipv6\":true,\"timeoutMs\":5000,"
        "\"targets\":[\"192.0.2.1:%u\",\"192.0.2.2:%u\",\"[2001:db8::1]:%u\",\"[2001:db8::2]:%u\"],"
        "\"hostAliases\":{\"192.0.2.2:%u\":\"chosen.example.test:%u\"},"
        "\"socks5Upstreams\":[{\"name\":\"alpha\",\"ip\":\"127.0.0.1\",\"port\":%u},{\"name\":\"beta\",\"ip\":\"127.0.0.1\",\"port\":%u}],"
        "\"routeRules\":[{\"domainSuffix\":\"example.test\",\"outbound\":\"alpha\"},{\"cidr\":\"192.0.2.2/32\",\"outbound\":\"alpha\"},"
        "{\"cidr\":\"2001:db8::2/128\",\"outbound\":\"beta\"},{\"cidr\":\"192.0.2.0/24\",\"outbound\":\"direct\"},{\"cidr\":\"2001:db8::/32\",\"outbound\":\"direct\"}],"
        "\"inbounds\":[{\"name\":\"web\",\"protocol\":\"http\",\"listenIp\":\"127.0.0.1\",\"listenPort\":0,\"workers\":1,\"waiting\":1},"
        "{\"name\":\"socks\",\"protocol\":\"socks5\",\"listenIp\":\"::1\",\"listenPort\":0,\"workers\":1,\"waiting\":1}]}",
        port,port,port,port,port,port,(unsigned)hop_a.port,(unsigned)hop_b.port);
    MUST(n>0&&n<(int)sizeof config);
    Endpoint web,socks;
    start_proxy(argv[1],config,true,&web,&socks);
    direct(web,a,fa,false,1);expect_idle(ha);expect_idle(hb);
    direct(socks,six,f6,true,2);expect_idle(ha);expect_idle(hb);
    chain(web,b,fb,hop_a,ha,false,NULL,false,3);expect_idle(hb);
    chain(socks,seven,f7,hop_b,hb,true,NULL,false,4);expect_idle(ha);
    chain(socks,b,fb,hop_a,ha,true,"chosen.example.test",false,5);expect_idle(hb);
    chain(web,b,fb,hop_a,ha,false,NULL,true,6);expect_idle(hb);
    chain(web,b,fb,hop_a,ha,false,NULL,false,7);expect_idle(hb);
    reject(web,denied,false,fd);reject(socks,denied6,true,fd6);
    reject(web,wrong_port,false,fw);reject_named(web,b,false,fb,"unknown.example.test");
    expect_idle(ha);expect_idle(hb);expect_idle(fa);expect_idle(f6);
    stop_proxy();
    // The existing exact explicit v2 routes, independent of the new rule
    // compiler, must also reach the same two documentation addresses.
    n=snprintf(config,sizeof config,
        "{\"version\":2,\"protocol\":\"http\",\"listenPort\":0,\"timeoutMs\":5000,\"ipv6\":true,"
        "\"targets\":[\"192.0.2.1:%u\",\"[2001:db8::1]:%u\"],"
        "\"routes\":{\"192.0.2.1:%u\":\"direct\",\"[2001:db8::1]:%u\":\"direct\"}}",port,port,port,port);
    MUST(n>0&&n<(int)sizeof config);
    start_proxy(argv[1],config,false,&web,&socks);
    direct(web,a,fa,false,9);direct(web,six,f6,false,10);stop_proxy();
    n=snprintf(config,sizeof config,"{\"version\":1,\"protocol\":\"http\",\"listenPort\":0,\"timeoutMs\":5000,\"targetIp\":\"127.0.0.1\",\"targetPorts\":[%u]}",port);
    MUST(n>0&&n<(int)sizeof config);
    start_proxy(argv[1],config,false,&web,&socks);
    reject(web,a,false,fa);direct(web,old,fo,false,8);
    stop_proxy();
    MUST(checks==15);
    close(fa);close(fb);close(fd);close(f6);close(f7);close(fd6);close(fo);close(fw);close(ha);close(hb);
    printf("{\"status\":\"passed\",\"checks\":15,\"same_namespace_direct_parent\":true,\"exact_only_lo_address_inventory\":true,\"same_port_documentation_targets\":true,\"direct_ipv4_ipv6\":true,"
           "\"exact_alpha_beta_socks5\":true,\"alias_numeric_same_endpoint\":true,\"actual_socks_bound\":true,"
           "\"bidirectional_exact_bytes_and_eof\":true,\"selected_hop_refuses_no_fallback\":true,\"same_cidr_unlisted_denied\":true,"
           "\"exact_routes_original_v2\":true,\"wrong_authority_denied\":true,\"v1_loopback_only\":true,\"child_fd_limit\":12,\"scope\":\"temporary private Linux namespace; documentation addresses only, no real external network or TUN\"}\n");
    return 0;
}
