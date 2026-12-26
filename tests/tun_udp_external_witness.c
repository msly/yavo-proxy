/* Actual mature TUN UDP, actual ordinary proxy, only own nested namespaces.
 * Reuse the P26 capability guard and single SCM_RIGHTS transfer unchanged. */
#define main tun_fd_capability_entry
#include "tun_fd_witness.c"
#undef main

#define TARGET4 "192.0.2.1"
#define DENIED4 "192.0.2.9"
#define EGRESS4 "192.0.2.10"
#define MISSING4 "192.0.2.250"
#define TARGET6 "2001:db8::1"
#define DENIED6 "2001:db8::9"
#define EGRESS6 "2001:db8::10"
#define MISSING6 "2001:db8::250"
#define SOURCE6 "2001:db8:fffd::1"
typedef struct {struct sockaddr_storage a;socklen_t n;} Addr;
static int af;
static const char *ok,*denied,*egress,*missing,*source;
static pid_t proxy_pid=-1,helper_pid=-1;
static int proxy_out=-1;
static char policy_file[64];
static const uint8_t data[]={0,0xff,0x41,0x42};

static void product_cleanup(void){
    cleanup();
    pid_t pids[]={helper_pid,proxy_pid};
    for(size_t i=0;i<2;i++)if(pids[i]>0){(void)kill(pids[i],SIGKILL);while(waitpid(pids[i],NULL,0)<0&&errno==EINTR){}}
    if(proxy_out>=0)close(proxy_out);
    if(policy_file[0])unlink(policy_file);
}
static void stop_process(pid_t *pid,bool success){
    MUST(*pid>0&&kill(*pid,SIGTERM)==0);int status=0;int64_t end=now_ms()+LIMIT_MS;
    for(;;){pid_t r=waitpid(*pid,&status,WNOHANG);if(r<0&&errno==EINTR)continue;MUST(r>=0);
        if(r==*pid){break;}MUST(now_ms()<end);struct timespec d={.tv_nsec=10000000};nanosleep(&d,NULL);}
    *pid=-1;
    if(success)MUST(WIFEXITED(status)&&WEXITSTATUS(status)==0);
    else MUST(WIFSIGNALED(status)&&WTERMSIG(status)==SIGTERM);
}
static Addr addr(int family,const char *text,uint16_t port){
    Addr out={0};
    if(family==AF_INET){struct sockaddr_in a=endpoint(text,port);memcpy(&out.a,&a,sizeof a);out.n=sizeof a;}
    else{MUST(family==AF_INET6);struct sockaddr_in6 a={.sin6_family=AF_INET6,.sin6_port=htons(port)};
        MUST(inet_pton(AF_INET6,text,&a.sin6_addr)==1);memcpy(&out.a,&a,sizeof a);out.n=sizeof a;}
    return out;
}
static uint16_t port_of(Addr a){
    if(a.a.ss_family==AF_INET)return ntohs(((struct sockaddr_in*)&a.a)->sin_port);
    MUST(a.a.ss_family==AF_INET6);return ntohs(((struct sockaddr_in6*)&a.a)->sin6_port);
}
static bool same_address(Addr a,Addr b){
    if(a.a.ss_family!=b.a.ss_family)return false;
    if(a.a.ss_family==AF_INET)return ((struct sockaddr_in*)&a.a)->sin_addr.s_addr==((struct sockaddr_in*)&b.a)->sin_addr.s_addr;
    MUST(a.a.ss_family==AF_INET6);return !memcmp(&((struct sockaddr_in6*)&a.a)->sin6_addr,&((struct sockaddr_in6*)&b.a)->sin6_addr,16);
}
static Addr local(int fd){Addr a={.n=sizeof a.a};MUST(getsockname(fd,(struct sockaddr*)&a.a,&a.n)==0);return a;}
static int udp_bound(int family,const char *text,uint16_t port){
    int fd=socket(family,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);MUST(fd>=0);
    if(family==AF_INET6){int one=1;MUST(setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&one,sizeof one)==0);}
    Addr a=addr(family,text,port);MUST(bind(fd,(struct sockaddr*)&a.a,a.n)==0);return fd;
}
static void tx(int fd,Addr to,const uint8_t *b,size_t n){
    MUST(sendto(fd,b,n,MSG_NOSIGNAL,(struct sockaddr*)&to.a,to.n)==(ssize_t)n);
}
static Addr rx(int fd,const uint8_t *truth,size_t n){
    uint8_t b[1500];Addr from={.n=sizeof from.a};(void)wait_ready(fd,POLLIN);
    ssize_t got=recvfrom(fd,b,sizeof b,0,(struct sockaddr*)&from.a,&from.n);
    MUST(got==(ssize_t)n&&!memcmp(b,truth,n));return from;
}
static void idle(int fd,int ms){
    struct pollfd p={.fd=fd,.events=POLLIN};int n;do{n=poll(&p,1,ms);}while(n<0&&errno==EINTR);MUST(n==0);
}
static void write_exact(int fd,const uint8_t *buf,size_t n){
    while(n){(void)wait_ready(fd,POLLOUT);ssize_t w=send(fd,buf,n,MSG_NOSIGNAL);
        if(w<0&&(errno==EAGAIN||errno==EINTR)){continue;}MUST(w>0&&(size_t)w<=n);buf+=w;n-=(size_t)w;}
}
static void read_exact(int fd,uint8_t *buf,size_t n){
    while(n){(void)wait_ready(fd,POLLIN);ssize_t r=recv(fd,buf,n,0);
        if(r<0&&(errno==EAGAIN||errno==EINTR)){continue;}MUST(r>0&&(size_t)r<=n);buf+=r;n-=(size_t)r;}
}
static int control_connect(uint16_t p){
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);MUST(fd>=0);
    Addr a=addr(AF_INET,"127.0.0.1",p);
    if(connect(fd,(struct sockaddr*)&a.a,a.n)){MUST(errno==EINPROGRESS);(void)wait_ready(fd,POLLOUT);int error=0;socklen_t n=sizeof error;MUST(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&n)==0&&!error);}
    uint8_t g[]={5,1,0},reply[2];write_exact(fd,g,sizeof g);read_exact(fd,reply,2);MUST(reply[0]==5&&reply[1]==0);return fd;
}
static Addr associate(int fd,uint16_t source_port,uint8_t expected){
    uint8_t request[]={5,3,0,1,127,0,0,1,(uint8_t)(source_port>>8),(uint8_t)source_port},r[10];
    write_exact(fd,request,sizeof request);read_exact(fd,r,sizeof r);
    MUST(r[0]==5&&r[1]==expected&&r[2]==0&&r[3]==1);
    if(expected){MUST(!memcmp(r+4,"\0\0\0\0\0\0",6));return addr(AF_INET,"127.0.0.1",0);}
    MUST(!memcmp(r+4,"\x7f\0\0\x01",4));uint16_t port=(uint16_t)(((unsigned)r[8]<<8)|r[9]);MUST(port>0);return addr(AF_INET,"127.0.0.1",port);
}
static size_t packet(uint8_t out[64],const char *destination,uint16_t p,unsigned frag,const uint8_t *buf,size_t n){
    size_t h=af==AF_INET?10:22;MUST(h+n<=64);memset(out,0,h);out[2]=(uint8_t)frag;out[3]=af==AF_INET?1:4;
    MUST(inet_pton(af,destination,out+4)==1);out[h-2]=(uint8_t)(p>>8);out[h-1]=(uint8_t)p;memcpy(out+h,buf,n);return h+n;
}
static void close_proxy(void){
    stop_process(&proxy_pid,false);MUST(close(proxy_out)==0);proxy_out=-1;MUST(unlink(policy_file)==0);policy_file[0]=0;
}
static uint16_t start_proxy(const char *exe,uint16_t p,const char *bind_ip){
    strcpy(policy_file,"tun-udp-policy-XXXXXX");int fd=mkstemp(policy_file);MUST(fd>=0);FILE *f=fdopen(fd,"w");MUST(f);
    char target[80];int n=snprintf(target,sizeof target,af==AF_INET?"%s:%u":"[%s]:%u",ok,p);MUST(n>0&&n<(int)sizeof target);
    MUST(fprintf(f,"{\"version\":2,\"protocol\":\"socks5\",\"listenPort\":0,\"ipv6\":true,\"timeoutMs\":10000,"
                   "\"targets\":[\"%s\"],\"routes\":{\"%s\":\"direct\"},\"udpAssociate\":true,"
                   "\"udpExternal\":{\"sourceIp\":\"%s\",\"targets\":[\"%s\"]}}",target,target,bind_ip,target)>0&&fclose(f)==0);
    int pipefd[2];MUST(pipe2(pipefd,O_CLOEXEC)==0);proxy_pid=fork();MUST(proxy_pid>=0);
    if(proxy_pid==0){
        struct rlimit limit={.rlim_cur=12,.rlim_max=12};
        if(setrlimit(RLIMIT_NOFILE,&limit))_exit(126);
        int null=open("/dev/null",O_RDONLY|O_CLOEXEC);if(null<0||dup2(null,0)<0||dup2(pipefd[1],1)<0)_exit(126);
        char *const args[]={(char*)exe,"--config",policy_file,NULL};
        char *const env[]={"PATH=/usr/bin:/bin","LANG=C.UTF-8",NULL};execve(exe,args,env);_exit(127);
    }
    MUST(close(pipefd[1])==0);proxy_out=pipefd[0];char line[96]={0};size_t i=0;
    while(i+1<sizeof line){(void)wait_ready(proxy_out,POLLIN);MUST(read(proxy_out,line+i,1)==1);if(line[i++]=='\n')break;}
    unsigned port=0;int end=0;MUST(sscanf(line,"listen=127.0.0.1:%u%n",&port,&end)==1&&port&&port<=65535&&line[end]=='\n'&&!line[end+1]);return (uint16_t)port;
}
static void bad_bind(const char *proxy,uint16_t target,int origin){
    uint16_t socks=start_proxy(proxy,target,missing);int source_fd=udp_bound(AF_INET,"127.0.0.1",0),c=control_connect(socks);
    (void)associate(c,port_of(local(source_fd)),1);MUST(close(c)==0&&close(source_fd)==0);idle(origin,150);close_proxy();
}
static Addr direct_boundary(uint16_t socks,uint16_t target,int origin,int forbidden){
    int local_udp=udp_bound(AF_INET,"127.0.0.1",0),rogue=udp_bound(AF_INET,"127.0.0.1",0);
    int c=control_connect(socks);(void)associate(c,0,2);MUST(close(c)==0);
    c=control_connect(socks);Addr relay=associate(c,port_of(local(local_udp)),0);
    uint8_t wire[64];size_t n=packet(wire,ok,target,1,data,sizeof data);tx(local_udp,relay,wire,n);idle(origin,120);
    wire[2]=0;wire[0]=1;tx(local_udp,relay,wire,n);idle(origin,120);
    wire[0]=0;tx(rogue,relay,wire,n);idle(origin,120);
    size_t d=packet(wire,denied,target,0,data,sizeof data);tx(local_udp,relay,wire,d);idle(forbidden,120);
    n=packet(wire,ok,target,0,data,sizeof data);tx(local_udp,relay,wire,n);
    Addr peer=rx(origin,data,sizeof data);MUST(same_address(peer,addr(af,egress,0))&&port_of(peer)>0);
    tx(forbidden,peer,data,sizeof data);idle(local_udp,120);
    tx(origin,peer,data,sizeof data);Addr responder=rx(local_udp,wire,n);MUST(same_address(responder,relay)&&port_of(responder)==port_of(relay));
    MUST(close(c)==0&&close(local_udp)==0&&close(rogue)==0);return peer;
}
static void verify_release(Addr peer){
    int64_t end=now_ms()+LIMIT_MS;
    for(;;){
        int fd=socket(af,SOCK_DGRAM|SOCK_CLOEXEC,0);MUST(fd>=0);
        if(bind(fd,(struct sockaddr*)&peer.a,peer.n)==0){MUST(close(fd)==0);return;}
        int saved=errno;MUST(close(fd)==0);MUST(saved==EADDRINUSE&&now_ms()<end);struct timespec d={.tv_nsec=10000000};nanosleep(&d,NULL);
    }
}
static void configure_outer(void){
    char *lo[]={"ip","link","set","dev","lo","up",NULL};run_ip(lo);
    if(af==AF_INET){
        char *a[]={"ip","addr","add",TARGET4 "/32","dev","lo",NULL};run_ip(a);
        char *b[]={"ip","addr","add",DENIED4 "/32","dev","lo",NULL};run_ip(b);
        char *c[]={"ip","addr","add",EGRESS4 "/32","dev","lo",NULL};run_ip(c);
    }else{
        char *a[]={"ip","-6","addr","add",TARGET6 "/128","dev","lo","nodad",NULL};run_ip(a);
        char *b[]={"ip","-6","addr","add",DENIED6 "/128","dev","lo","nodad",NULL};run_ip(b);
        char *c[]={"ip","-6","addr","add",EGRESS6 "/128","dev","lo","nodad",NULL};run_ip(c);
    }
}
static void configure_child(void){
    char *lo[]={"ip","link","set","dev","lo","up",NULL};run_ip(lo);
    if(af==AF_INET){char *gen[]={"ip","link","set","dev",TUN_NAME,"addrgenmode","none",NULL};run_ip(gen);}
    char *up[]={"ip","link","set","dev",TUN_NAME,"mtu","1500","up",NULL};run_ip(up);
    if(af==AF_INET){
        char *a[]={"ip","addr","add",SRC "/32","dev",TUN_NAME,NULL};run_ip(a);
        char *b[]={"ip","route","add",TARGET4 "/32","dev",TUN_NAME,"src",SRC,NULL};run_ip(b);
        char *c[]={"ip","route","add",DENIED4 "/32","dev",TUN_NAME,"src",SRC,NULL};run_ip(c);
    }else{
        char *a[]={"ip","-6","addr","add",SOURCE6 "/128","dev",TUN_NAME,"nodad",NULL};run_ip(a);
        char *b[]={"ip","-6","route","add",TARGET6 "/128","dev",TUN_NAME,"src",SOURCE6,NULL};run_ip(b);
        char *c[]={"ip","-6","route","add",DENIED6 "/128","dev",TUN_NAME,"src",SOURCE6,NULL};run_ip(c);
    }
}
static void child_run_udp(int link,const char *outer,uint16_t target){
    child_process=true;owned_child=-1;MUST(unshare(CLONE_NEWNET)==0);
    char here[64],parent[64];ns_link("net",getpid(),here);ns_link("net",getppid(),parent);
    MUST(strcmp(here,outer)&&!strcmp(parent,outer));only_interfaces(false);
    int tun=open("/dev/net/tun",O_RDWR|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);MUST(tun>=0);
    struct ifreq ifr={0};memcpy(ifr.ifr_name,TUN_NAME,sizeof TUN_NAME);ifr.ifr_flags=IFF_TUN|IFF_NO_PI;MUST(ioctl(tun,TUNSETIFF,&ifr)==0);check_tun(tun);configure_child();only_interfaces(true);
    Transfer info={0};memcpy(info.net,here,strlen(here)+1);send_fd(link,tun,&info);MUST(close(tun)==0);
    hear(link,'G');int fd=udp_bound(af,source,0);
    Addr dest=addr(af,ok,target);MUST(connect(fd,(struct sockaddr*)&dest.a,dest.n)==0);
    MUST(send(fd,data,sizeof data,0)==(ssize_t)sizeof data);
    uint8_t recvbuf[32];(void)wait_ready(fd,POLLIN);MUST(recv(fd,recvbuf,sizeof recvbuf,0)==(ssize_t)sizeof data&&!memcmp(recvbuf,data,sizeof data));
    MUST(send(fd,data,0,0)==0);(void)wait_ready(fd,POLLIN);MUST(recv(fd,recvbuf,sizeof recvbuf,0)==0);
    tell(link,'P');int bad=udp_bound(af,source,0);tx(bad,addr(af,denied,target),data,sizeof data);idle(bad,500);MUST(close(bad)==0&&close(fd)==0);tell(link,'N');
    hear(link,'D');only_interfaces(false);tell(link,'C');MUST(close(link)==0);_exit(0);
}
static void start_helper(const char *exe,uint16_t p){
    char number[8];int n=snprintf(number,sizeof number,"%u",(unsigned)p);MUST(n>0&&n<(int)sizeof number);
    helper_pid=fork();MUST(helper_pid>=0);
    if(helper_pid==0){if(dup2(owned_fd,3)<0)_exit(126);int flags=fcntl(3,F_GETFD);if(flags<0||fcntl(3,F_SETFD,flags&~FD_CLOEXEC)<0)_exit(126);
        char *const args[]={(char*)exe,"--tun-fd3",number,NULL};char *const env[]={"PATH=/usr/bin:/bin","LANG=C.UTF-8",NULL};execve(exe,args,env);_exit(127);}
    MUST(close(owned_fd)==0);owned_fd=-1;
}
#ifndef TUN_DATA_WITNESS_ENTRY
#define TUN_DATA_WITNESS_ENTRY main
#endif
int TUN_DATA_WITNESS_ENTRY(int argc,char **argv){
    MUST(argc==6);MUST(!strcmp(argv[5],"4")||!strcmp(argv[5],"6"));af=!strcmp(argv[5],"4")?AF_INET:AF_INET6;
    ok=af==AF_INET?TARGET4:TARGET6;denied=af==AF_INET?DENIED4:DENIED6;egress=af==AF_INET?EGRESS4:EGRESS6;missing=af==AF_INET?MISSING4:MISSING6;source=af==AF_INET?SRC:SOURCE6;
    char outer[64],user[64],parent[64];ns_link("net",getpid(),outer);ns_link("user",getpid(),user);ns_link("net",getppid(),parent);
    MUST(strcmp(outer,argv[1])&&strcmp(user,argv[2])&&!strcmp(outer,parent)&&geteuid()==0);
    only_interfaces(false);MUST(atexit(product_cleanup)==0);configure_outer();only_interfaces(false);
    struct rlimit limit={.rlim_cur=32,.rlim_max=32};MUST(setrlimit(RLIMIT_NOFILE,&limit)==0);
    int origin=udp_bound(af,ok,0);uint16_t target=port_of(local(origin));MUST(target>0);
    int forbidden=udp_bound(af,denied,target);
    bad_bind(argv[4],target,origin);
    uint16_t socks=start_proxy(argv[4],target,egress);
    verify_release(direct_boundary(socks,target,origin,forbidden));
    int pair[2];MUST(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)==0);owned_child=fork();MUST(owned_child>=0);
    if(owned_child==0){child_process=true;MUST(close(pair[0])==0);close(origin);close(forbidden);close(proxy_out);child_run_udp(pair[1],outer,target);}
    MUST(close(pair[1])==0);Transfer info={0};owned_fd=receive_fd(pair[0],&info);check_tun(owned_fd);
    char observed[64];ns_link("net",owned_child,observed);MUST(memchr(info.net,0,sizeof info.net)&&!strcmp(observed,info.net)&&strcmp(outer,observed));only_interfaces(false);
    start_helper(argv[3],socks);tell(pair[0],'G');
    Addr peer=rx(origin,data,sizeof data);MUST(same_address(peer,addr(af,egress,0))&&port_of(peer)>0);tx(origin,peer,data,sizeof data);
    Addr empty=rx(origin,data,0);MUST(same_address(peer,empty)&&port_of(peer)==port_of(empty));tx(origin,empty,data,0);
    hear(pair[0],'P');hear(pair[0],'N');idle(forbidden,120);idle(origin,120);
    stop_process(&helper_pid,true);tell(pair[0],'D');hear(pair[0],'C');
    MUST(close(pair[0])==0);wait_exit(owned_child);verify_release(peer);close_proxy();
    MUST(close(origin)==0&&close(forbidden)==0);ns_link("net",getpid(),observed);MUST(!strcmp(outer,observed));only_interfaces(false);
    printf("{\"status\":\"passed\",\"checks\":10,\"family\":%s,\"real_tun_udp\":true,\"exact_egress_source\":true,\"binary_and_empty\":true,\"undeclared_target_no_dial\":true,\"zero_source_frag_rsv_and_wrong_source_rejected\":true,\"wrong_backend_source_rejected\":true,\"unassigned_bind_failed_before_success\":true,\"control_eof_releases_egress\":true,\"proxy_fd_limit\":12,\"helper_sigterm_and_last_tun_close\":true,\"parent_namespace_unchanged\":true}\n",argv[5]);return 0;
}
