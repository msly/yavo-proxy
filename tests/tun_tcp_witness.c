/* Test-only composition: reuse the exact FD/namespace/timeout guards from
 * the independently validated capability witness. No engine or TCP stack
 * lives here; the real client is an ordinary kernel TCP socket. */
#define main tun_fd_capability_entry
#include "tun_fd_witness.c"
#undef main

#define V4_OK "192.0.2.1"
#define V4_NO "192.0.2.9"
#define V6_OK "2001:db8::1"
#define V6_NO "2001:db8::9"
#define SRC6 "2001:db8:fffd::1"
enum { PAYLOAD=32768 };
typedef struct {struct sockaddr_storage a;socklen_t n;} Address;
static pid_t proxy_pid=-1,helper_pid=-1;
static int proxy_out=-1;
static char policy_file[64];
static unsigned send_calls,partial_writes,receive_calls;

static void product_cleanup(void){
    cleanup(); /* nested child and retained TUN on partial failure */
    pid_t pids[]={helper_pid,proxy_pid};
    for(size_t i=0;i<2;i++)if(pids[i]>0){
        (void)kill(pids[i],SIGKILL);
        while(waitpid(pids[i],NULL,0)<0&&errno==EINTR){}
    }
    if(proxy_out>=0)close(proxy_out);
    if(policy_file[0])unlink(policy_file);
}
static void stop_process(pid_t *owned,bool normal){
    MUST(*owned>0&&kill(*owned,SIGTERM)==0);
    int status=0;int64_t end=now_ms()+LIMIT_MS;
    for(;;){
        pid_t p=waitpid(*owned,&status,WNOHANG);
        if(p<0&&errno==EINTR)continue;
        MUST(p>=0);
        if(p==*owned)break;
        MUST(now_ms()<end);
        struct timespec delay={.tv_nsec=10000000};nanosleep(&delay,NULL);
    }
    *owned=-1;
    if(normal)MUST(WIFEXITED(status)&&WEXITSTATUS(status)==0);
    else MUST(WIFSIGNALED(status)&&WTERMSIG(status)==SIGTERM);
}
static Address address(int family,const char *ip,uint16_t port){
    Address out={0};
    if(family==AF_INET){
        struct sockaddr_in a=endpoint(ip,port);memcpy(&out.a,&a,sizeof a);out.n=sizeof a;
    }else{
        MUST(family==AF_INET6);struct sockaddr_in6 a={.sin6_family=AF_INET6,.sin6_port=htons(port)};
        MUST(inet_pton(AF_INET6,ip,&a.sin6_addr)==1);memcpy(&out.a,&a,sizeof a);out.n=sizeof a;
    }
    return out;
}
static uint16_t bound_port(int fd){
    Address a={.n=sizeof a.a};MUST(getsockname(fd,(struct sockaddr*)&a.a,&a.n)==0);
    if(a.a.ss_family==AF_INET)return ntohs(((struct sockaddr_in*)&a.a)->sin_port);
    MUST(a.a.ss_family==AF_INET6);return ntohs(((struct sockaddr_in6*)&a.a)->sin6_port);
}
static int listen_at(int family,const char *ip,uint16_t *port,int type){
    int fd=socket(family,type|SOCK_CLOEXEC|SOCK_NONBLOCK,0);MUST(fd>=0);
    if(family==AF_INET6){int one=1;MUST(setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&one,sizeof one)==0);}
    Address a=address(family,ip,*port);
    MUST(bind(fd,(struct sockaddr*)&a.a,a.n)==0);
    if(type==SOCK_STREAM)MUST(listen(fd,8)==0);
    *port=bound_port(fd);MUST(*port>0);return fd;
}
static int connect_at(int family,const char *ip,uint16_t port,int type,bool allowed){
    int fd=socket(family,type|SOCK_CLOEXEC|SOCK_NONBLOCK,0);MUST(fd>=0);
    Address source=address(family,family==AF_INET?SRC:SRC6,0),dst=address(family,ip,port);
    MUST(bind(fd,(struct sockaddr*)&source.a,source.n)==0);
    if(type==SOCK_STREAM){int n=2048;MUST(setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&n,sizeof n)==0);}
    if(connect(fd,(struct sockaddr*)&dst.a,dst.n)!=0){
        if(errno!=EINPROGRESS){if(!allowed){close(fd);return -1;}die("connect",__LINE__);}
        if(!allowed){
            struct pollfd p={.fd=fd,.events=POLLOUT};int r;
            do{r=poll(&p,1,2000);}while(r<0&&errno==EINTR);
            if(r<=0){MUST(r==0);close(fd);return -1;}
        }else(void)wait_ready(fd,POLLOUT);
        int error=0;socklen_t n=sizeof error;MUST(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&n)==0);
        if(error&&!allowed){close(fd);return -1;}
        MUST(error==0);
    }
    return fd;
}
static void pattern(uint8_t *b,unsigned direction,unsigned family){
    for(size_t i=0;i<PAYLOAD;i++)b[i]=(uint8_t)((i*29u+direction*73u+family*7u)&255u);
}
static void bytes_send(int fd,const uint8_t *b,size_t n){
    int64_t end=now_ms()+LIMIT_MS;
    while(n){
        MUST(now_ms()<end);(void)wait_ready(fd,POLLOUT);
        ssize_t w=send(fd,b,n,MSG_NOSIGNAL|MSG_DONTWAIT);
        if(w<0&&(errno==EINTR||errno==EAGAIN))continue;
        MUST(w>0&&(size_t)w<=n);send_calls++;if((size_t)w<n)partial_writes++;b+=w;n-=(size_t)w;
    }
}
static void bytes_read(int fd,const uint8_t *truth,size_t n){
    uint8_t b[733];int64_t end=now_ms()+LIMIT_MS;
    while(n){
        MUST(now_ms()<end);(void)wait_ready(fd,POLLIN);
        size_t amount=n<sizeof b?n:sizeof b;
        ssize_t r=recv(fd,b,amount,MSG_DONTWAIT);
        if(r<0&&(errno==EINTR||errno==EAGAIN))continue;
        MUST(r>0&&(size_t)r<=amount&&!memcmp(b,truth,(size_t)r));receive_calls++;truth+=r;n-=(size_t)r;
    }
}
static void stream_eof(int fd){
    uint8_t b;(void)wait_ready(fd,POLLIN);MUST(recv(fd,&b,1,0)==0);
}
static void expect_idle(int fd,int ms){
    struct pollfd p={.fd=fd,.events=POLLIN};int r;
    do{r=poll(&p,1,ms);}while(r<0&&errno==EINTR);
    MUST(r==0);
}
static void client_exchange(int family,const char *ip,uint16_t port,unsigned tag){
    int fd=connect_at(family,ip,port,SOCK_STREAM,true);MUST(fd>=0);
    uint8_t b[PAYLOAD];pattern(b,1,tag);bytes_send(fd,b,sizeof b);
    pattern(b,2,tag);bytes_read(fd,b,sizeof b);
    MUST(shutdown(fd,SHUT_WR)==0);stream_eof(fd);MUST(close(fd)==0);
}
static void origin_exchange(int listener,unsigned tag){
    (void)wait_ready(listener,POLLIN);
    int fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);MUST(fd>=0);
    uint8_t b[PAYLOAD];pattern(b,1,tag);bytes_read(fd,b,sizeof b);
    pattern(b,2,tag);bytes_send(fd,b,sizeof b);
    stream_eof(fd);MUST(shutdown(fd,SHUT_WR)==0);MUST(close(fd)==0);
}
static void client_denied(int family,const char *ip,uint16_t port){
    int fd=connect_at(family,ip,port,SOCK_STREAM,false);
    if(fd<0)return;
    uint8_t request[4]={1,0,255,2};
    ssize_t n=send(fd,request,sizeof request,MSG_NOSIGNAL);
    if(n<0)MUST(errno==EPIPE||errno==ECONNRESET||errno==EAGAIN||errno==ENOTCONN);
    struct pollfd p={.fd=fd,.events=POLLIN};int r;
    do{r=poll(&p,1,2000);}while(r<0&&errno==EINTR);
    MUST(r>=0);
    if(r){uint8_t b;ssize_t got=recv(fd,&b,1,0);MUST(got==0||(got<0&&(errno==ECONNRESET||errno==EAGAIN)));}
    MUST(close(fd)==0);
}
static void outer_addresses(void){
    char *lo[]={"ip","link","set","dev","lo","up",NULL};run_ip(lo);
    char *v4[]={"ip","addr","add",V4_OK "/32","dev","lo",NULL};run_ip(v4);
    char *v4n[]={"ip","addr","add",V4_NO "/32","dev","lo",NULL};run_ip(v4n);
    char *v6[]={"ip","-6","addr","add",V6_OK "/128","dev","lo","nodad",NULL};run_ip(v6);
    char *v6n[]={"ip","-6","addr","add",V6_NO "/128","dev","lo","nodad",NULL};run_ip(v6n);
}
static void nested_addresses(void){
    char *lo[]={"ip","link","set","dev","lo","up",NULL};run_ip(lo);
    char *link[]={"ip","link","set","dev",TUN_NAME,"mtu","1500","up",NULL};run_ip(link);
    char *v4[]={"ip","addr","add",SRC "/32","dev",TUN_NAME,NULL};run_ip(v4);
    char *v6[]={"ip","-6","addr","add",SRC6 "/128","dev",TUN_NAME,"nodad",NULL};run_ip(v6);
    char *a[]={"ip","route","add",V4_OK "/32","dev",TUN_NAME,"src",SRC,NULL};run_ip(a);
    char *b[]={"ip","route","add",V4_NO "/32","dev",TUN_NAME,"src",SRC,NULL};run_ip(b);
    char *c[]={"ip","-6","route","add",V6_OK "/128","dev",TUN_NAME,"src",SRC6,NULL};run_ip(c);
    char *d[]={"ip","-6","route","add",V6_NO "/128","dev",TUN_NAME,"src",SRC6,NULL};run_ip(d);
}
static void client_run(int control,const char *outer,uint16_t p4,uint16_t p6){
    child_process=true;owned_child=-1;
    MUST(unshare(CLONE_NEWNET)==0);
    char here[64],parent[64];ns_link("net",getpid(),here);ns_link("net",getppid(),parent);
    MUST(strcmp(here,outer)&&!strcmp(parent,outer));only_interfaces(false);
    int tun=open("/dev/net/tun",O_RDWR|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);MUST(tun>=0);
    struct ifreq ifr={0};memcpy(ifr.ifr_name,TUN_NAME,sizeof TUN_NAME);ifr.ifr_flags=IFF_TUN|IFF_NO_PI;
    MUST(ioctl(tun,TUNSETIFF,&ifr)==0);check_tun(tun);nested_addresses();only_interfaces(true);
    Transfer info={0};memcpy(info.net,here,strlen(here)+1);send_fd(control,tun,&info);MUST(close(tun)==0);
    hear(control,'G');client_exchange(AF_INET,V4_OK,p4,4);tell(control,'4');
    hear(control,'6');client_exchange(AF_INET6,V6_OK,p6,6);tell(control,'6');
    hear(control,'N');client_denied(AF_INET,V4_NO,p4);tell(control,'N');
    hear(control,'M');client_denied(AF_INET6,V6_NO,p6);tell(control,'M');
    hear(control,'U');int u=connect_at(AF_INET,V4_OK,p4,SOCK_DGRAM,true);MUST(u>=0);
    uint8_t data[4]={0,2,255,8};MUST(send(u,data,sizeof data,0)==(ssize_t)sizeof data);
    struct pollfd p={.fd=u,.events=POLLIN};int r;
    do{r=poll(&p,1,1000);}while(r<0&&errno==EINTR);
    MUST(r>=0);
    if(r){uint8_t b;ssize_t got=recv(u,&b,1,MSG_DONTWAIT);MUST(got<0&&(errno==ECONNREFUSED||errno==ECONNRESET||errno==EAGAIN));}
    MUST(close(u)==0);tell(control,'U');
    fprintf(stderr,"client send_calls=%u partial_writes=%u receive_calls=%u\n",send_calls,partial_writes,receive_calls);
    hear(control,'D');only_interfaces(false);tell(control,'C');
    MUST(close(control)==0);_exit(0);
}
static uint16_t start_proxy(const char *exe,uint16_t port4,uint16_t port6){
    strcpy(policy_file,"tun-tcp-policy-XXXXXX");
    int fd=mkstemp(policy_file);MUST(fd>=0);
    FILE *f=fdopen(fd,"w");MUST(f!=NULL);
    MUST(fprintf(f,"{\"version\":2,\"protocol\":\"socks5\",\"listenPort\":0,\"ipv6\":true,"
        "\"timeoutMs\":10000,\"udpAssociate\":false,\"targets\":[\"" V4_OK ":%u\",\"[" V6_OK "]:%u\"],"
        "\"routes\":{\"" V4_OK ":%u\":\"direct\",\"[" V6_OK "]:%u\":\"direct\"}}",
        port4,port6,port4,port6)>0&&fclose(f)==0);
    int pipefd[2];MUST(pipe2(pipefd,O_CLOEXEC)==0);
    proxy_pid=fork();MUST(proxy_pid>=0);
    if(proxy_pid==0){
        int null=open("/dev/null",O_RDONLY|O_CLOEXEC);
        if(null<0||dup2(null,0)<0||dup2(pipefd[1],1)<0)_exit(126);
        char *const args[]={(char*)exe,"--config",policy_file,NULL};
        char *const env[]={"PATH=/usr/bin:/bin","LANG=C.UTF-8",NULL};
        execve(exe,args,env);_exit(127);
    }
    MUST(close(pipefd[1])==0);proxy_out=pipefd[0];
    char line[96]={0};size_t i=0;
    while(i+1<sizeof line){(void)wait_ready(proxy_out,POLLIN);MUST(read(proxy_out,line+i,1)==1);if(line[i++]=='\n')break;}
    unsigned port=0;int end=0;
    MUST(sscanf(line,"listen=127.0.0.1:%u%n",&port,&end)==1&&port>0&&port<=65535&&line[end]=='\n'&&line[end+1]==0);
    return (uint16_t)port;
}
static void start_helper(const char *exe,uint16_t port){
    char number[8];int n=snprintf(number,sizeof number,"%u",(unsigned)port);MUST(n>0&&n<(int)sizeof number);
    helper_pid=fork();MUST(helper_pid>=0);
    if(helper_pid==0){
        if(dup2(owned_fd,3)<0)_exit(126);
        int flags=fcntl(3,F_GETFD);
        if(flags<0||fcntl(3,F_SETFD,flags&~FD_CLOEXEC)<0)_exit(126);
        char *const args[]={(char*)exe,"--tun-fd3",number,NULL};
        char *const env[]={"PATH=/usr/bin:/bin","LANG=C.UTF-8",NULL};
        execve(exe,args,env);_exit(127);
    }
    MUST(close(owned_fd)==0);owned_fd=-1;
}
#ifndef TUN_DATA_WITNESS_ENTRY
#define TUN_DATA_WITNESS_ENTRY main
#endif
int TUN_DATA_WITNESS_ENTRY(int argc,char **argv){
    MUST(argc==5); /* absolute helper and proxy supplied by verified wrapper */
    char outer[64],user[64],parent[64];ns_link("net",getpid(),outer);ns_link("user",getpid(),user);ns_link("net",getppid(),parent);
    MUST(strcmp(outer,argv[1])&&strcmp(user,argv[2])&&!strcmp(outer,parent)&&geteuid()==0);
    only_interfaces(false);MUST(atexit(product_cleanup)==0);outer_addresses();only_interfaces(false);
    struct rlimit limit;MUST(getrlimit(RLIMIT_NOFILE,&limit)==0);
    if(limit.rlim_cur>32)limit.rlim_cur=32;
    limit.rlim_max=limit.rlim_cur;MUST(limit.rlim_cur>=24&&setrlimit(RLIMIT_NOFILE,&limit)==0);
    uint16_t p4=0,p6=0;int a=listen_at(AF_INET,V4_OK,&p4,SOCK_STREAM),b=listen_at(AF_INET6,V6_OK,&p6,SOCK_STREAM);
    uint16_t d4=p4,d6=p6,udp_port=p4;
    int denied4=listen_at(AF_INET,V4_NO,&d4,SOCK_STREAM),denied6=listen_at(AF_INET6,V6_NO,&d6,SOCK_STREAM);
    int udp=listen_at(AF_INET,V4_OK,&udp_port,SOCK_DGRAM);MUST(d4==p4&&d6==p6&&udp_port==p4);
    uint16_t socks=start_proxy(argv[4],p4,p6);
    int pair[2];MUST(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)==0);
    owned_child=fork();MUST(owned_child>=0);
    if(owned_child==0){
        MUST(close(pair[0])==0);close(a);close(b);close(denied4);close(denied6);close(udp);close(proxy_out);
        client_run(pair[1],outer,p4,p6);
    }
    MUST(close(pair[1])==0);
    Transfer info={0};owned_fd=receive_fd(pair[0],&info);check_tun(owned_fd);
    char observed[64];ns_link("net",owned_child,observed);
    MUST(memchr(info.net,0,sizeof info.net)&&!strcmp(info.net,observed)&&strcmp(outer,observed));
    only_interfaces(false);start_helper(argv[3],socks);
    tell(pair[0],'G');origin_exchange(a,4);hear(pair[0],'4');
    tell(pair[0],'6');origin_exchange(b,6);hear(pair[0],'6');
    tell(pair[0],'N');hear(pair[0],'N');expect_idle(denied4,120);
    tell(pair[0],'M');hear(pair[0],'M');expect_idle(denied6,120);
    tell(pair[0],'U');hear(pair[0],'U');expect_idle(udp,120);
    stop_process(&helper_pid,true);tell(pair[0],'D');hear(pair[0],'C');
    MUST(close(pair[0])==0);wait_exit(owned_child);stop_process(&proxy_pid,false);
    MUST(close(a)==0&&close(b)==0&&close(denied4)==0&&close(denied6)==0&&close(udp)==0);
    MUST(close(proxy_out)==0);proxy_out=-1;MUST(unlink(policy_file)==0);policy_file[0]=0;
    ns_link("net",getpid(),observed);MUST(!strcmp(outer,observed));only_interfaces(false);
    fprintf(stderr,"origin send_calls=%u partial_writes=%u receive_calls=%u\n",send_calls,partial_writes,receive_calls);
    puts("{\"status\":\"passed\",\"checks\":8,\"real_ipv4_tcp\":true,\"real_ipv6_tcp\":true,\"payload_bytes_each_direction_each_family\":32768,\"mtu\":1500,\"byte_exact_and_fin\":true,\"unauthorized_ipv4_ipv6_no_dial\":true,\"udp_disabled_no_target_datagrams\":true,\"helper_sigterm_exit_zero\":true,\"last_close_removes_tun\":true,\"owned_children_reaped\":true,\"scope\":\"private nested network namespaces; mature TUN engine through actual Yavo SOCKS; TCP only, no external network or host route\"}");
    return 0;
}
