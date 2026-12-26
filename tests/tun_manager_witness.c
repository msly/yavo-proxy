/* Actual user command entry (not a substitute packet engine).
 * Reuse independent origin and private namespace guards. */
#define TUN_DATA_WITNESS_ENTRY old_tcp_witness_entry
#include "tun_tcp_witness.c"
#undef TUN_DATA_WITNESS_ENTRY

#define GUEST_DEV "yavo-guest0"
#define GUEST6 "fd00:7961:766f::1"
#define EGRESS4 "192.0.2.10"
#define EGRESS6 "2001:db8::10"
static unsigned number(const char *s){char *end=NULL;unsigned long n=strtoul(s,&end,10);MUST(end&&!*end&&n>0&&n<=65535);return (unsigned)n;}
static void no_default(const char *family){
    int output[2];MUST(pipe2(output,O_CLOEXEC)==0);pid_t p=fork();MUST(p>=0);
    if(!p){
        if(dup2(output[1],1)<0)_exit(126);
        char *const args[]={"ip",(char*)family,"route","show","default",NULL};
        char *const env[]={"PATH=/usr/bin:/bin","LANG=C.UTF-8",NULL};execve("/usr/sbin/ip",args,env);_exit(127);
    }
    MUST(close(output[1])==0);char b;MUST(read(output[0],&b,1)==0&&close(output[0])==0);
    int status=0;MUST(waitpid(p,&status,0)==p&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
}
static void guest_guard(const char *outer){
    char here[64];ns_link("net",getpid(),here);MUST(strcmp(here,outer)&&geteuid()==0);
    struct if_nameindex *all=if_nameindex();MUST(all);unsigned n=0;bool lo=false,tun=false;
    for(struct if_nameindex *i=all;i->if_index;i++){n++;if(!strcmp(i->if_name,"lo"))lo=true;else if(!strcmp(i->if_name,GUEST_DEV))tun=true;}
    if_freenameindex(all);MUST(n==2&&lo&&tun);no_default("-4");no_default("-6");
}
static int guest_connect(int family,const char *ip,unsigned port,int type,bool allowed){
    int fd=socket(family,type|SOCK_CLOEXEC|SOCK_NONBLOCK,0);MUST(fd>=0);
    Address dst=address(family,ip,(uint16_t)port);
    if(connect(fd,(struct sockaddr*)&dst.a,dst.n)){
        if(errno!=EINPROGRESS){MUST(!allowed&&(errno==ENETUNREACH||errno==EHOSTUNREACH));close(fd);return -1;}
        struct pollfd p={.fd=fd,.events=POLLOUT};int n=poll(&p,1,allowed?LIMIT_MS:1500);
        if(n==0){MUST(!allowed);close(fd);return -1;}MUST(n>0);
        int error=0;socklen_t size=sizeof error;MUST(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size)==0);
        if(error&&!allowed){close(fd);return -1;}MUST(!error);
    }
    Address src={.n=sizeof src.a};MUST(getsockname(fd,(struct sockaddr*)&src.a,&src.n)==0);
    Address expected=address(family,family==AF_INET?SRC:GUEST6,0);
    if(family==AF_INET)MUST(((struct sockaddr_in*)&src.a)->sin_addr.s_addr==((struct sockaddr_in*)&expected.a)->sin_addr.s_addr);
    else MUST(!memcmp(&((struct sockaddr_in6*)&src.a)->sin6_addr,&((struct sockaddr_in6*)&expected.a)->sin6_addr,16));
    return fd;
}
static void guest_exchange(int family,const char *ip,unsigned port,unsigned tag){
    int fd=guest_connect(family,ip,port,SOCK_STREAM,true);MUST(fd>=0);
    uint8_t b[PAYLOAD];pattern(b,1,tag);bytes_send(fd,b,sizeof b);pattern(b,2,tag);bytes_read(fd,b,sizeof b);
    MUST(shutdown(fd,SHUT_WR)==0);stream_eof(fd);MUST(close(fd)==0);
}
static void guest_denied(int family,const char *ip,unsigned port){
    int fd=guest_connect(family,ip,port,SOCK_STREAM,false);
    if(fd<0)return;
    char b;struct pollfd p={.fd=fd,.events=POLLIN};int n=poll(&p,1,1500);
    MUST(n>=0);if(n)MUST(recv(fd,&b,1,0)<=0);MUST(close(fd)==0);
}
static const uint8_t bytes[]={0,0xff,0x41,0x42};
static void guest_udp(bool six,unsigned port){
    int fd=guest_connect(six?AF_INET6:AF_INET,six?V6_OK:V4_OK,port,SOCK_DGRAM,true);MUST(fd>=0);
    MUST(send(fd,bytes,sizeof bytes,0)==(ssize_t)sizeof bytes);uint8_t b[16];
    (void)wait_ready(fd,POLLIN);MUST(recv(fd,b,sizeof b,0)==(ssize_t)sizeof bytes&&!memcmp(b,bytes,sizeof bytes));
    MUST(send(fd,bytes,0,0)==0);(void)wait_ready(fd,POLLIN);MUST(recv(fd,b,sizeof b,0)==0);MUST(close(fd)==0);
}
static void origin_udp(int fd,bool six){
    for(unsigned i=0;i<2;i++){
        uint8_t b[16];Address from={.n=sizeof from.a};(void)wait_ready(fd,POLLIN);
        ssize_t n=recvfrom(fd,b,sizeof b,0,(struct sockaddr*)&from.a,&from.n);
        MUST(n==(i?0:(ssize_t)sizeof bytes)&&!memcmp(b,bytes,(size_t)n));
        Address expected=address(six?AF_INET6:AF_INET,six?EGRESS6:EGRESS4,0);
        if(six)MUST(!memcmp(&((struct sockaddr_in6*)&from.a)->sin6_addr,&((struct sockaddr_in6*)&expected.a)->sin6_addr,16));
        else MUST(((struct sockaddr_in*)&from.a)->sin_addr.s_addr==((struct sockaddr_in*)&expected.a)->sin_addr.s_addr);
        MUST(sendto(fd,b,(size_t)n,MSG_NOSIGNAL,(struct sockaddr*)&from.a,from.n)==n);
    }
}
static int command_mode(int argc,char **argv){
    MUST(argc==7);guest_guard(argv[2]);
    unsigned p4=number(argv[4]),p6=number(argv[5]),bad=number(argv[6]);
    if(!strcmp(argv[3],"tcp")){
        guest_exchange(AF_INET,V4_OK,p4,4);guest_exchange(AF_INET6,V6_OK,p6,6);
        guest_denied(AF_INET,V4_NO,p4);guest_denied(AF_INET,V4_OK,bad);
    }else if(!strcmp(argv[3],"udp4"))guest_udp(false,p4);
    else if(!strcmp(argv[3],"udp6"))guest_udp(true,p6);
    else if(!strcmp(argv[3],"exit17"))return 17;
    else MUST(false);
    return 0;
}
static void write_policy(const char *mode,uint16_t p4,uint16_t p6){
    strcpy(policy_file,"tun-manager-policy-XXXXXX");int fd=mkstemp(policy_file);MUST(fd>=0);FILE *f=fdopen(fd,"w");MUST(f);
    if(!strcmp(mode,"tcp"))
        MUST(fprintf(f,"{\"version\":2,\"protocol\":\"socks5\",\"listenPort\":0,\"timeoutMs\":10000,\"ipv6\":true,\"targets\":[\"" V4_OK ":%u\",\"[" V6_OK "]:%u\"],\"routes\":{\"" V4_OK ":%u\":\"direct\",\"[" V6_OK "]:%u\":\"direct\"}}",p4,p6,p4,p6)>0);
    else if(!strcmp(mode,"invalid"))MUST(fprintf(f,"{\"version\":1,\"protocol\":\"socks5\",\"listenPort\":0,\"timeoutMs\":10000,\"targetIp\":\"127.0.0.1\",\"targetPorts\":[%u]}",p4)>0);
    else {
        char endpoint[80];bool six=!strcmp(mode,"udp6");
        MUST(snprintf(endpoint,sizeof endpoint,six?"[%s]:%u":"%s:%u",six?V6_OK:V4_OK,(unsigned)(six?p6:p4))>0);
        MUST(fprintf(f,"{\"version\":2,\"protocol\":\"socks5\",\"listenPort\":0,\"timeoutMs\":10000,\"ipv6\":true,"
            "\"targets\":[\"%s\"],\"routes\":{\"%s\":\"direct\"},\"udpAssociate\":true,\"udpExternal\":{\"sourceIp\":\"%s\",\"targets\":[\"%s\"]}}",
            endpoint,endpoint,six?EGRESS6:EGRESS4,endpoint)>0);
    }
    MUST(fclose(f)==0);
}
static void start_manager(const char *runner,const char *self,const char *outer,const char *command,const char *mode,uint16_t p4,uint16_t p6,uint16_t wrong){
    char a[8],b[8],c[8];snprintf(a,sizeof a,"%u",(unsigned)p4);snprintf(b,sizeof b,"%u",(unsigned)p6);snprintf(c,sizeof c,"%u",(unsigned)wrong);
    helper_pid=fork();MUST(helper_pid>=0);
    if(helper_pid==0){
        char *const args[]={(char*)runner,"--config",policy_file,(char*)mode,"--",(char*)self,"--guest",(char*)outer,(char*)command,a,b,c,NULL};
        char *const env[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C.UTF-8",NULL};execve(runner,args,env);_exit(127);
    }
}
static void finish_manager(int expected){
    int status=0;int64_t end=now_ms()+15000;
    for(;;){
        pid_t p=waitpid(helper_pid,&status,WNOHANG);if(p<0&&errno==EINTR)continue;MUST(p>=0);
        if(p==helper_pid)break;
        MUST(now_ms()<end);
        struct timespec d={.tv_nsec=10000000};nanosleep(&d,NULL);
    }
    helper_pid=-1;MUST(WIFEXITED(status)&&WEXITSTATUS(status)==expected);
    MUST(unlink(policy_file)==0);policy_file[0]=0;only_interfaces(false);
}
int main(int argc,char **argv){
    if(argc>=2&&!strcmp(argv[1],"--guest"))return command_mode(argc,argv);
    MUST(argc==5);
    char outer[64],user[64],parent[64],self[1024];ns_link("net",getpid(),outer);ns_link("user",getpid(),user);ns_link("net",getppid(),parent);
    MUST(strcmp(outer,argv[1])&&strcmp(user,argv[2])&&!strcmp(outer,parent)&&geteuid()==0);
    ssize_t n=readlink("/proc/self/exe",self,sizeof self-1);MUST(n>0&&n<(ssize_t)sizeof self-1);self[n]=0;
    only_interfaces(false);MUST(atexit(product_cleanup)==0);outer_addresses();
    char *eg4[]={"ip","addr","add",EGRESS4 "/32","dev","lo",NULL};run_ip(eg4);
    char *eg6[]={"ip","-6","addr","add",EGRESS6 "/128","dev","lo","nodad",NULL};run_ip(eg6);
    uint16_t p4=0,p6=0,wrong=0;int a=listen_at(AF_INET,V4_OK,&p4,SOCK_STREAM),b=listen_at(AF_INET6,V6_OK,&p6,SOCK_STREAM),denied=listen_at(AF_INET,V4_OK,&wrong,SOCK_STREAM);
    write_policy("tcp",p4,p6);start_manager(argv[3],self,outer,"tcp","--tcp-only",p4,p6,wrong);
    origin_exchange(a,4);origin_exchange(b,6);expect_idle(denied,150);finish_manager(0);expect_idle(denied,150);
    MUST(close(a)==0&&close(b)==0&&close(denied)==0);
    for(int family=4;family<=6;family+=2){
        bool six=family==6;uint16_t port=0;int d=listen_at(six?AF_INET6:AF_INET,six?V6_OK:V4_OK,&port,SOCK_DGRAM);
        write_policy(six?"udp6":"udp4",port,port);start_manager(argv[3],self,outer,six?"udp6":"udp4","--udp",port,port,port);
        origin_udp(d,six);finish_manager(0);MUST(close(d)==0);
    }
    write_policy("tcp",p4,p6);start_manager(argv[3],self,outer,"exit17","--tcp-only",p4,p6,wrong);finish_manager(17);
    write_policy("invalid",p4,p6);start_manager(argv[3],self,outer,"exit17","--tcp-only",p4,p6,wrong);finish_manager(1);
    puts("{\"status\":\"passed\",\"checks\":8,\"actual_user_namespace_runner\":true,\"ipv4_ipv6_tcp_exact\":true,\"ipv4_ipv6_udp_binary_and_empty\":true,\"no_default_routes_configured\":true,\"undeclared_host_and_port_denied\":true,\"explicit_command_exit17\":true,\"invalid_config_did_not_run_command\":true,\"parent_interfaces_unchanged\":true}");return 0;
}
