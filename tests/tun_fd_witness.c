/* Linux-only, test-only TUN descriptor capability witness. No TCP/IP
 * implementation: the child Linux kernel emits/receives one synthetic
 * IPv4 UDP packet; the parent reads/writes it on the owned TUN descriptor.
 * No proxy, production tunnel engine, host route, or external network. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TUN_NAME "yv26cap0"
#define SRC "198.18.0.1"
#define DST "192.0.2.77"
enum { DEST_PORT=39873, LIMIT_MS=4000, PACKET_SIZE=32 };
static const uint8_t outgoing[4]={0x41,0,0xff,0x5a};
static const uint8_t incoming[4]={0x5a,0xff,0,0x41};
static pid_t owned_child=-1;
static int owned_fd=-1;
static bool child_process=false;

static void cleanup(void) {
    if(owned_fd>=0){close(owned_fd);owned_fd=-1;}
    if(owned_child>0){
        (void)kill(owned_child,SIGKILL);
        while(waitpid(owned_child,NULL,0)<0&&errno==EINTR){}
        owned_child=-1;
    }
}
static void die(const char *what,int line) {
    int saved=errno;
    fprintf(stderr,"%s capability failed at %d: %s (errno %d)\n",
            child_process?"nested":"outer",line,what,saved);
    if(child_process)_exit(1);
    fprintf(stdout,"{\"status\":\"failed\",\"checks\":0}\n");
    exit(1);
}
#define MUST(x) do{if(!(x))die(#x,__LINE__);}while(0)

static void ns_link(const char *kind,pid_t pid,char out[64]) {
    char path[96];
    int n=snprintf(path,sizeof path,"/proc/%ld/ns/%s",(long)pid,kind);
    MUST(n>0&&n<(int)sizeof path);
    ssize_t r=readlink(path,out,63);
    MUST(r>0&&r<63);out[r]=0;
}
static void only_interfaces(bool have_tun) {
    struct ifaddrs *all=NULL;bool lo=false,tun=false;
    MUST(getifaddrs(&all)==0);
    for(struct ifaddrs *it=all;it;it=it->ifa_next){
        MUST(it->ifa_name!=NULL);
        if(!strcmp(it->ifa_name,"lo")){
            MUST(it->ifa_flags&IFF_LOOPBACK);lo=true;
        }else{
            MUST(have_tun&&!strcmp(it->ifa_name,TUN_NAME));tun=true;
        }
    }
    freeifaddrs(all);MUST(lo&&tun==have_tun);
}
static int64_t now_ms(void){
    struct timespec t;MUST(clock_gettime(CLOCK_MONOTONIC,&t)==0);
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int wait_ready(int fd,short ev){
    int64_t end=now_ms()+LIMIT_MS;
    for(;;){
        int64_t left=end-now_ms();MUST(left>0);
        struct pollfd p={.fd=fd,.events=ev};
        int n=poll(&p,1,(int)left);
        if(n<0&&errno==EINTR)continue;
        MUST(n==1&&!(p.revents&POLLNVAL));return p.revents;
    }
}
static void wait_exit(pid_t process){
    int status=0;
    for(;;){pid_t n=waitpid(process,&status,0);if(n<0&&errno==EINTR)continue;MUST(n==process);break;}
    if(process==owned_child)owned_child=-1;
    MUST(WIFEXITED(status)&&WEXITSTATUS(status)==0);
}
static void run_ip(char *const args[]){
    pid_t p=fork();MUST(p>=0);
    if(p==0){execv("/usr/sbin/ip",args);execv("/sbin/ip",args);_exit(127);}
    wait_exit(p);
}
static void ip_addresses(bool observe){
    char *lo[]={"ip","link","set","dev","lo","up",NULL};
    char *addrgen[]={"ip","link","set","dev",TUN_NAME,"addrgenmode","none",NULL};
    char *link[]={"ip","link","set","dev",TUN_NAME,"mtu","1500","up",NULL};
    char *addr[]={"ip","addr","add",SRC "/32","dev",TUN_NAME,NULL};
    char *route[]={"ip","route","add",DST "/32","dev",TUN_NAME,"src",SRC,NULL};
    run_ip(lo);if(!observe)run_ip(addrgen);
    run_ip(link);run_ip(addr);run_ip(route);
}
static struct sockaddr_in endpoint(const char *ip,uint16_t port){
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port)};
    MUST(inet_pton(AF_INET,ip,&a.sin_addr)==1);return a;
}
static void check_tun(int fd){
    struct stat st;MUST(fstat(fd,&st)==0&&S_ISCHR(st.st_mode)&&major(st.st_rdev)==10&&minor(st.st_rdev)==200);
    int flags=fcntl(fd,F_GETFD);MUST(flags>=0&&(flags&FD_CLOEXEC));
    struct ifreq ifr={0};MUST(ioctl(fd,TUNGETIFF,&ifr)==0);
    MUST(!strcmp(ifr.ifr_name,TUN_NAME));
    MUST((ifr.ifr_flags&(IFF_TUN|IFF_TAP|IFF_NO_PI|IFF_PERSIST))==(IFF_TUN|IFF_NO_PI));
}
typedef struct {char net[64];uint16_t source_port;} Transfer;
static void send_fd(int socket_fd,int tun,const Transfer *info){
    struct iovec iov={.iov_base=(void*)info,.iov_len=sizeof *info};
    union{struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int))];} c={0};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=c.bytes,.msg_controllen=sizeof c.bytes};
    struct cmsghdr *h=CMSG_FIRSTHDR(&msg);MUST(h!=NULL);
    h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(sizeof tun);
    memcpy(CMSG_DATA(h),&tun,sizeof tun);
    MUST(sendmsg(socket_fd,&msg,MSG_NOSIGNAL)==(ssize_t)sizeof *info);
}
static int receive_fd(int socket_fd,Transfer *info){
    (void)wait_ready(socket_fd,POLLIN);
    struct iovec iov={.iov_base=info,.iov_len=sizeof *info};
    union{struct cmsghdr align;unsigned char bytes[CMSG_SPACE(4*sizeof(int))];} c={0};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=c.bytes,.msg_controllen=sizeof c.bytes};
    ssize_t r=recvmsg(socket_fd,&msg,MSG_CMSG_CLOEXEC);
    int selected=-1,count=0,records=0;bool shape=true;
    if(r>=0){
        /* A bounded, aligned size_t walk: the locked musl CMSG_NXTHDR
         * macro compares size_t with ptrdiff_t under -Wsign-compare.
         * Do not disable warnings or trust a malformed record length. */
        size_t offset=0,end=msg.msg_controllen;
        if(end>sizeof c.bytes){shape=false;end=sizeof c.bytes;}
        while(end-offset>=CMSG_LEN(0)){
            struct cmsghdr *h=(struct cmsghdr*)(void*)(c.bytes+offset);
            size_t length=h->cmsg_len;
            if(length<CMSG_LEN(0)||length>end-offset){shape=false;break;}
            records++;
            if(h->cmsg_level!=SOL_SOCKET||h->cmsg_type!=SCM_RIGHTS)shape=false;
            else{
                size_t bytes=length-CMSG_LEN(0);
                if(bytes%sizeof(int))shape=false;
                for(size_t i=0;i<bytes/sizeof(int);i++){
                    int fd;memcpy(&fd,CMSG_DATA(h)+i*sizeof fd,sizeof fd);
                    if(count++==0)selected=fd;else close(fd);
                }
            }
            size_t step=CMSG_ALIGN(length);
            if(step>end-offset){
                if(length!=end-offset)shape=false;
                offset=end;break;
            }
            offset+=step;
        }
        if(offset!=end)shape=false;
    }
    if(r!=(ssize_t)sizeof *info||!shape||records!=1||count!=1||msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC)){
        if(selected>=0)close(selected);
        die("exact single TUN SCM_RIGHTS packet",__LINE__);
    }
    return selected;
}
static void tell(int fd,char byte){MUST(send(fd,&byte,1,MSG_NOSIGNAL)==1);}
static void hear(int fd,char want){char byte=0;(void)wait_ready(fd,POLLIN);MUST(recv(fd,&byte,1,0)==1&&byte==want);}
static uint16_t get16(const uint8_t *p){return (uint16_t)(((unsigned)p[0]<<8)|p[1]);}
static void put16(uint8_t *p,uint16_t n){p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n;}
static uint16_t checksum(const uint8_t *p,size_t n){
    uint32_t sum=0;
    while(n>=2){sum+=get16(p);p+=2;n-=2;}
    if(n)sum+=(uint32_t)*p<<8;
    while(sum>>16)sum=(sum&0xffffu)+(sum>>16);
    return (uint16_t)~sum;
}
static void response_packet(uint8_t b[PACKET_SIZE],const struct sockaddr_in *src,const struct sockaddr_in *dst){
    memset(b,0,PACKET_SIZE);b[0]=0x45;b[8]=64;b[9]=17;
    put16(b+2,PACKET_SIZE);
    memcpy(b+12,&src->sin_addr,4);memcpy(b+16,&dst->sin_addr,4);
    put16(b+10,checksum(b,20));
    memcpy(b+20,&src->sin_port,2);memcpy(b+22,&dst->sin_port,2);
    put16(b+24,12); /* IPv4 permits zero UDP checksum; test packet only. */
    memcpy(b+28,incoming,sizeof incoming);
}
static void validate_request(const uint8_t *b,size_t n,uint16_t source_port){
    MUST(n>=20&&(b[0]>>4)==4);
    size_t h=(size_t)(b[0]&15u)*4;
    MUST(h>=20&&n==h+12&&get16(b+2)==n&&b[9]==17&&!(get16(b+6)&0x3fffu));
    struct sockaddr_in src=endpoint(SRC,source_port),dst=endpoint(DST,DEST_PORT);
    MUST(!memcmp(b+12,&src.sin_addr,4)&&!memcmp(b+16,&dst.sin_addr,4));
    MUST(get16(b+h)==source_port&&get16(b+h+2)==DEST_PORT&&get16(b+h+4)==12);
    MUST(!memcmp(b+h+8,outgoing,sizeof outgoing));
}
static void child_run(int control,const char *outer,bool observe){
    child_process=true;owned_child=-1;
    MUST(unshare(CLONE_NEWNET)==0);
    char child_ns[64],parent_ns[64];ns_link("net",getpid(),child_ns);ns_link("net",getppid(),parent_ns);
    MUST(strcmp(child_ns,outer)&&!strcmp(parent_ns,outer));
    only_interfaces(false); /* provably empty nested namespace before changes */
    int tun=open("/dev/net/tun",O_RDWR|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
    MUST(tun>=0);
    struct ifreq ifr={0};memcpy(ifr.ifr_name,TUN_NAME,sizeof TUN_NAME);
    ifr.ifr_flags=IFF_TUN|IFF_NO_PI;
    MUST(ioctl(tun,TUNSETIFF,&ifr)==0);check_tun(tun);
    ip_addresses(observe);only_interfaces(true);
    struct sockaddr_in a=endpoint(SRC,0),d=endpoint(DST,DEST_PORT);
    int udp=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);MUST(udp>=0);
    MUST(bind(udp,(struct sockaddr*)&a,sizeof a)==0);
    MUST(connect(udp,(struct sockaddr*)&d,sizeof d)==0);
    socklen_t len=sizeof a;
    MUST(getsockname(udp,(struct sockaddr*)&a,&len)==0&&a.sin_port);
    Transfer info={0};memcpy(info.net,child_ns,strlen(child_ns)+1);info.source_port=ntohs(a.sin_port);
    send_fd(control,tun,&info);MUST(close(tun)==0);hear(control,'G');
    MUST(send(udp,outgoing,sizeof outgoing,0)==(ssize_t)sizeof outgoing);
    uint8_t b[16];(void)wait_ready(udp,POLLIN);
    MUST(recv(udp,b,sizeof b,0)==(ssize_t)sizeof incoming&&!memcmp(b,incoming,sizeof incoming));
    MUST(close(udp)==0);tell(control,'R');
    hear(control,'D');only_interfaces(false);tell(control,'C');
    MUST(close(control)==0);_exit(0);
}
int main(int argc,char **argv){
    if(argc==2&&!strcmp(argv[1],"--selftest")){
        struct sockaddr_in a=endpoint(DST,DEST_PORT),b=endpoint(SRC,12345);uint8_t p[PACKET_SIZE];
        response_packet(p,&a,&b);
        MUST(checksum(p,20)==0&&get16(p+2)==PACKET_SIZE&&get16(p+20)==DEST_PORT&&get16(p+22)==12345);
        MUST(!memcmp(p+28,incoming,4));
        puts("{\"status\":\"passed\",\"scope\":\"pure test-packet helper; no namespace or device\"}");return 0;
    }
    bool observe=argc==4&&!strcmp(argv[3],"--observe-first");
    MUST(argc==3||observe);
    char outer[64],user[64],parent[64];
    ns_link("net",getpid(),outer);ns_link("user",getpid(),user);ns_link("net",getppid(),parent);
    MUST(strcmp(outer,argv[1])&&strcmp(user,argv[2])&&!strcmp(outer,parent)&&geteuid()==0);
    only_interfaces(false);MUST(atexit(cleanup)==0);
    struct rlimit limit;MUST(getrlimit(RLIMIT_NOFILE,&limit)==0);
    if(limit.rlim_cur>32)limit.rlim_cur=32;
    limit.rlim_max=limit.rlim_cur;MUST(limit.rlim_cur>=16&&setrlimit(RLIMIT_NOFILE,&limit)==0);
    int pair[2];MUST(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)==0);
    owned_child=fork();MUST(owned_child>=0);
    if(owned_child==0){MUST(close(pair[0])==0);child_run(pair[1],outer,observe);}
    MUST(close(pair[1])==0);
    Transfer info={0};owned_fd=receive_fd(pair[0],&info);
    MUST(memchr(info.net,0,sizeof info.net)!=NULL&&info.source_port>0);
    char observed[64];ns_link("net",owned_child,observed);
    MUST(!strcmp(observed,info.net)&&strcmp(outer,observed));
    only_interfaces(false);check_tun(owned_fd);tell(pair[0],'G');
    uint8_t packet[1500];(void)wait_ready(owned_fd,POLLIN);
    ssize_t n=read(owned_fd,packet,sizeof packet);MUST(n>0);
    fprintf(stderr,"first TUN packet: bytes=%zd version=%u header=",n,(unsigned)(packet[0]>>4));
    for(size_t i=0;i<(size_t)n&&i<48;i++)fprintf(stderr,"%02x",packet[i]);
    fputc('\n',stderr);
    if(observe){
        /* Reproduce original address-generation setup and record the first
         * real packet only, never call an observation a capability pass. */
        printf("{\"status\":\"observed\",\"checks\":0,\"bytes\":%zd,\"version\":%u}\n",n,(unsigned)(packet[0]>>4));
        MUST(close(pair[0])==0);return 0;
    }
    validate_request(packet,(size_t)n,info.source_port);
    struct sockaddr_in src=endpoint(DST,DEST_PORT),dst=endpoint(SRC,info.source_port);
    uint8_t reply[PACKET_SIZE];response_packet(reply,&src,&dst);
    (void)wait_ready(owned_fd,POLLOUT);MUST(write(owned_fd,reply,sizeof reply)==(ssize_t)sizeof reply);
    hear(pair[0],'R');MUST(close(owned_fd)==0);owned_fd=-1;tell(pair[0],'D');hear(pair[0],'C');
    MUST(close(pair[0])==0);wait_exit(owned_child);
    ns_link("net",getpid(),observed);MUST(!strcmp(observed,outer));only_interfaces(false);
    puts("{\"status\":\"passed\",\"checks\":7,\"nested_namespace_distinct\":true,\"outer_only_lo\":true,\"single_scm_rights_tun_cloexec\":true,\"actual_kernel_ipv4_packet_read\":true,\"actual_kernel_reply_delivered\":true,\"last_close_removes_nonpersistent_tun\":true,\"child_reaped_outer_unchanged\":true,\"scope\":\"test-only private TUN FD capability; no proxy, TCP data plane, external network or host route\"}");
    return 0;
}
