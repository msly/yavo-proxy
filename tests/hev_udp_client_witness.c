/* Direct client of the actual immutable/opt-in-patched Hev SOCKS core.
 * Test only: all targets are private-namespace loopback numeric endpoints. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#include <hev-task.h>
#include <hev-task-system.h>
#include <hev-socks5-client-udp.h>
#include <hev-socks5-misc.h>

static unsigned proxy_port,target_port,denied_port;
static int family;
static const char *mode;
static const uint8_t payload[]={0,0x51,255,3};
static void fail(const char *message,int line){fprintf(stderr,"UDP core witness failed at %d: %s errno=%d\n",line,message,errno);exit(1);}
#define MUST(x) do{if(!(x))fail(#x,__LINE__);}while(0)
static unsigned port(const char *s){char *e=NULL;unsigned long n=strtoul(s,&e,10);MUST(*s&&!*e&&n>0&&n<=65535);return (unsigned)n;}
static void guard(int fd){
    struct sockaddr_in6 actual={0};socklen_t n=sizeof actual;
    MUST(getsockname(fd,(struct sockaddr*)&actual,&n)==0&&n==sizeof actual);
    MUST(IN6_IS_ADDR_V4MAPPED(&actual.sin6_addr)&&actual.sin6_addr.s6_addr[12]==127&&
         actual.sin6_addr.s6_addr[13]==0&&actual.sin6_addr.s6_addr[14]==0&&actual.sin6_addr.s6_addr[15]==1&&actual.sin6_port);
    unsigned source=ntohs(actual.sin6_port);
    n=sizeof actual;MUST(getpeername(fd,(struct sockaddr*)&actual,&n)==0&&n==sizeof actual);
    MUST(IN6_IS_ADDR_V4MAPPED(&actual.sin6_addr)&&actual.sin6_addr.s6_addr[12]==127&&
         actual.sin6_addr.s6_addr[13]==0&&actual.sin6_addr.s6_addr[14]==0&&actual.sin6_addr.s6_addr[15]==1&&actual.sin6_port);
    MUST((fcntl(fd,F_GETFD)&FD_CLOEXEC)!=0);
    printf("BOUND %u %u\n",source,(unsigned)ntohs(actual.sin6_port));fflush(stdout);
}
static int target(HevSocks5Addr *a,unsigned p){
    uint8_t bytes[16];memset(a,0,sizeof *a);
    MUST(inet_pton(family,family==AF_INET?"127.0.0.1":"::1",bytes)==1);
    return family==AF_INET?hev_socks5_addr_from_ipv4(a,bytes,htons(p)):
        hev_socks5_addr_from_ipv6(a,bytes,htons(p));
}
static void send_data(HevSocks5ClientUDP *client,HevSocks5Addr *a,size_t n){
    HevSocks5UDPMsg msg={.addr=a,.buf=(void*)payload,.len=n};
    MUST(hev_socks5_udp_sendmmsg(HEV_SOCKS5_UDP(client),&msg,1)==1);
}
static void receive_data(HevSocks5ClientUDP *client,HevSocks5Addr *a,size_t n,unsigned rejected){
    uint8_t b[1600];
    for(unsigned i=0;i<=rejected;i++){
        HevSocks5UDPMsg msg={.buf=b,.len=sizeof b};
        MUST(hev_socks5_udp_recvmmsg(HEV_SOCKS5_UDP(client),&msg,1,0)==1);
        if(i<rejected){MUST(msg.addr==NULL&&msg.len==0);continue;}
        MUST(msg.addr&&msg.len==n&&!memcmp(msg.buf,payload,n));
        int len=hev_socks5_addr_len(a);
        MUST(len==7||len==19);
        MUST(hev_socks5_addr_len(msg.addr)==len&&!memcmp(msg.addr,a,(size_t)len));
    }
}
static void raw_frame(int fd,HevSocks5Addr *a,unsigned frag){
    uint8_t b[32]={0};int len=hev_socks5_addr_len(a);MUST(len==7||len==19);
    b[2]=(uint8_t)frag;memcpy(b+3,a,(size_t)len);b[3+len]=9;
    MUST(send(fd,b,(size_t)len+4,MSG_NOSIGNAL)==len+4);
}
static void run(void *ignored){
    (void)ignored;
    HevSocks5ClientUDP *client=hev_socks5_client_udp_new(HEV_SOCKS5_TYPE_UDP_IN_UDP);
    MUST(client);
    MUST(hev_socks5_client_connect(HEV_SOCKS5_CLIENT(client),"127.0.0.1",(int)proxy_port)==0);
    int control=HEV_SOCKS5(client)->fd;
    int held[64],num=0;
    if(!strcmp(mode,"resource")){
        for(;num<64;num++){int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);if(fd<0){MUST(errno==EMFILE);break;}held[num]=fd;}
        MUST(num<64);
    }
    int result=hev_socks5_client_handshake(HEV_SOCKS5_CLIENT(client),0);
    int udp=hev_socks5_udp_get_fd(HEV_SOCKS5_UDP(client));
    for(int i=0;i<num;i++)MUST(close(held[i])==0);
    if(strcmp(mode,"actual")&&strcmp(mode,"fake")){
        MUST(result<0);
        if(!strcmp(mode,"baseline")||!strcmp(mode,"resource"))MUST(udp<0);
        else MUST(udp>=0);
        hev_object_unref(HEV_OBJECT(client));
        MUST(fcntl(control,F_GETFD)<0&&errno==EBADF);
        if(udp>=0)MUST(fcntl(udp,F_GETFD)<0&&errno==EBADF);
        puts("REJECTED clean");return;
    }
    MUST(result==0&&udp>=0);
    guard(udp);
    hev_socks5_set_timeout(HEV_SOCKS5(client),2000);
    HevSocks5Addr a={0};target(&a,target_port);
    send_data(client,&a,sizeof payload);receive_data(client,&a,sizeof payload,!strcmp(mode,"fake")?2u:0u);
    send_data(client,&a,0);receive_data(client,&a,0,0);
    if(!strcmp(mode,"actual")){
        raw_frame(udp,&a,1);target(&a,denied_port);raw_frame(udp,&a,0);
        puts("REJECT-WINDOW");fflush(stdout);
        struct pollfd p={.fd=0,.events=POLLIN};MUST(poll(&p,1,4000)==1);
        char b;MUST(read(0,&b,1)==1&&b=='G');
    }
    hev_object_unref(HEV_OBJECT(client));
    MUST(fcntl(udp,F_GETFD)<0&&errno==EBADF&&fcntl(control,F_GETFD)<0&&errno==EBADF);
    puts("PASSED clean empty");
}
int main(int argc,char **argv){
    MUST(argc==6);mode=argv[1];
    MUST(!strcmp(mode,"actual")||!strcmp(mode,"fake")||!strcmp(mode,"baseline")||
         !strcmp(mode,"bad")||!strcmp(mode,"resource"));
    proxy_port=port(argv[2]);family=!strcmp(argv[3],"4")?AF_INET:AF_INET6;
    MUST(!strcmp(argv[3],"4")||!strcmp(argv[3],"6"));
    target_port=port(argv[4]);denied_port=port(argv[5]);
    struct rlimit limit={.rlim_cur=24,.rlim_max=24};
    MUST(setrlimit(RLIMIT_NOFILE,&limit)==0);
    hev_socks5_set_connect_timeout(2000);
    hev_socks5_set_udp_timeout(2000);
    hev_socks5_set_udp_recv_buffer_size(8192);
    MUST(hev_task_system_init()==0);
    HevTask *task=hev_task_new(-1);MUST(task);
    hev_task_run(task,run,NULL);hev_task_system_run();hev_task_system_fini();
    return 0;
}
