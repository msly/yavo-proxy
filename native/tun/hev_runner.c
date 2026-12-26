/* One explicitly selected, caller-owned TUN in a separate helper process.
 * No route creation, script execution, DNS mapping, external proxy address,
 * arbitrary YAML, daemonization, borrowed Yavo internals or global host
 * signal changes. The fd is explicitly inherited at 3 by the caller and
 * owned by this process until the mature engine has returned. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "hev-main.h"

enum {TUN_FD=3, FD_CAP=64, SESSION_CAP=8, CONFIG_CAP=640};

static bool port_number(const char *s,unsigned *port){
    unsigned p=0;
    if(!s||!*s||(*s=='0'&&s[1]))return false;
    for(;*s;s++){
        if(*s<'0'||*s>'9'||p>6553u)return false;
        p=p*10u+(unsigned)(*s-'0');
        if(p>65535u)return false;
    }
    if(!p)return false;
    *port=p;return true;
}

static int config_text(char out[CONFIG_CAP],unsigned port,unsigned nofile){
    if(port<1||port>65535||nofile<16||nofile>FD_CAP)return -1;
    int n=snprintf(out,CONFIG_CAP,
        "tunnel:\n"
        "  mtu: 1500\n"
        "  icmp: off\n"
        "  multi-queue: false\n"
        "  offload:\n"
        "    tso: false\n"
        "    uso: false\n"
        "    jumbo: false\n"
        "socks5:\n"
        "  address: 127.0.0.1\n"
        "  port: %u\n"
        "  udp: udp\n"
        "  pipeline: false\n"
        "  tcp-fastopen: false\n"
        "misc:\n"
        "  max-session-count: %d\n"
        "  udp-recv-buffer-size: 8192\n"
        "  udp-copy-buffer-nums: 1\n"
        "  connect-timeout: 2000\n"
        "  tcp-read-write-timeout: 12000\n"
        "  udp-new-timeout: 1000\n"
        "  udp-read-write-timeout: 1000\n"
        "  limit-nofile: %u\n"
        "  log-file: stderr\n"
        "  log-level: warn\n",port,SESSION_CAP,nofile);
    return n>0&&n<CONFIG_CAP?n:-1;
}

static bool own_tun(void){
    struct stat st;
    if(fstat(TUN_FD,&st)||!S_ISCHR(st.st_mode)||major(st.st_rdev)!=10||minor(st.st_rdev)!=200)return false;
    struct ifreq ifr={0};
    if(ioctl(TUN_FD,TUNGETIFF,&ifr))return false;
    if((ifr.ifr_flags&(IFF_TUN|IFF_TAP|IFF_NO_PI|IFF_PERSIST))!=(IFF_TUN|IFF_NO_PI))return false;
    int flags=fcntl(TUN_FD,F_GETFD);
    if(flags<0||fcntl(TUN_FD,F_SETFD,flags|FD_CLOEXEC)<0)return false;
    return true;
}

/* The process has not started threads. Discard every unrelated descriptor
 * from this helper only, leaving standard streams and explicit TUN. */
static bool close_extras(void){
    DIR *dir=opendir("/proc/self/fd");if(!dir)return false;
    int scan=dirfd(dir);
    bool ok=true;
    for(;;){
        errno=0;struct dirent *entry=readdir(dir);
        if(!entry){if(errno)ok=false;break;}
        char *end=NULL;long v=strtol(entry->d_name,&end,10);
        if(!end||*end||v<4||v==scan)continue;
        if(close((int)v)<0&&errno!=EBADF){ok=false;break;}
    }
    if(closedir(dir))ok=false;
    return ok;
}

static int cap_fd(void){
    struct rlimit r;if(getrlimit(RLIMIT_NOFILE,&r))return -1;
    /* The upstream sets soft=hard before using its config. Lower both here
     * and give it the same value, so it cannot accidentally raise soft. */
    if(r.rlim_cur>FD_CAP)r.rlim_cur=FD_CAP;
    if(r.rlim_cur<16)return -1;
    r.rlim_max=r.rlim_cur;
    if(setrlimit(RLIMIT_NOFILE,&r))return -1;
    return (int)r.rlim_cur;
}

static void *signal_waiter(void *data){
    sigset_t *signals=data;int sig=0;
    if(sigwait(signals,&sig))return (void*)1;
    if(sig==SIGINT||sig==SIGTERM)hev_socks5_tunnel_quit();
    return NULL;
}

static int selftest(void){
    unsigned port=0;char config[CONFIG_CAP];
    if(!port_number("65535",&port)||port!=65535||port_number("0",&port)||
       port_number("65536",&port)||port_number("-1",&port)||port_number("1\n",&port)||
       port_number("x",&port)||config_text(config,1080,16)<=0||
       !strstr(config,"address: 127.0.0.1")||strstr(config,"mapdns")||
       strstr(config,"pid-file")||strstr(config,"script")||
       !strstr(config,"limit-nofile: 16")||config_text(config,0,16)>=0||
       config_text(config,1080,15)>=0)return 1;
    puts("{\"status\":\"passed\",\"scope\":\"strict localhost config and bounded argument helpers; no device or network\"}");
    return 0;
}
int main(int argc,char **argv){
    if(argc==2&&!strcmp(argv[1],"--selftest"))return selftest();
    unsigned port=0;
    if(argc!=3||strcmp(argv[1],"--tun-fd3")||!port_number(argv[2],&port)){
        fputs("usage: yavo-proxy-tun --tun-fd3 SOCKS5_PORT\n",stderr);return 2;
    }
    if(!own_tun()){fputs("explicit nonpersistent TUN fd3 required\n",stderr);return 2;}
    if(!close_extras()){fputs("cannot close unrelated descriptors\n",stderr);close(TUN_FD);return 2;}
    int nofile=cap_fd();char config[CONFIG_CAP];
    int n=nofile<0?-1:config_text(config,port,(unsigned)nofile);
    if(n<=0){fputs("insufficient helper descriptor budget\n",stderr);close(TUN_FD);return 2;}
    sigset_t set;sigemptyset(&set);sigaddset(&set,SIGINT);sigaddset(&set,SIGTERM);sigaddset(&set,SIGUSR1);
    if(pthread_sigmask(SIG_BLOCK,&set,NULL)){close(TUN_FD);return 2;}
    pthread_t watcher;
    if(pthread_create(&watcher,NULL,signal_waiter,&set)){close(TUN_FD);return 2;}
    /* UDP is NOT supported by the dedicated Yavo SOCKS ingress; any
     * upstream ASSOCIATE attempt is denied. No UDP-over-TCP or mapdns. */
    int result=hev_socks5_tunnel_main_from_str((const unsigned char*)config,(unsigned)n,TUN_FD);
    int signaled=pthread_kill(watcher,SIGUSR1);
    void *watch_result=NULL;int joined=pthread_join(watcher,&watch_result);
    int closed=close(TUN_FD);
    if(result||closed||joined||watch_result||(signaled&&signaled!=ESRCH)){
        fputs("TUN helper failed\n",stderr);return 1;
    }
    return 0;
}
