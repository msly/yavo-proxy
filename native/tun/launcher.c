/* Foreground Linux launcher for an explicitly owned, PRECONFIGURED TUN.
 * This is not a network manager. No host routes, privilege elevation,
 * external listeners, arbitrary descriptor mapping, shell or YAML. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/if_tun.h>
#include <linux/nsfs.h>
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
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { TUN = 3, START_MS = 5000, STOP_MS = 3000 };
typedef struct { pid_t pid; int status; } Child;

static int64_t millis(void){
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static bool independent_tun(void){
    struct stat raw,guest,own;
    struct ifreq ifr={0};
    if(fstat(TUN,&raw)||!S_ISCHR(raw.st_mode)||major(raw.st_rdev)!=10||minor(raw.st_rdev)!=200||
       ioctl(TUN,TUNGETIFF,&ifr)||
       (ifr.ifr_flags&(IFF_TUN|IFF_TAP|IFF_NO_PI|IFF_PERSIST|IFF_MULTI_QUEUE))!=(IFF_TUN|IFF_NO_PI))return false;
    int flags=fcntl(TUN,F_GETFD);
    if(flags<0||fcntl(TUN,F_SETFD,flags|FD_CLOEXEC)<0)return false;
    int ns=ioctl(TUN,TUNGETDEVNETNS);
    if(ns<4)return false;
    int here=open("/proc/self/ns/net",O_RDONLY|O_CLOEXEC);
    bool ok=here>=4&&fcntl(ns,F_SETFD,FD_CLOEXEC)==0&&
        ioctl(ns,NS_GET_NSTYPE)==CLONE_NEWNET&&ioctl(here,NS_GET_NSTYPE)==CLONE_NEWNET&&
        fstat(ns,&guest)==0&&fstat(here,&own)==0&&
        (guest.st_dev!=own.st_dev||guest.st_ino!=own.st_ino);
    if(here>=0&&close(here))ok=false;
    if(close(ns))ok=false;
    return ok;
}
static bool close_extras(void){
    DIR *d=opendir("/proc/self/fd");if(!d)return false;
    int scan=dirfd(d);bool ok=true;
    for(;;){
        errno=0;struct dirent *e=readdir(d);
        if(!e){if(errno)ok=false;break;}
        char *end=NULL;long n=strtol(e->d_name,&end,10);
        if(!end||*end||n<4||n>INT_MAX||n==scan)continue;
        if(close((int)n)&&errno!=EBADF){ok=false;break;}
    }
    if(closedir(d))ok=false;
    return ok;
}
static bool sibling(char out[PATH_MAX],const char *name){
    ssize_t n=readlink("/proc/self/exe",out,PATH_MAX-1);
    if(n<=0||n>=PATH_MAX-1)return false;
    out[n]=0;char *slash=strrchr(out,'/');if(!slash)return false;
    size_t used=(size_t)(slash-out)+1;
    if(strlen(name)>=PATH_MAX-used)return false;
    strcpy(out+used,name);
    struct stat st;
    return lstat(out,&st)==0&&S_ISREG(st.st_mode)&&(st.st_mode&0111)!=0&&!(st.st_mode&(S_ISUID|S_ISGID|0022));
}
static int reap(Child *c){
    if(c->pid<=0)return 1;
    pid_t r;do{r=waitpid(c->pid,&c->status,WNOHANG);}while(r<0&&errno==EINTR);
    if(r<0)return -1;
    if(r>0){c->pid=-1;return 1;}return 0;
}
static bool stop(Child *c,bool helper){
    if(c->pid<=0)return true;
    if(kill(c->pid,SIGTERM)&&errno!=ESRCH)return false;
    int64_t end=millis()+STOP_MS;
    for(;;){
        int r=reap(c);
        if(r<0)return false;
        if(r>0)return helper?(WIFEXITED(c->status)&&WEXITSTATUS(c->status)==0):
            ((WIFSIGNALED(c->status)&&WTERMSIG(c->status)==SIGTERM)||(WIFEXITED(c->status)&&WEXITSTATUS(c->status)==0));
        if(millis()<0||millis()>=end)break;
        (void)poll(NULL,0,20);
    }
    /* The deadline is only for our owned child; no application thread is
     * killed independently. Escalation is a FAILED shutdown, not success. */
    if(kill(c->pid,SIGKILL)&&errno!=ESRCH)return false;
    int status;pid_t r;do{r=waitpid(c->pid,&status,0);}while(r<0&&errno==EINTR);
    c->pid=-1;return false;
}
static int signals(int fd){
    struct signalfd_siginfo info;
    for(;;){
        ssize_t n=read(fd,&info,sizeof info);
        if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK))return 0;
        if(n<0&&errno==EINTR)continue;
        if(n!=(ssize_t)sizeof info)return -1;
        if(info.ssi_signo==SIGINT||info.ssi_signo==SIGTERM)return 1;
    }
}
static bool child_setup(pid_t parent,int stdout_fd,bool tun){
    if(prctl(PR_SET_PDEATHSIG,SIGTERM)||getppid()!=parent)return false;
    int null=open("/dev/null",O_RDONLY|O_CLOEXEC);
    if(null<0||dup2(null,STDIN_FILENO)<0||dup2(stdout_fd,STDOUT_FILENO)<0)return false;
    if(close(null))return false;
    if(tun){
        int f=fcntl(TUN,F_GETFD);if(f<0||fcntl(TUN,F_SETFD,f&~FD_CLOEXEC)<0)return false;
    }else if(close(TUN))return false;
    struct sigaction sa={.sa_handler=SIG_DFL};sigemptyset(&sa.sa_mask);
    if(sigaction(SIGPIPE,&sa,NULL))return false;
    sigset_t empty;sigemptyset(&empty);
    return sigprocmask(SIG_SETMASK,&empty,NULL)==0;
}
static char *const child_env[]={"PATH=/usr/bin:/bin","LANG=C.UTF-8",NULL};
static void exec_failure(int fd){
    int e=errno?errno:EIO;(void)write(fd,&e,sizeof e);_exit(126);
}
static pid_t spawn_proxy(const char *exe,char *config,char *mode,int output){
    pid_t parent=getpid(),p=fork();
    if(p!=0)return p;
    if(!child_setup(parent,output,false))_exit(126);
    char *const args[]={(char*)exe,"--tun-ingress",config,mode,NULL};
    execve(exe,args,child_env);_exit(127);
}
static pid_t spawn_helper(const char *exe,char *port,int err){
    pid_t parent=getpid(),p=fork();
    if(p!=0)return p;
    if(!child_setup(parent,STDERR_FILENO,true))exec_failure(err);
    char *const args[]={(char*)exe,"--tun-fd3",port,NULL};
    execve(exe,args,child_env);exec_failure(err);
}
static bool port_line(const char *s,char port[6]){
    const char pre[]="listen=127.0.0.1:";
    if(strncmp(s,pre,sizeof pre-1))return false;
    s+=sizeof pre-1;unsigned n=0;size_t digits=0;
    if(!*s||*s=='0')return false;
    while(*s>='0'&&*s<='9'){
        if(digits==5)return false;
        n=n*10u+(unsigned)(*s-'0');port[digits++]=*s++;
    }
    if(!digits||n>65535||*s!='\n'||s[1])return false;
    port[digits]=0;return true;
}
static int wait_port(int fd,int sigfd,Child *proxy,char port[6]){
    char buf[64]={0};size_t pos=0;int64_t end=millis()+START_MS;
    for(;;){
        int sig=signals(sigfd);if(sig)return sig>0?1:-1;
        if(reap(proxy)!=0||millis()<0||millis()>=end)return -1;
        struct pollfd p[]={{fd,POLLIN,0},{sigfd,POLLIN,0}};
        int n=poll(p,2,50);
        if(n<0){if(errno==EINTR)continue;return -1;}
        if(!(p[0].revents&(POLLIN|POLLERR|POLLHUP)))continue;
        if(pos+1>=sizeof buf)return -1;
        ssize_t r=read(fd,buf+pos,sizeof buf-pos-1);
        if(r<0&&(errno==EINTR||errno==EAGAIN))continue;
        if(r<=0||memchr(buf+pos,0,(size_t)r))return -1;
        pos+=(size_t)r;buf[pos]=0;
        if(strchr(buf,'\n'))return port_line(buf,port)?0:-1;
    }
}
static int wait_exec(int fd,int sigfd,Child *helper,Child *proxy){
    int64_t end=millis()+START_MS;
    for(;;){
        int sig=signals(sigfd);if(sig)return sig>0?1:-1;
        if(reap(helper)!=0||reap(proxy)!=0||millis()<0||millis()>=end)return -1;
        struct pollfd p[]={{fd,POLLIN,0},{sigfd,POLLIN,0}};
        int n=poll(p,2,50);
        if(n<0){if(errno==EINTR)continue;return -1;}
        if(!(p[0].revents&(POLLIN|POLLERR|POLLHUP)))continue;
        int error;ssize_t r=read(fd,&error,sizeof error);
        if(r<0&&(errno==EAGAIN||errno==EINTR))continue;
        return r==0?0:-1; /* CLOEXEC, not a claim of packet readiness. */
    }
}
static int monitor(int fd,int sigfd,Child *helper,Child *proxy){
    for(;;){
        int sig=signals(sigfd);if(sig)return sig>0?0:1;
        if(reap(helper)!=0||reap(proxy)!=0)return 1;
        struct pollfd p[]={{fd,POLLIN,0},{sigfd,POLLIN,0}};
        int r=poll(p,2,200);
        if(r<0&&errno!=EINTR)return 1;
        /* stdout is only the initial exact readiness line. No unbounded
         * pipe buffering or forwarding of attacker-controlled messages. */
        if(r>0&&(p[0].revents&(POLLIN|POLLERR|POLLHUP)))return 1;
    }
}
int main(int argc,char **argv){
    if(argc==2&&!strcmp(argv[1],"--help")){
        puts("usage: yavo-proxy-tun-launch --tun-fd3 --config FILE --tcp-only|--udp");return 0;
    }
    if(argc!=5||strcmp(argv[1],"--tun-fd3")||strcmp(argv[2],"--config")||!argv[3][0]||argv[3][0]=='-'||
       (strcmp(argv[4],"--tcp-only")&&strcmp(argv[4],"--udp"))){
        fputs("usage: yavo-proxy-tun-launch --tun-fd3 --config FILE --tcp-only|--udp\n",stderr);return 2;
    }
    for(int i=0;i<3;i++)if(fcntl(i,F_GETFD)<0)return 2;
    if(!independent_tun()||!close_extras()){
        fputs("TUN fd3 must be nonpersistent, single queue, raw IP and proven in a different network namespace\n",stderr);return 2;
    }
    char proxy_path[PATH_MAX],helper_path[PATH_MAX];
    if(!sibling(proxy_path,"yavo-proxy")||!sibling(helper_path,"yavo-proxy-tun")){
        fputs("trusted sibling executables required\n",stderr);return 2;
    }
    sigset_t set;sigemptyset(&set);sigaddset(&set,SIGINT);sigaddset(&set,SIGTERM);sigaddset(&set,SIGCHLD);
    if(sigprocmask(SIG_BLOCK,&set,NULL))return 2;
    struct sigaction ignored={.sa_handler=SIG_IGN};sigemptyset(&ignored.sa_mask);
    if(sigaction(SIGPIPE,&ignored,NULL))return 2;
    int sigfd=signalfd(-1,&set,SFD_CLOEXEC|SFD_NONBLOCK);
    int out[2]={-1,-1},err[2]={-1,-1};Child proxy={.pid=-1},helper={.pid=-1};
    int result=1;char port[6]={0};
    if(sigfd<0||pipe2(out,O_CLOEXEC)||fcntl(out[0],F_SETFL,O_NONBLOCK)<0)goto done;
    proxy.pid=spawn_proxy(proxy_path,argv[3],argv[4],out[1]);
    close(out[1]);out[1]=-1;
    if(proxy.pid<=0)goto done;
    int ready=wait_port(out[0],sigfd,&proxy,port);
    if(ready){result=ready>0?0:1;goto done;}
    if(!independent_tun()||pipe2(err,O_CLOEXEC)||fcntl(err[0],F_SETFL,O_NONBLOCK)<0)goto done;
    helper.pid=spawn_helper(helper_path,port,err[1]);
    close(err[1]);err[1]=-1;
    if(helper.pid<=0)goto done;
    close(TUN);
    /* Do not reuse fd3 to close an unrelated descriptor below. */
    ready=wait_exec(err[0],sigfd,&helper,&proxy);
    close(err[0]);err[0]=-1;
    if(ready){result=ready>0?0:1;goto done_closed;}
    if(printf("started=127.0.0.1:%s\n",port)<0||fflush(stdout))goto done_closed;
    result=monitor(out[0],sigfd,&helper,&proxy);
done_closed:
    goto cleanup;
done:
    close(TUN);
cleanup:
    if(!stop(&helper,true))result=1;
    if(!stop(&proxy,false))result=1;
    for(int i=0;i<2;i++){if(out[i]>=0)close(out[i]);if(err[i]>=0)close(err[i]);}
    if(sigfd>=0)close(sigfd);
    if(result)fputs("TUN launcher failed or child exited unexpectedly\n",stderr);
    return result;
}
