/* Explicit one-command private guest namespace. The caller uses the
 * packaged unshare -Ur wrapper; this binary creates a NEW net namespace
 * before any network changes. The egress namespace is never configured. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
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
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "launch_common.h"

#define DEV "yavo-guest0"
#define SRC4 "198.18.0.1"
#define SRC6 "fd00:7961:766f::1"
enum { GUEST_START_MS=12000 };
static char *const env_min[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C.UTF-8",NULL};
static int close_inherited(void){
    DIR *dir=opendir("/proc/self/fd");if(!dir)return -1;
    int scan=dirfd(dir),result=0;
    for(;;){
        errno=0;struct dirent *e=readdir(dir);if(!e){if(errno)result=-1;break;}
        char *end=NULL;long n=strtol(e->d_name,&end,10);
        if(!end||*end||n<3||n>INT_MAX||n==scan)continue;
        if(close((int)n)&&errno!=EBADF){result=-1;break;}
    }
    if(closedir(dir))result=-1;
    return result;
}
static bool only_lo(void){
    struct if_nameindex *all=if_nameindex();if(!all)return false;
    bool ok=all[0].if_index!=0&&!strcmp(all[0].if_name,"lo")&&all[1].if_index==0;
    if_freenameindex(all);return ok;
}
static bool only_guest(void){
    struct if_nameindex *all=if_nameindex();if(!all)return false;
    unsigned count=0;bool lo=false,tun=false;
    for(struct if_nameindex *i=all;i->if_index;i++){
        count++;if(!strcmp(i->if_name,"lo"))lo=true;else if(!strcmp(i->if_name,DEV))tun=true;
    }
    if_freenameindex(all);return count==2&&lo&&tun;
}
static bool ip_command(char *const args[]){
    pid_t parent=getpid(),p=fork();if(p<0)return false;
    if(!p){
        sigset_t empty;sigemptyset(&empty);
        if(prctl(PR_SET_PDEATHSIG,SIGTERM)||getppid()!=parent||sigprocmask(SIG_SETMASK,&empty,NULL))_exit(126);
        execve("/usr/sbin/ip",args,env_min);_exit(127);
    }
    Child c={.pid=p};int64_t end=millis()+START_MS;
    for(;;){
        int r=reap(&c);if(r)return r>0&&WIFEXITED(c.status)&&WEXITSTATUS(c.status)==0;
        if(millis()<0||millis()>=end){(void)stop(&c,false);return false;}
        (void)poll(NULL,0,10);
    }
}
static bool setup_link(void){
    char *lo[]={"ip","link","set","dev","lo","up",NULL};
    char *gen[]={"ip","link","set","dev",DEV,"addrgenmode","none",NULL};
    char *up[]={"ip","link","set","dev",DEV,"mtu","1500","up",NULL};
    return only_guest()&&ip_command(lo)&&ip_command(gen)&&ip_command(up);
}
static bool setup_routes(Routes routes){
    if(routes.count<1||routes.count>ROUTE_CAP||!only_guest())return false;
    bool v4=false,v6=false;
    for(unsigned i=0;i<routes.count;i++){
        char line[64];if(!memchr(routes.lines[i],0,sizeof routes.lines[i]))return false;
        int n=snprintf(line,sizeof line,"route=%s\n",routes.lines[i]);Routes single={0};
        if(n<0||(size_t)n>=sizeof line||!route_line(line,&single)||single.count!=1)return false;
        struct in_addr a4,b4;struct in6_addr a6,b6;
        if(inet_pton(AF_INET,routes.lines[i],&a4)==1){
            if(inet_pton(AF_INET,SRC4,&b4)!=1||a4.s_addr==b4.s_addr)return false;
            v4=true;
        }else{
            if(inet_pton(AF_INET6,routes.lines[i],&a6)!=1||inet_pton(AF_INET6,SRC6,&b6)!=1||!memcmp(&a6,&b6,sizeof a6))return false;
            v6=true;
        }
    }
    char *a4[]={"ip","addr","add",SRC4 "/32","dev",DEV,NULL};
    char *a6[]={"ip","-6","addr","add",SRC6 "/128","dev",DEV,"nodad",NULL};
    if((v4&&!ip_command(a4))||(v6&&!ip_command(a6)))return false;
    for(unsigned i=0;i<routes.count;i++){
        char host[INET6_ADDRSTRLEN+5];bool six=strchr(routes.lines[i],':')!=NULL;
        int n=snprintf(host,sizeof host,"%s/%u",routes.lines[i],six?128u:32u);
        if(n<0||(size_t)n>=sizeof host)return false;
        char *r4[]={"ip","route","add",host,"dev",DEV,"src",SRC4,NULL};
        char *r6[]={"ip","-6","route","add",host,"dev",DEV,"src",SRC6,NULL};
        if(!ip_command(six?r6:r4))return false;
    }
    return only_guest();
}
static bool send_tun(int link,int fd){
    char data='T';struct iovec iov={&data,1};
    union{struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(int))];} control={0};
    struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof control.bytes};
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c),&fd,sizeof fd);
    return sendmsg(link,&m,MSG_NOSIGNAL)==1;
}
static int receive_tun(int link){
    char data=0;struct iovec iov={&data,1};
    union{struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(int)*4)];} control={0};
    struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof control.bytes};
    ssize_t n=recvmsg(link,&m,MSG_CMSG_CLOEXEC);
    int found=-1;unsigned count=0;bool valid=n==1&&data=='T'&&!(m.msg_flags&(MSG_TRUNC|MSG_CTRUNC));
    // Explicit size_t bounds also avoid the signed pointer-difference
    // comparison in the locked musl CMSG_NXTHDR macro under -Werror.
    size_t limit=m.msg_controllen;
    if(limit>sizeof control.bytes){limit=sizeof control.bytes;valid=false;}
    for(size_t at=0;n>=0&&at<limit;){
        size_t left=limit-at;
        if(left<sizeof(struct cmsghdr)){valid=false;break;}
        struct cmsghdr *c=(struct cmsghdr*)(void*)(control.bytes+at);
        if(c->cmsg_len<CMSG_LEN(0)||c->cmsg_len>left){valid=false;break;}
        size_t bytes=c->cmsg_len-CMSG_LEN(0);
        if(c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS)valid=false;
        else{
            if(bytes%sizeof(int))valid=false;
            for(size_t i=0;i+sizeof(int)<=bytes;i+=sizeof(int)){
                int fd;memcpy(&fd,(char*)CMSG_DATA(c)+i,sizeof fd);count++;
                if(found<0)found=fd;else close(fd);
            }
        }
        size_t step=CMSG_SPACE(bytes);
        if(step>left){if(c->cmsg_len!=left)valid=false;break;}
        at+=step;
    }
    if(!valid||count!=1){if(found>=0)close(found);return -1;}return found;
}
static int guest(int link,struct stat outer,char **cmd,pid_t parent){
    if(prctl(PR_SET_PDEATHSIG,SIGTERM)||getppid()!=parent||setpgid(0,0)||unshare(CLONE_NEWNET))return 2;
    struct stat self;if(stat("/proc/self/ns/net",&self)||(self.st_dev==outer.st_dev&&self.st_ino==outer.st_ino)||!only_lo())return 2;
    int tun=open("/dev/net/tun",O_RDWR|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
    if(tun<0)return 2;
    struct ifreq req={0};strcpy(req.ifr_name,DEV);req.ifr_flags=IFF_TUN|IFF_NO_PI;
    bool ok=ioctl(tun,TUNSETIFF,&req)==0&&setup_link()&&send_tun(link,tun);
    close(tun);if(!ok)return 2;
    Routes routes={0};
    if(recv(link,&routes,sizeof routes,MSG_TRUNC)!=(ssize_t)sizeof routes||!setup_routes(routes))return 2;
    close(link);
    /* This is not a filesystem, uid, process or application sandbox. The
     * caller explicitly chooses the command and its existing environment. */
    if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 2;
    sigset_t empty;sigemptyset(&empty);if(sigprocmask(SIG_SETMASK,&empty,NULL))return 2;
    struct sigaction sa={.sa_handler=SIG_DFL};sigemptyset(&sa.sa_mask);if(sigaction(SIGPIPE,&sa,NULL))return 2;
    execv(cmd[0],cmd);return 127;
}
static int ready_fd(int fd,int sigfd,Child *guest_child,Child *launcher,int timeout){
    int64_t end=millis()+timeout;
    for(;;){
        int sig=signals(sigfd);if(sig)return sig>0?1:-1;
        if(reap(guest_child)!=0||(launcher&&reap(launcher)!=0)||millis()<0||millis()>=end)return -1;
        struct pollfd p[]={{fd,POLLIN,0},{sigfd,POLLIN,0}};int r=poll(p,2,50);
        if(r<0){if(errno==EINTR)continue;return -1;}
        if(p[0].revents&(POLLIN|POLLHUP|POLLERR))return 0;
    }
}
static int launch_report(int fd,int sigfd,Child *g,Child *l,Routes *routes){
    char buf[REPORT_CAP]={0};size_t pos=0;int64_t end=millis()+GUEST_START_MS;
    for(;;){
        int64_t left=end-millis();if(left<=0)return -1;
        int r=ready_fd(fd,sigfd,g,l,(int)left);if(r)return r;
        if(pos+1>=sizeof buf)return -1;
        ssize_t got=read(fd,buf+pos,sizeof buf-pos-1);if(got<=0||memchr(buf+pos,0,(size_t)got))return -1;
        pos+=(size_t)got;buf[pos]=0;
        char *next;
        while((next=strchr(buf,'\n'))){
            size_t len=(size_t)(next+1-buf);char line[64];if(len>=sizeof line)return -1;
            memcpy(line,buf,len);line[len]=0;
            if(!strncmp(line,"started=",8)){
                char listen[64]="listen=";char port[6];
                if(strlen(line+8)>=sizeof listen-7)return -1;
                strcpy(listen+7,line+8);
                return len==pos&&routes->count&&port_line(listen,port)?0:-1;
            }
            if(!route_line(line,routes))return -1;
            memmove(buf,buf+len,pos-len);pos-=len;buf[pos]=0;
        }
    }
}
static pid_t launch(const char *exe,char *config,char *mode,int fd,int out){
    pid_t parent=getpid(),child=fork();if(child!=0)return child;
    if(prctl(PR_SET_PDEATHSIG,SIGTERM)||getppid()!=parent||dup2(fd,3)<0||fcntl(3,F_SETFD,0)<0||dup2(out,1)<0)_exit(126);
    sigset_t empty;sigemptyset(&empty);if(sigprocmask(SIG_SETMASK,&empty,NULL))_exit(126);
    char *const args[]={(char*)exe,"--tun-fd3","--config",config,mode,"--report-routes",NULL};
    execve(exe,args,env_min);_exit(127);
}
static int result_of(Child c){return WIFEXITED(c.status)?WEXITSTATUS(c.status):WIFSIGNALED(c.status)?128+WTERMSIG(c.status):1;}
static bool one_id_map(const char *path){
    FILE *f=fopen(path,"r");if(!f)return false;
    unsigned inner,outer,length;char extra;
    bool ok=fscanf(f,"%u %u %u",&inner,&outer,&length)==3&&inner==0&&length==1&&fscanf(f," %c",&extra)==EOF;
    if(fclose(f))ok=false;
    return ok;
}
int main(int argc,char **argv){
    if(argc==2&&!strcmp(argv[1],"--help")){puts("usage: yavo-proxy-tun-run --config FILE --tcp-only|--udp|--tls-tcp -- /absolute/command [args...]");return 0;}
    if(argc<6||strcmp(argv[1],"--config")||!argv[2][0]||argv[2][0]=='-'||
       (strcmp(argv[3],"--tcp-only")&&strcmp(argv[3],"--udp")&&strcmp(argv[3],"--tls-tcp"))||strcmp(argv[4],"--")||argv[5][0]!='/'){
        fputs("explicit config, mode and absolute guest command required\n",stderr);return 2;
    }
    if(geteuid()!=0||!one_id_map("/proc/self/uid_map")||!one_id_map("/proc/self/gid_map")){
        fputs("private single-identity user namespace required; use yavo-proxy-tun-run\n",stderr);return 2;
    }
    for(int i=0;i<3;i++)if(fcntl(i,F_GETFD)<0)return 2;
    char launcher_path[PATH_MAX];struct stat outer;
    if(close_inherited()||!sibling(launcher_path,"yavo-proxy-tun-launch")||stat("/proc/self/ns/net",&outer))return 2;
    sigset_t set;sigemptyset(&set);sigaddset(&set,SIGINT);sigaddset(&set,SIGTERM);sigaddset(&set,SIGCHLD);
    if(sigprocmask(SIG_BLOCK,&set,NULL))return 2;
    int sigfd=signalfd(-1,&set,SFD_CLOEXEC|SFD_NONBLOCK);if(sigfd<0)return 2;
    struct sigaction ign={.sa_handler=SIG_IGN};sigemptyset(&ign.sa_mask);if(sigaction(SIGPIPE,&ign,NULL))return 2;
    int pair[2],output[2],tun=-1;Child g={.pid=-1},l={.pid=-1};int rc=1;
    if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair))return 2;
    pid_t parent=getpid();g.pid=fork();
    if(g.pid==0){close(pair[0]);_exit(guest(pair[1],outer,argv+5,parent));}
    close(pair[1]);if(g.pid<0)goto done;
    if(ready_fd(pair[0],sigfd,&g,NULL,GUEST_START_MS)||(tun=receive_tun(pair[0]))<0)goto done;
    if(pipe2(output,O_CLOEXEC))goto done;
    l.pid=launch(launcher_path,argv[2],argv[3],tun,output[1]);close(output[1]);close(tun);tun=-1;
    if(l.pid<0){close(output[0]);goto done;}
    Routes routes={0};
    if(launch_report(output[0],sigfd,&g,&l,&routes)||send(pair[0],&routes,sizeof routes,MSG_NOSIGNAL)!=(ssize_t)sizeof routes){
        close(output[0]);goto done;
    }
    close(pair[0]);pair[0]=-1;
    /* Guest command can now run only after creating the authorized host
     * routes. The launcher retains its own supervision of the two children. */
    for(;;){
        int sig=signals(sigfd);if(sig){rc=sig>0?130:1;break;}
        int gr=reap(&g),lr=reap(&l);
        if(lr){rc=1;break;}
        if(gr){rc=gr>0?result_of(g):1;break;}
        struct pollfd p[]={{output[0],POLLIN,0},{sigfd,POLLIN,0}};
        int n=poll(p,2,100);if(n<0&&errno!=EINTR)break;
        if(n>0&&(p[0].revents&(POLLIN|POLLERR|POLLHUP)))break;
    }
    close(output[0]);
done:
    if(pair[0]>=0)close(pair[0]);
    if(tun>=0)close(tun);
    /* Only our direct guest command and our own launcher are signaled. A
     * caller-supplied daemon must not escape supervision. */
    if(!stop(&g,false)&&rc==0)rc=1;
    int launcher_grace=STOP_MS+(!strcmp(argv[3],"--tls-tcp")?TLS_STOP_MS:STOP_MS)+1000;
    if(!stop_with_grace(&l,true,launcher_grace)&&rc==0)rc=1;
    close(sigfd);
    if(rc==1)fputs("private TUN namespace startup or supervision failed\n",stderr);
    return rc;
}
