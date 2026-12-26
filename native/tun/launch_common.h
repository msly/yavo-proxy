/* Internal foreground-launch helpers, shared only by the two Linux executables. */
#ifndef YV_TUN_LAUNCH_COMMON
#define YV_TUN_LAUNCH_COMMON
enum { TUN = 3, START_MS = 5000, STOP_MS = 3000, TLS_STOP_MS = 15000, ROUTE_CAP = 16, REPORT_CAP = 1024 };
typedef struct { unsigned count; char lines[ROUTE_CAP][INET6_ADDRSTRLEN]; } Routes;
typedef struct { pid_t pid; int status; } Child;

static inline int64_t millis(void){
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static inline bool sibling(char out[PATH_MAX],const char *name){
    ssize_t n=readlink("/proc/self/exe",out,PATH_MAX-1);
    if(n<=0||n>=PATH_MAX-1)return false;
    out[n]=0;char *slash=strrchr(out,'/');if(!slash)return false;
    size_t used=(size_t)(slash-out)+1;
    if(strlen(name)>=PATH_MAX-used)return false;
    strcpy(out+used,name);
    struct stat st;
    return lstat(out,&st)==0&&S_ISREG(st.st_mode)&&(st.st_mode&0111)!=0&&!(st.st_mode&(S_ISUID|S_ISGID|0022));
}
static inline int reap(Child *c){
    if(c->pid<=0)return 1;
    pid_t r;do{r=waitpid(c->pid,&c->status,WNOHANG);}while(r<0&&errno==EINTR);
    if(r<0)return -1;
    if(r>0){c->pid=-1;return 1;}return 0;
}
static inline bool stop_with_grace(Child *c,bool helper,int grace){
    if(c->pid<=0)return true;
    if(kill(c->pid,SIGTERM)&&errno!=ESRCH)return false;
    int64_t end=millis()+grace;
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
static inline bool stop(Child *c,bool helper){return stop_with_grace(c,helper,STOP_MS);}
static inline int signals(int fd){
    struct signalfd_siginfo info;
    for(;;){
        ssize_t n=read(fd,&info,sizeof info);
        if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK))return 0;
        if(n<0&&errno==EINTR)continue;
        if(n!=(ssize_t)sizeof info)return -1;
        if(info.ssi_signo==SIGINT||info.ssi_signo==SIGTERM)return 1;
    }
}
static inline bool port_line(const char *s,char port[6]){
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
static inline bool route_line(char *line,Routes *routes){
    const char prefix[]="route=";
    if(strncmp(line,prefix,sizeof prefix-1))return false;
    char *address=line+sizeof prefix-1;size_t n=strlen(address);
    if(n<2||n>=INET6_ADDRSTRLEN||address[n-1]!='\n')return false;
    address[n-1]=0;
    struct in_addr v4;struct in6_addr v6;
    if(inet_pton(AF_INET,address,&v4)==1){
        uint32_t a=ntohl(v4.s_addr);
        if((a>>24)==127||a<0x01000000u||a>=0xe0000000u||(a&255)==255)return false;
    }else if(inet_pton(AF_INET6,address,&v6)==1){
        if(IN6_IS_ADDR_UNSPECIFIED(&v6)||IN6_IS_ADDR_LOOPBACK(&v6)||IN6_IS_ADDR_MULTICAST(&v6)||
           IN6_IS_ADDR_LINKLOCAL(&v6)||IN6_IS_ADDR_V4MAPPED(&v6)||IN6_IS_ADDR_V4COMPAT(&v6))return false;
    }else return false;
    for(unsigned i=0;i<routes->count;i++)if(!strcmp(routes->lines[i],address))return true;
    if(routes->count==ROUTE_CAP)return false;
    strcpy(routes->lines[routes->count++],address);return true;
}
#endif
