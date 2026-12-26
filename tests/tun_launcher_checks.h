/* Test-only helpers, included after the existing private namespace witness.
 * The process tree here is created exclusively by this test. */
#include <sys/sysmacros.h>
#include <dirent.h>
static pid_t observed_proxy=-1,observed_helper=-1;
static pid_t launch_child(const char *launcher,const char *config,const char *mode,int tunfd,int *output){
    int p[2];MUST(pipe2(p,O_CLOEXEC)==0);pid_t child=fork();MUST(child>=0);
    if(child==0){
        if(dup2(tunfd,3)<0||fcntl(3,F_SETFD,0)<0||dup2(p[1],1)<0)_exit(126);
        char *const args[]={(char*)launcher,"--tun-fd3","--config",(char*)config,(char*)mode,NULL};
        char *const env[]={"PATH=/usr/bin:/bin","LANG=C.UTF-8",NULL};execve(launcher,args,env);_exit(127);
    }
    MUST(close(p[1])==0);*output=p[0];return child;
}
static void expect_launcher_reject(const char *launcher,const char *config,const char *mode,int tunfd,int expected){
    int output=-1;pid_t child=launch_child(launcher,config,mode,tunfd,&output);
    int status=0;int64_t end=now_ms()+LIMIT_MS;
    for(;;){
        pid_t r=waitpid(child,&status,WNOHANG);if(r<0&&errno==EINTR)continue;MUST(r>=0);
        if(r==child)break;
        if(now_ms()>=end){kill(child,SIGKILL);waitpid(child,NULL,0);MUST(false);}
        struct timespec d={.tv_nsec=10000000};nanosleep(&d,NULL);
    }
    char byte;MUST(read(output,&byte,1)==0&&close(output)==0);
    MUST(WIFEXITED(status)&&WEXITSTATUS(status)==expected);
}
static void test_same_ns(const char *launcher,const char *config,const char *mode){
    int null=open("/dev/null",O_RDONLY|O_CLOEXEC);MUST(null>=0);
    expect_launcher_reject(launcher,config,mode,null,2);MUST(close(null)==0);
    int tun=open("/dev/net/tun",O_RDWR|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);MUST(tun>=0);
    struct ifreq r={0};strcpy(r.ifr_name,"yv-local-reject");r.ifr_flags=IFF_TUN|IFF_NO_PI;
    MUST(ioctl(tun,TUNSETIFF,&r)==0);
    expect_launcher_reject(launcher,config,mode,tun,2);
    MUST(close(tun)==0);only_interfaces(false);
}
static void observe_children(pid_t launcher){
    char file[128];MUST(snprintf(file,sizeof file,"/proc/%ld/task/%ld/children",(long)launcher,(long)launcher)>0);
    FILE *f=fopen(file,"r");MUST(f);long ids[2];long extra;
    MUST(fscanf(f,"%ld %ld",ids,ids+1)==2&&fscanf(f,"%ld",&extra)==EOF&&fclose(f)==0);
    for(int i=0;i<2;i++){
        char exepath[128],exe[1024];MUST(snprintf(exepath,sizeof exepath,"/proc/%ld/exe",ids[i])>0);
        ssize_t n=readlink(exepath,exe,sizeof exe-1);MUST(n>0&&n<(ssize_t)sizeof exe-1);exe[n]=0;
        char *name=strrchr(exe,'/');MUST(name);name++;
        bool is_helper=!strcmp(name,"yavo-proxy-tun");
        MUST(is_helper||!strcmp(name,"yavo-proxy"));
        if(is_helper)observed_helper=(pid_t)ids[i];else observed_proxy=(pid_t)ids[i];
        MUST(snprintf(file,sizeof file,"/proc/%ld/fd",ids[i])>0);
        DIR *dir=opendir(file);MUST(dir);struct dirent *e;int found=0;
        while((e=readdir(dir))){
            if(e->d_name[0]=='.')continue;
            struct stat st;
            if(fstatat(dirfd(dir),e->d_name,&st,0)){
                MUST(errno==ENOENT);continue; /* a closed ordinary FD */
            }
            if(S_ISCHR(st.st_mode)&&major(st.st_rdev)==10&&minor(st.st_rdev)==200){
                found++;MUST(is_helper&&!strcmp(e->d_name,"3"));
            }
        }
        MUST(closedir(dir)==0&&found==(is_helper?1:0));
    }
    MUST(observed_proxy>0&&observed_helper>0);
}
static uint16_t start_product(const char *launcher,const char *mode,bool release){
    helper_pid=launch_child(launcher,policy_file,mode,owned_fd,&proxy_out);
    if(release){MUST(close(owned_fd)==0);owned_fd=-1;}
    char line[64]={0};size_t i=0;
    while(i+1<sizeof line){(void)wait_ready(proxy_out,POLLIN);MUST(read(proxy_out,line+i,1)==1);if(line[i++]=='\n')break;}
    unsigned port=0;int end=0;
    MUST(sscanf(line,"started=127.0.0.1:%u%n",&port,&end)==1&&port&&port<=65535&&line[end]=='\n'&&!line[end+1]);
    observe_children(helper_pid);return (uint16_t)port;
}
static void check_children_gone(void){
    MUST(kill(observed_proxy,0)<0&&errno==ESRCH&&kill(observed_helper,0)<0&&errno==ESRCH);
    char byte;MUST(read(proxy_out,&byte,1)==0&&close(proxy_out)==0);proxy_out=-1;
    observed_proxy=observed_helper=-1;
}
static void after_product(void){
    check_children_gone();MUST(unlink(policy_file)==0);policy_file[0]=0;
}
static void test_proxy_exit(const char *launcher,const char *mode){
    (void)start_product(launcher,mode,false); /* fixture retains a copy only for this negative */
    MUST(kill(observed_proxy,SIGTERM)==0);
    int64_t end=now_ms()+LIMIT_MS;int status=0;
    for(;;){
        pid_t p=waitpid(helper_pid,&status,WNOHANG);if(p<0&&errno==EINTR)continue;MUST(p>=0);
        if(p==helper_pid)break;
        MUST(now_ms()<end);struct timespec d={.tv_nsec=10000000};nanosleep(&d,NULL);
    }
    helper_pid=-1;MUST(WIFEXITED(status)&&WEXITSTATUS(status)==1);
    check_children_gone();
}
