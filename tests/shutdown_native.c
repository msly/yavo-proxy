/* Independent Linux mask/lifetime witness, no layout knowledge. */
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/resource.h>
#include <unistd.h>

int32_t yavo_native_proxy_shutdown_open(const uint8_t *,uint64_t,void **);
int32_t yavo_native_proxy_shutdown_apply(void *,const uint8_t *,uint64_t,uint8_t *,uint64_t,uint64_t *);
void yavo_native_proxy_shutdown_drop(void *);

static sigset_t mask(void) {
    sigset_t result;
    assert(!pthread_sigmask(SIG_SETMASK,NULL,&result));
    return result;
}
static int same(sigset_t a,sigset_t b) {
    for(int i=1;i<NSIG;++i)
        if(sigismember(&a,i)!=sigismember(&b,i))return 0;
    return 1;
}
static int blocked(sigset_t a) {
    return sigismember(&a,SIGINT)==1 && sigismember(&a,SIGTERM)==1;
}
static void defaults(void) {
    struct sigaction a;
    assert(!sigaction(SIGINT,NULL,&a)&&a.sa_handler==SIG_DFL);
    assert(!sigaction(SIGTERM,NULL,&a)&&a.sa_handler==SIG_DFL);
}
static uint64_t fds(void) {
    uint64_t bits=0;
    for(int fd=0;fd<64;++fd)if(fcntl(fd,F_GETFD)>=0)bits|=UINT64_C(1)<<fd;
    return bits;
}
static int wait_signal(void *owner) {
    uint8_t request[2]={0,100},out=255;
    uint64_t n=99;
    assert(!yavo_native_proxy_shutdown_apply(owner,request,2,&out,1,&n)&&n==1);
    return out;
}
static void close_signal(void *owner) {
    uint8_t request=1;
    uint64_t n=99;
    assert(!yavo_native_proxy_shutdown_apply(owner,&request,1,NULL,0,&n)&&!n);
}
static void *worker(void *arg) {
    assert(blocked(mask()));
    uint8_t request[2]={0,0},out=255;
    uint64_t n=99;
    assert(yavo_native_proxy_shutdown_apply(arg,request,2,&out,1,&n)!=0);
    return NULL;
}

int main(void) {
    sigset_t before=mask();
    uint64_t initial=fds();
    defaults();
    for(int i=0;i<32;++i) {
        void *owner=NULL;
        assert(!yavo_native_proxy_shutdown_open(NULL,0,&owner)&&owner);
        assert(blocked(mask()));defaults();
        uint64_t opened=fds()&~initial;
        assert(opened && !(opened&(opened-1)));
        int fd=__builtin_ctzll(opened);
        assert((fcntl(fd,F_GETFD)&FD_CLOEXEC)!=0);
        assert((fcntl(fd,F_GETFL)&O_NONBLOCK)!=0);
        // Before any worker exists. The pending signal is consumed, not
        // delivered through a newly installed global signal handler.
        assert(!kill(getpid(),SIGINT)&&wait_signal(owner)==1);
        pthread_t child;
        assert(!pthread_create(&child,NULL,worker,owner));
        assert(!kill(getpid(),SIGTERM)&&wait_signal(owner)==2);
        assert(!pthread_join(child,NULL));
        assert(wait_signal(owner)==0);
        // Two standard pending signals are deliberately consumed in finish.
        assert(!kill(getpid(),SIGINT)&&!kill(getpid(),SIGTERM));
        close_signal(owner);close_signal(owner);
        assert(same(mask(),before)&&fds()==initial);defaults();
        yavo_native_proxy_shutdown_drop(owner);
        assert(same(mask(),before)&&fds()==initial);
    }
    // Reject inherited blocked signal; drop must not alter caller's mask.
    sigset_t add;assert(!sigemptyset(&add)&&!sigaddset(&add,SIGTERM));
    assert(!pthread_sigmask(SIG_BLOCK,&add,NULL));sigset_t already=mask();
    void *owner=NULL;
    assert(yavo_native_proxy_shutdown_open(NULL,0,&owner)!=0);
    yavo_native_proxy_shutdown_drop(owner);
    assert(same(mask(),already)&&fds()==initial);
    assert(!pthread_sigmask(SIG_SETMASK,&before,NULL));
    // Reject non-default disposition without replacing it.
    struct sigaction old,ignored={0},current;
    ignored.sa_handler=SIG_IGN;assert(!sigemptyset(&ignored.sa_mask));
    assert(!sigaction(SIGTERM,&ignored,&old));
    owner=NULL;assert(yavo_native_proxy_shutdown_open(NULL,0,&owner)!=0);
    yavo_native_proxy_shutdown_drop(owner);
    assert(!sigaction(SIGTERM,NULL,&current)&&current.sa_handler==SIG_IGN);
    assert(!sigaction(SIGTERM,&old,NULL));defaults();
    // Real descriptor exhaustion after SIG_BLOCK must restore on partial Drop.
    struct rlimit oldlim,low;
    assert(!getrlimit(RLIMIT_NOFILE,&oldlim));low=oldlim;low.rlim_cur=3;
    assert(!setrlimit(RLIMIT_NOFILE,&low));
    owner=NULL;assert(yavo_native_proxy_shutdown_open(NULL,0,&owner)!=0);
    yavo_native_proxy_shutdown_drop(owner);
    assert(same(mask(),before));
    assert(!setrlimit(RLIMIT_NOFILE,&oldlim));assert(fds()==initial);
    owner=NULL;assert(!yavo_native_proxy_shutdown_open(NULL,0,&owner));
    yavo_native_proxy_shutdown_drop(owner);
    assert(same(mask(),before)&&fds()==initial);defaults();
    puts("{\"status\":\"passed\",\"cycles\":32,\"mask_unchanged_after_drop\":true,\"dispositions_unchanged\":true,\"worker_inherits_mask\":true,\"wrong_thread_rejected\":true,\"partial_emfile_restored\":true}");
}
