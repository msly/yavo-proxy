#define TUN_DATA_WITNESS_ENTRY old_tcp_witness_entry
#include "tun_tcp_witness.c"
#undef TUN_DATA_WITNESS_ENTRY
#include "tun_launcher_checks.h"

static void write_policy(uint16_t port4,uint16_t port6){
    strcpy(policy_file,"tun-launch-policy-XXXXXX");int fd=mkstemp(policy_file);MUST(fd>=0);FILE *f=fdopen(fd,"w");MUST(f);
    MUST(fprintf(f,"{\"version\":2,\"protocol\":\"socks5\",\"listenPort\":0,\"ipv6\":true,"
        "\"timeoutMs\":10000,\"udpAssociate\":false,\"targets\":[\"" V4_OK ":%u\",\"[" V6_OK "]:%u\"],"
        "\"routes\":{\"" V4_OK ":%u\":\"direct\",\"[" V6_OK "]:%u\":\"direct\"}}",
        port4,port6,port4,port6)>0&&fclose(f)==0);
}
int main(int argc,char **argv){
    MUST(argc==5);
    char outer[64],user[64],parent[64];ns_link("net",getpid(),outer);ns_link("user",getpid(),user);ns_link("net",getppid(),parent);
    MUST(strcmp(outer,argv[1])&&strcmp(user,argv[2])&&!strcmp(outer,parent)&&geteuid()==0);
    only_interfaces(false);MUST(atexit(product_cleanup)==0);outer_addresses();only_interfaces(false);
    struct rlimit limit={.rlim_cur=32,.rlim_max=32};MUST(setrlimit(RLIMIT_NOFILE,&limit)==0);
    uint16_t p4=0,p6=0;int a=listen_at(AF_INET,V4_OK,&p4,SOCK_STREAM),b=listen_at(AF_INET6,V6_OK,&p6,SOCK_STREAM);
    uint16_t d4=p4,d6=p6,udp_port=p4;
    int denied4=listen_at(AF_INET,V4_NO,&d4,SOCK_STREAM),denied6=listen_at(AF_INET6,V6_NO,&d6,SOCK_STREAM);
    int udp=listen_at(AF_INET,V4_OK,&udp_port,SOCK_DGRAM);MUST(d4==p4&&d6==p6&&udp_port==p4);
    write_policy(p4,p6);test_same_ns(argv[3],policy_file,"--tcp-only");
    int pair[2];MUST(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)==0);owned_child=fork();MUST(owned_child>=0);
    if(owned_child==0){MUST(close(pair[0])==0);close(a);close(b);close(denied4);close(denied6);close(udp);client_run(pair[1],outer,p4,p6);}
    MUST(close(pair[1])==0);Transfer info={0};owned_fd=receive_fd(pair[0],&info);check_tun(owned_fd);
    char observed[64];ns_link("net",owned_child,observed);MUST(memchr(info.net,0,sizeof info.net)&&!strcmp(info.net,observed)&&strcmp(outer,observed));only_interfaces(false);
    expect_launcher_reject(argv[3],policy_file,"--udp",owned_fd,1);
    test_proxy_exit(argv[3],"--tcp-only");
    (void)start_product(argv[3],"--tcp-only",true);
    tell(pair[0],'G');origin_exchange(a,4);hear(pair[0],'4');
    tell(pair[0],'6');origin_exchange(b,6);hear(pair[0],'6');
    tell(pair[0],'N');hear(pair[0],'N');expect_idle(denied4,120);
    tell(pair[0],'M');hear(pair[0],'M');expect_idle(denied6,120);
    tell(pair[0],'U');hear(pair[0],'U');expect_idle(udp,120);
    MUST(kill(helper_pid,SIGINT)==0);int status=0;pid_t result;
    do{result=waitpid(helper_pid,&status,0);}while(result<0&&errno==EINTR);
    MUST(result==helper_pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);helper_pid=-1;
    after_product();tell(pair[0],'D');hear(pair[0],'C');
    MUST(close(pair[0])==0);wait_exit(owned_child);
    MUST(close(a)==0&&close(b)==0&&close(denied4)==0&&close(denied6)==0&&close(udp)==0);
    ns_link("net",getpid(),observed);MUST(!strcmp(outer,observed));only_interfaces(false);
    puts("{\"status\":\"passed\",\"checks\":13,\"actual_launcher\":true,\"real_ipv4_ipv6_tcp\":true,\"payload_bytes_each_direction_each_family\":32768,\"byte_exact_and_fin\":true,\"unauthorized_no_dial\":true,\"udp_disabled_no_dial\":true,\"non_tun_and_same_namespace_rejected\":true,\"wrong_policy_rejected\":true,\"only_helper_holds_tun\":true,\"unexpected_proxy_exit_reaped_helper\":true,\"int_reaped_both\":true,\"last_tun_close\":true}");return 0;
}
