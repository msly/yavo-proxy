#define TUN_DATA_WITNESS_ENTRY old_udp_witness_entry
#include "tun_udp_external_witness.c"
#undef TUN_DATA_WITNESS_ENTRY
#include "tun_launcher_checks.h"

static void write_policy(uint16_t p){
    strcpy(policy_file,"tun-launch-policy-XXXXXX");int fd=mkstemp(policy_file);MUST(fd>=0);FILE *f=fdopen(fd,"w");MUST(f);
    char target[80];int n=snprintf(target,sizeof target,af==AF_INET?"%s:%u":"[%s]:%u",ok,p);MUST(n>0&&n<(int)sizeof target);
    MUST(fprintf(f,"{\"version\":2,\"protocol\":\"socks5\",\"listenPort\":0,\"ipv6\":true,\"timeoutMs\":10000,"
                   "\"targets\":[\"%s\"],\"routes\":{\"%s\":\"direct\"},\"udpAssociate\":true,"
                   "\"udpExternal\":{\"sourceIp\":\"%s\",\"targets\":[\"%s\"]}}",target,target,egress,target)>0&&fclose(f)==0);
}
int main(int argc,char **argv){
    MUST(argc==6&&(!strcmp(argv[5],"4")||!strcmp(argv[5],"6")));af=!strcmp(argv[5],"4")?AF_INET:AF_INET6;
    ok=af==AF_INET?TARGET4:TARGET6;denied=af==AF_INET?DENIED4:DENIED6;egress=af==AF_INET?EGRESS4:EGRESS6;missing=af==AF_INET?MISSING4:MISSING6;source=af==AF_INET?SRC:SOURCE6;
    char outer[64],user[64],parent[64];ns_link("net",getpid(),outer);ns_link("user",getpid(),user);ns_link("net",getppid(),parent);
    MUST(strcmp(outer,argv[1])&&strcmp(user,argv[2])&&!strcmp(outer,parent)&&geteuid()==0);
    only_interfaces(false);MUST(atexit(product_cleanup)==0);configure_outer();only_interfaces(false);
    struct rlimit limit={.rlim_cur=32,.rlim_max=32};MUST(setrlimit(RLIMIT_NOFILE,&limit)==0);
    int origin=udp_bound(af,ok,0);uint16_t target=port_of(local(origin));MUST(target>0);
    int forbidden=udp_bound(af,denied,target);
    /* Independent ordinary-policy rejection and resource checks are the
     * original witness, run unchanged before the product launcher. */
    bad_bind(argv[4],target,origin);
    uint16_t socks=start_proxy(argv[4],target,egress);
    verify_release(direct_boundary(socks,target,origin,forbidden));close_proxy();
    write_policy(target);test_same_ns(argv[3],policy_file,"--udp");
    int pair[2];MUST(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)==0);owned_child=fork();MUST(owned_child>=0);
    if(owned_child==0){child_process=true;MUST(close(pair[0])==0);close(origin);close(forbidden);child_run_udp(pair[1],outer,target);}
    MUST(close(pair[1])==0);Transfer info={0};owned_fd=receive_fd(pair[0],&info);check_tun(owned_fd);
    char observed[64];ns_link("net",owned_child,observed);MUST(memchr(info.net,0,sizeof info.net)&&!strcmp(observed,info.net)&&strcmp(outer,observed));only_interfaces(false);
    expect_launcher_reject(argv[3],policy_file,"--tcp-only",owned_fd,1);
    expect_launcher_reject(argv[3],"nonexistent-launch-policy.json","--udp",owned_fd,1);
    test_proxy_exit(argv[3],"--udp");
    (void)start_product(argv[3],"--udp",true);tell(pair[0],'G');
    Addr peer=rx(origin,data,sizeof data);MUST(same_address(peer,addr(af,egress,0))&&port_of(peer)>0);tx(origin,peer,data,sizeof data);
    Addr empty=rx(origin,data,0);MUST(same_address(peer,empty)&&port_of(peer)==port_of(empty));tx(origin,empty,data,0);
    hear(pair[0],'P');hear(pair[0],'N');idle(forbidden,120);idle(origin,120);
    stop_process(&helper_pid,true);after_product();tell(pair[0],'D');hear(pair[0],'C');
    MUST(close(pair[0])==0);wait_exit(owned_child);verify_release(peer);
    MUST(close(origin)==0&&close(forbidden)==0);ns_link("net",getpid(),observed);MUST(!strcmp(outer,observed));only_interfaces(false);
    printf("{\"status\":\"passed\",\"checks\":15,\"family\":%s,\"actual_launcher\":true,\"real_tun_udp\":true,\"binary_and_empty\":true,\"exact_source_and_denial\":true,\"old_direct_boundary\":true,\"non_tun_and_same_namespace_rejected\":true,\"wrong_policy_and_missing_config_rejected\":true,\"only_helper_holds_tun\":true,\"unexpected_proxy_exit_reaped_helper\":true,\"term_reaped_both\":true,\"last_tun_close\":true}\n",argv[5]);return 0;
}
