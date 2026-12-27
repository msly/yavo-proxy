#!/usr/bin/env perl
# Actual installed-package document-address witness. Use the already
# reviewed run_portable_tls_native.sh wrapper. This process may only act
# inside a fresh owned user+net namespace, never on the host network.
use strict;
use warnings;
use IO::Socket::IP;
use IO::Select;
use POSIX qw(WNOHANG);
use Socket qw(AF_INET AF_INET6 SOCK_STREAM SHUT_WR inet_pton);
use JSON::PP;
use Digest::SHA qw(sha256_hex);
use MIME::Base64 qw(encode_base64);
use Time::HiRes qw(time sleep);
use Cwd qw(abs_path);
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
my ($host_net,$host_user,$ordinary,$tls,$policy_mode)=@ARGV;
die "arguments\n" unless (@ARGV==4 || (@ARGV==5 && ($policy_mode eq '--target-policy'||$policy_mode eq '--http-outbound'||$policy_mode eq '--resolver-endpoint'||$policy_mode eq '--bootstrap-hostname'))) && $ordinary=~m{^/} && $tls=~m{^/}
    && -f $ordinary && -x $ordinary && !-l $ordinary && -f $tls && -x $tls && !-l $tls;
my $here=readlink('/proc/self/ns/net');my $user=readlink('/proc/self/ns/user');
my $parent=readlink('/proc/'.getppid().'/ns/net');
die "refuse outer namespace\n" unless defined($here)&&defined($user)&&defined($parent)
    && $here ne $host_net && $user ne $host_user && $here eq $parent && $>==0;
%ENV=(PATH=>"/usr/sbin:/usr/bin:/sbin:/bin",LANG=>"C.UTF-8",HOME=>abs_path("."));
umask 0077;
my %children;
END {for my $pid(keys %children){kill 'KILL',$pid;waitpid($pid,0)}}
sub must{die "$_[1]\n" unless $_[0]}
sub capture{my(@a)=@_;open my $f,'-|',@a or die $!;local $/;my $r=<$f>;close $f or die "tool failed";return $r//''}
sub cmd{my(@a)=@_;my $pid=fork();must(defined $pid,"fork");if(!$pid){open STDOUT,'>>','tools.log' or POSIX::_exit(126);open STDERR,'>&',\*STDOUT or POSIX::_exit(126);exec {$a[0]} @a or POSIX::_exit(127)}waitpid($pid,0);must($?==0,"tool failed")}
my $links=decode_json(capture('/usr/sbin/ip','-j','link','show'));
must(@$links==1 && $links->[0]{ifname} eq 'lo',"not a new private empty namespace");
for my $f ('-4','-6'){must(!@{decode_json(capture('/usr/sbin/ip',$f,'-j','route','show','table','main'))},"initial route not empty")}
cmd('/usr/sbin/ip','link','set','dev','lo','up');
my @doc=('192.0.2.10','198.51.100.20','2001:db8:1::10','2001:db8:2::20');
for my $ip(@doc){my $six=index($ip,':')>=0;cmd('/usr/sbin/ip',$six?'-6':'-4','addr','add',$ip.($six?'/128':'/32'),'dev','lo',($six?'nodad':()))}
my $addr=decode_json(capture('/usr/sbin/ip','-j','addr','show'));
must(@$addr==1 && $addr->[0]{ifname} eq 'lo',"address namespace changed");
my %local=map {$_->{local}=>1} @{$addr->[0]{addr_info}};
for(@doc){must($local{$_},"fixture address absent")}
my %expected=map {$_=>1} ("127.0.0.1","::1",@doc);
for(keys %local){must($expected{$_},"unexpected address in private namespace")}
for my $f ('-4','-6'){must(!@{decode_json(capture('/usr/sbin/ip',$f,'-j','route','show','default'))},"unexpected default route")}
my $ssl='/usr/bin/openssl';
for my $ca('good','wrong'){
    cmd($ssl,'req','-x509','-newkey','rsa:2048','-nodes','-sha256','-days','1','-subj',"/CN=P34 private fixture $ca",
       '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',"$ca.key",'-out',"$ca.pem");
}
cmd($ssl,'req','-new','-newkey','rsa:2048','-nodes','-sha256','-subj','/CN=remote.p34.test','-keyout','server.key','-out','server.csr');
open my $ext,'>','ext' or die $!;print $ext "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:remote.p34.test\n";close $ext or die $!;
cmd($ssl,'x509','-req','-in','server.csr','-CA','good.pem','-CAkey','good.key','-CAcreateserial','-days','1','-sha256','-extfile','ext','-out','server.pem');
sub cloexec{my($f)=@_;my $flags=fcntl($f,F_GETFD,0);must(defined $flags&&defined fcntl($f,F_SETFD,$flags|FD_CLOEXEC),"cloexec")}
sub process{
    my($log,@a)=@_;pipe(my $i_r,my $i_w) or die $!;pipe(my $o_r,my $o_w) or die $!;
    cloexec($_) for($i_r,$i_w,$o_r,$o_w);
    my $pid=fork();must(defined $pid,"fork fixture");
    if(!$pid){close $i_w;close $o_r;open STDIN,'<&',$i_r or POSIX::_exit(126);open STDOUT,'>&',$o_w or POSIX::_exit(126);open STDERR,'>',$log or POSIX::_exit(126);close $i_r;close $o_w;exec {$a[0]} @a or POSIX::_exit(127)}
    close $i_r;close $o_w;binmode $i_w;binmode $o_r;$children{$pid}=1;return {pid=>$pid,in=>$i_w,out=>$o_r,log=>$log};
}
sub finish{my($p,$signal)=@_;kill $signal,$p->{pid} if $signal;my $end=time+6;while(time<$end){my $got=waitpid($p->{pid},WNOHANG);if($got==$p->{pid}){delete $children{$got};return $?}must($got==0,"waitpid");sleep .02}die "owned child did not terminate"}
sub ready{my($f,$dir)=@_;my $sel=IO::Select->new($f);must(($dir eq 'w'?(scalar $sel->can_write(6)):(scalar $sel->can_read(6))),"I/O timeout")}
sub exact{my($f,$n)=@_;my $r='';while(length($r)<$n){ready($f,'r');my $got=sysread($f,my $b,$n-length($r));must(defined($got)&&$got>0,"early EOF");$r.=$b}return $r}
sub tx{my($f,$d)=@_;while(length $d){ready($f,'w');my $n=syswrite($f,$d);must(defined($n)&&$n>0,"write");substr($d,0,$n,'')}}
sub line{my($f)=@_;my $r='';while(index($r,"\n")<0){$r.=exact($f,1);must(length($r)<256,"line too long")}return $r}
sub head{my($f)=@_;my $r='';while($r!~/\r\n\r\n$/){$r.=exact($f,1);must(length($r)<2048,"head too long")}return $r}
sub listener{my($ip)=@_;my $s=IO::Socket::IP->new(LocalHost=>$ip,LocalPort=>0,Listen=>5,Proto=>'tcp',GetAddrInfoFlags=>Socket::AI_NUMERICHOST()) or die "listen: $!";cloexec($s);return $s}
sub connect_at{my($ip,$port)=@_;my $s=IO::Socket::IP->new(PeerHost=>$ip,PeerPort=>$port,Type=>SOCK_STREAM,Timeout=>5,GetAddrInfoFlags=>Socket::AI_NUMERICHOST()) or die "connect: $!";cloexec($s);return $s}
sub authority{my($ip,$port)=@_;return index($ip,':')>=0?"[$ip]:$port":"$ip:$port"}
sub packet{my($status,$ip,$port)=@_;my $six=index($ip,':')>=0;return pack('CCCC',5,$status,0,$six?4:1).inet_pton($six?AF_INET6:AF_INET,$ip).pack('n',$port)}
sub wait_listen{
    my($ip,$port)=@_;my $want=authority($ip,$port);my $end=time+6;
    while(time<$end){my $s=capture('/usr/bin/ss','-H','-ltn');for my $row(split /\n/,$s){my @x=split /\s+/,$row;return if @x>=5&&$x[0] eq 'LISTEN'&&$x[3] eq $want}sleep .02}
    die "owned TLS listener not ready on configured documentation address";
}
sub slurp{my($path)=@_;open my $f,'<:raw',$path or die $!;local $/;my $b=<$f>;close $f;return $b//''}
sub fdcount{my($pid)=@_;opendir my $dir,"/proc/$pid/fd" or die $!;my @fds=grep{/^[0-9]+$/}readdir($dir);closedir $dir;return scalar @fds}
sub returned{my($pid,$before)=@_;my $end=time+4;while(time<$end){my $n=fdcount($pid);return $n if $n==$before;sleep .02}die "owned proxy FD count did not recover"}
my $name='p34-fixture-user';my $secret='p34-fixture-secret';
my $auth_packet=pack('CC',1,length $name).$name.pack('C',length $secret).$secret;
my @results;
sub scenario{
    my($label,$version,$hop_ip,$target_ip,$action,$policy_kind,$http_mode,$resolver_ip,$bootstrap_ip)=@_;
    my $origin=listener($target_ip);
    my $target_port=$origin->sockport;my $target=authority($target_ip,$target_port);
    my $hop=listener($hop_ip);my $hop_port=$hop->sockport;
    my($serv,$wire_in,$wire_out);
    if($version){
       close $hop;
       $serv=process("$label-server.stderr",$ssl,'s_server','-accept',authority($hop_ip,$hop_port),'-cert','server.pem','-key','server.key',"-tls1_$version",'-quiet','-no_ign_eof','-state','-naccept','1');
       wait_listen($hop_ip,$hop_port);
       $wire_in=$serv->{in};$wire_out=$serv->{out};
    }
    my $entry={name=>'chosen',ip=>$hop_ip,port=>0+$hop_port,remote=>JSON::PP::true,username=>$name,password=>$secret};
    if($version){$entry->{tlsName}=($action eq 'wrong-name'?'wrong.p34.test':'remote.p34.test');$entry->{tlsCa}=($action eq 'wrong-ca'?'wrong.pem':'good.pem')}
    my $config={version=>2,protocol=>'http',listenPort=>0,timeoutMs=>6000,ipv6=>JSON::PP::true,
       targets=>[$target],routes=>{$target=>'chosen'},socks5Upstreams=>[$entry]};
    if($http_mode){$entry->{type}='http';$config->{outbounds}=delete $config->{socks5Upstreams}}
    my ($resolver,$dns_decoy);my $front_target=$target;
    if(defined $policy_kind){
        delete $config->{targets};delete $config->{routes};
        my $cidr=$target_ip.(index($target_ip,':')>=0?'/128':'/32');
        my $rule={ports=>[0+$target_port],outbound=>'chosen'};
        if($policy_kind eq 'numeric'){$rule->{cidr}=$cidr}
        else{
            $rule->{domainSuffix}='apps.p35.test';$rule->{answerCidrs}=[$cidr];
            for(1..8){$resolver=listener($resolver_ip//'127.0.0.1');last if $resolver->sockport!=$hop_port && (!defined($resolver_ip)||$resolver->sockport!=$target_port);close $resolver;undef $resolver}
            must(defined($resolver),"distinct private resolver port");
            $config->{dnsResolver}={ip=>($resolver_ip//'127.0.0.1'),port=>0+$resolver->sockport,timeoutMs=>1000};
            if(defined $resolver_ip){
                $config->{dnsResolver}{remote}=JSON::PP::true;
                $dns_decoy=IO::Socket::IP->new(LocalHost=>'127.0.0.1',LocalPort=>$resolver->sockport,Listen=>8,Type=>SOCK_STREAM);
                must($dns_decoy,"same-port local DNS fallback sentinel");cloexec($dns_decoy);
            }
            $front_target="www.apps.p35.test:$target_port";
        }
        $config->{targetPolicy}=[$rule];
    }
    my $boot_dns;
    if(defined $bootstrap_ip){
        for(1..8){
            $boot_dns=listener($bootstrap_ip);
            last if $boot_dns->sockport!=$hop_port && $boot_dns->sockport!=$target_port &&
                (!defined($resolver)||$boot_dns->sockport!=$resolver->sockport);
            close $boot_dns;undef $boot_dns;
        }
        must(defined($boot_dns),"distinct bootstrap resolver endpoint");
        if(!$http_mode){$entry->{type}='socks5';$config->{outbounds}=delete $config->{socks5Upstreams}}
        delete $entry->{ip};$entry->{hostname}='upstream.p38.test';
        $entry->{answerCidrs}=[$hop_ip.(index($hop_ip,':')>=0?'/128':'/32')];
        $config->{bootstrapResolver}={ip=>$bootstrap_ip,remote=>JSON::PP::true,port=>0+$boot_dns->sockport,timeoutMs=>1800};
    }
    open my $policy,'>',"$label.json" or die $!;print $policy encode_json($config);close $policy or die $!;
    my $binary=$version?$tls:$ordinary;
    my $pre=process("$label-pre.stderr",$binary,'--check-config',"$label.json");
    close $pre->{in};must(line($pre->{out}) eq "config=ok\n","offline preflight");must(finish($pre,undef)==0&&!length(slurp($pre->{log})),"offline preflight exit");close $pre->{out};
    if(defined $boot_dns){must(!IO::Select->new($boot_dns)->can_read(.15),"offline config contacted bootstrap")}
    my $proxy=process("$label-proxy.stderr",'/usr/bin/prlimit','--nofile=24:24','--',$binary,'--config',"$label.json");
    close $proxy->{in};
    if(defined $boot_dns){
        ready($boot_dns,'r');my $b=$boot_dns->accept;must($b,"actual bootstrap accept");cloexec($b);
        must($b->sockhost eq $bootstrap_ip && $b->sockport==$boot_dns->sockport,"actual bootstrap identity");
        my $length=unpack('n',exact($b,2));my $q=exact($b,$length);
        my $six=index($hop_ip,':')>=0;my $kind=$six?28:1;
        my $name=pack('C',8).'upstream'.pack('C',3).'p38'.pack('C',4).'test'."\0";
        must(substr($q,2,10) eq pack('n5',256,1,0,0,0)&&substr($q,12) eq $name.pack('nn',$kind,1),"actual startup query, not target DNS");
        my $alias=pack('C',4).'edge'.pack('C',3).'p38'.pack('C',4).'test'."\0";
        my $rdata=inet_pton($six?AF_INET6:AF_INET,$action eq 'wrong-bootstrap'?$target_ip:$hop_ip);
        my $rr1=pack('n',0xc00c).pack('nnNn',5,1,30,length $alias).$alias;
        my $rr2=pack('n',0xc000+length($q)+12).pack('nnNn',$kind,1,30,length $rdata).$rdata;
        my $response=substr($q,0,2).pack('n5',0x8180,1,2,0,0).substr($q,12).$rr1.$rr2;
        tx($b,pack('n',length($response)).$response);ready($b,'r');my $n=sysread($b,my $x,1);
        must(defined($n)&&$n==0,"bootstrap closed before publishing");close $b;
        if($action eq 'wrong-bootstrap'){
            ready($proxy->{out},'r');my $n=sysread($proxy->{out},my $x,1);must(defined($n)&&$n==0,"bad bootstrap published listener");
            must(finish($proxy,undef)==256&&slurp($proxy->{log}) eq "upstream bootstrap failed\n","bad bootstrap exit");
            must(!IO::Select->new($origin,$hop,$boot_dns)->can_read(.15),"bad bootstrap dial or fallback");
            close $proxy->{out};close $origin;close $hop;close $boot_dns;
            push @results,{label=>$label,bootstrap=>$bootstrap_ip,actual_bootstrap_identity=>JSON::PP::true,zero_listener=>JSON::PP::true,zero_target=>JSON::PP::true,no_fallback=>JSON::PP::true};
            return;
        }
        must(!IO::Select->new($hop,$origin)->can_read(.1),"bootstrap reached actual hop/target before application") if !$version;
    }
    my $r=line($proxy->{out});must($r=~/^listen=127\.0\.0\.1:([1-9][0-9]*)\n$/,"readiness");

    my $front_port=$1;my $fds=fdcount($proxy->{pid});
    my $front=connect_at('127.0.0.1',$front_port);
    tx($front,"CONNECT $front_target HTTP/1.1\r\nHost: $front_target\r\n\r\n");
    if(defined $resolver){
        ready($resolver,'r');my $dns=$resolver->accept;must($dns,"actual DNS accept");cloexec($dns);
        if(defined $resolver_ip){must($dns->sockhost eq $resolver_ip && $dns->sockport==$resolver->sockport,"actual explicit remote resolver identity")}
        my $length=unpack('n',exact($dns,2));must($length>=18&&$length<=271,"bounded DNS request");
        my $q=exact($dns,$length);my $six=index($target_ip,':')>=0;my $kind=$six?28:1;
        my $qname=pack('C',3).'www'.pack('C',4).'apps'.pack('C',3).'p35'.pack('C',4).'test'."\0";
        must(substr($q,2,10) eq pack('n5',256,1,0,0,0)&&substr($q,12) eq $qname.pack('nn',$kind,1),"exact authorized qname/type");
        my $alias=pack('C',9).'canonical'.pack('C',3).'p35'.pack('C',4).'test'."\0";
        my $rr1=pack('n',0xc00c).pack('nnNn',5,1,30,length $alias).$alias;
        my $rdata=inet_pton($six?AF_INET6:AF_INET,$action eq 'wrong-answer'?$hop_ip:$target_ip);
        my $rr2=pack('n',0xc000+length($q)+12).pack('nnNn',$kind,1,30,length $rdata).$rdata;
        my $r=substr($q,0,2).pack('n5',0x8180,1,2,0,0).substr($q,12).$rr1.$rr2;
        tx($dns,pack('n',length($r)).$r);ready($dns,'r');my $n=sysread($dns,my $x,1);
        must(defined($n)&&$n==0,"DNS closed before dialing");close $dns;close $resolver;
        if(defined $dns_decoy){must(!IO::Select->new($dns_decoy)->can_read(.15),"unexpected implicit local DNS fallback");close $dns_decoy}
        if($action eq 'wrong-answer'){
            must(!$version && head($front)=~/^HTTP\/1\.1 502 /,"outside answer CIDR refused");
            close $front;must(!IO::Select->new($hop,$origin)->can_read(.15),"denied answer reached hop/origin");
            my $after=returned($proxy->{pid},$fds);must(finish($proxy,'TERM')==15,"owned proxy termination");
            must(!length(slurp($proxy->{log})),"proxy diagnostics");close $proxy->{out};close $hop;close $origin;
            push @results,{label=>$label,target=>$target_ip,policy=>$policy_kind,zero_target=>JSON::PP::true,no_fallback=>JSON::PP::true,fd_after=>$after,fd_expected=>$fds,
                (defined($resolver_ip)?(resolver=>$resolver_ip,actual_resolver_identity=>JSON::PP::true,no_default_resolver=>JSON::PP::true):())};
            return;
        }
    }
    if(!$version){ready($hop,'r');my $wire=$hop->accept;must($wire,"actual remote upstream accept");cloexec($wire);$wire_in=$wire_out=$wire}
    my $res={label=>$label,upstream=>$hop_ip,target=>$target_ip,transport=>$version?"TLS1.$version":"clear",no_fallback=>JSON::PP::true};
    if(defined $policy_kind){$res->{policy}=$policy_kind}
    if(defined $resolver_ip){$res->{resolver}=$resolver_ip;$res->{actual_resolver_identity}=JSON::PP::true;$res->{no_default_resolver}=JSON::PP::true}
    if(defined $bootstrap_ip){$res->{bootstrap}=$bootstrap_ip;$res->{actual_bootstrap_identity}=JSON::PP::true;$res->{bootstrap_before_listener}=JSON::PP::true}
    if($action eq 'wrong-ca'||$action eq 'wrong-name'){
        must(head($front)=~/^HTTP\/1\.1 502 /,"TLS trust refusal");
        close $front;close $wire_in;my $st=finish($serv,undef);
        my $bytes='';while(1){my $n=sysread($wire_out,my $b,1024);must(defined($n),"server stdout");last unless $n;$bytes.=$b;must(length($bytes)<=1024,"unexpected decrypted application data")}
        must($bytes eq ''&&!IO::Select->new($origin)->can_read(.15),"rejected TLS reached SOCKS or origin");
        my $state=slurp($serv->{log});
        must($state=~/read client hello/i && $state=~/write certificate/i,"no actual TLS certificate exchange observed");
        $res->{actual_tls_certificate_exchange}=JSON::PP::true;
        if($http_mode){$res->{zero_decrypted_http}=JSON::PP::true}else{$res->{zero_decrypted_socks}=JSON::PP::true}
        $res->{server_wait_status}=$st;
    }else{
        if($http_mode){
            my $expected="CONNECT $target HTTP/1.1\r\nHost: $target\r\nProxy-Authorization: Basic ".encode_base64("$name:$secret",'')."\r\n\r\n";
            must(head($wire_out) eq $expected,"actual numeric HTTP CONNECT and synthetic Basic");
            $res->{numeric_http_connect}=JSON::PP::true;
        }else{
            must(exact($wire_out,3) eq "\x05\x01\x02","RFC1929 only greeting");
            tx($wire_in,"\x05\x02");must(exact($wire_out,length $auth_packet) eq $auth_packet,"actual synthetic credentials differ");
        }
        if($action eq 'wrong-password'){
            tx($wire_in,$http_mode?"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=fixture\r\n\r\n":"\x01\x01");must(head($front)=~/^HTTP\/1\.1 502 /,"auth refusal");
            close $front;
            if($version){close $wire_in;finish($serv,undef)}
            ready($wire_out,'r');my $n=sysread($wire_out,my $b,64);must(defined($n)&&$n==0,"failed credentials followed by CONNECT");
            must(!IO::Select->new($origin)->can_read(.15),"failed credentials reached origin");
            $res->{zero_target}=JSON::PP::true;
        }else{
            if(!$http_mode){
                tx($wire_in,"\x01\x00");my $expected=packet(1,$target_ip,$target_port);
                must(exact($wire_out,length $expected) eq $expected,"actual authorized numeric target");
            }
            my $direct=connect_at($target_ip,$target_port);ready($origin,'r');my $backend=$origin->accept;must($backend,"origin accept");
            cloexec($backend);tx($wire_in,$http_mode?"HTTP/1.1 200 Connection Established\r\n\r\n":packet(0,$direct->sockhost,$direct->sockport));
            must(head($front)=~/^HTTP\/1\.1 200 /,"successful CONNECT");
            my $request="GET /p34-installed HTTP/1.1\r\nHost: $target\r\nConnection: close\r\n\r\n";
            my $body="p34 actual origin\0\xff";my $response="HTTP/1.1 200 OK\r\nContent-Length: ".length($body)."\r\nConnection: close\r\n\r\n".$body;
            tx($front,$request);my $decrypted=exact($wire_out,length $request);must($decrypted eq $request,"application request wire");tx($direct,$decrypted);
            must(exact($backend,length $request) eq $request,"actual origin request");tx($backend,$response);
            my $from=exact($direct,length $response);must($from eq $response,"actual origin reply");tx($wire_in,$from);
            must(exact($front,length $response) eq $response,"installed actual application response");
            close $direct;close $backend;shutdown($front,SHUT_WR);close $front;
            if($version){close $wire_in;must(finish($serv,undef)==0,"TLS successful peer exit");must(slurp($serv->{log})=~/close notify/i,"missing TLS close_notify");$res->{close_notify}=JSON::PP::true}
            else{close $wire_in}
            $res->{application_sha256}=sha256_hex($body);$res->{request_bytes}=length($request);$res->{response_bytes}=length($response);
        }
    }
    # Never treat the exact process as reusable if it has leaked session FDs.
    my $after=returned($proxy->{pid},$fds);
    must(finish($proxy,'TERM')==15,"owned proxy termination");
    my $stderr=slurp($proxy->{log});must(!length($stderr) && index($stderr,$name)<0 && index($stderr,$secret)<0,"proxy leaked diagnostics or credentials");
    if(defined $boot_dns){must(!IO::Select->new($boot_dns)->can_read(.15),"repeated implicit bootstrap");close $boot_dns}
    close $proxy->{out};close $wire_out if $version;close $hop if !$version;close $origin;
    $res->{fd_after}=$after;$res->{fd_expected}=$fds;push @results,$res;
}
if(defined($policy_mode)&&$policy_mode eq '--bootstrap-hostname'){
    scenario("bootstrap-v4",0,$doc[0],$doc[1],"success","dns",0,undef,$doc[2]);
    scenario("bootstrap-v6",0,$doc[2],$doc[3],"success","dns",1,undef,$doc[0]);
    scenario("bootstrap-tls12",2,$doc[0],$doc[1],"success","dns",0,undef,$doc[2]);
    scenario("bootstrap-tls13",3,$doc[2],$doc[3],"success","dns",1,undef,$doc[0]);
    scenario("bootstrap-wrong-name",3,$doc[0],$doc[1],"wrong-name","dns",1,undef,$doc[2]);
    scenario("bootstrap-denied-v4",0,$doc[0],$doc[1],"wrong-bootstrap","numeric",0,undef,$doc[2]);
    scenario("bootstrap-denied-v6",0,$doc[2],$doc[3],"wrong-bootstrap","numeric",0,undef,$doc[0]);
}elsif(defined($policy_mode)&&$policy_mode eq '--resolver-endpoint'){

    scenario("resolver-v4-target-v6",0,$doc[2],$doc[3],"success","dns",0,$doc[0]);
    scenario("resolver-v6-target-v4",0,$doc[0],$doc[1],"success","dns",0,$doc[2]);
    scenario("resolver-v4-tls13",3,$doc[2],$doc[3],"success","dns",1,$doc[0]);
    scenario("resolver-v6-tls12",2,$doc[0],$doc[1],"success","dns",1,$doc[2]);
    scenario("resolver-v4-wrong-answer",0,$doc[2],$doc[3],"wrong-answer","dns",0,$doc[0]);
    scenario("resolver-v6-wrong-answer",0,$doc[0],$doc[1],"wrong-answer","dns",0,$doc[2]);
}elsif(defined($policy_mode)&&$policy_mode eq '--http-outbound'){
    scenario("http-numeric4",0,$doc[0],$doc[1],"success","numeric",1);
    scenario("http-numeric6",0,$doc[2],$doc[3],"success","numeric",1);
    scenario("http-cname4",0,$doc[0],$doc[1],"success","dns",1);
    scenario("http-tls12",2,$doc[0],$doc[1],"success","dns",1);
    scenario("http-tls13",3,$doc[2],$doc[3],"success","dns",1);
    scenario("http-wrong-password",0,$doc[0],$doc[1],"wrong-password","numeric",1);
    scenario("http-tls-wrong-password",3,$doc[2],$doc[3],"wrong-password","numeric",1);
    scenario("http-wrong-ca",3,$doc[0],$doc[1],"wrong-ca","numeric",1);
    scenario("http-wrong-name",2,$doc[0],$doc[1],"wrong-name","numeric",1);
    scenario("http-wrong-answer6",0,$doc[2],$doc[3],"wrong-answer","dns",1);
}elsif(defined $policy_mode){
    scenario("policy-numeric4",0,$doc[0],$doc[1],"success","numeric");
    scenario("policy-numeric6",0,$doc[2],$doc[3],"success","numeric");
    scenario("policy-cname4",0,$doc[0],$doc[1],"success","dns");
    scenario("policy-cname6",0,$doc[2],$doc[3],"success","dns");
    scenario("policy-tls12",2,$doc[0],$doc[1],"success","dns");
    scenario("policy-tls13",3,$doc[2],$doc[3],"success","dns");
    scenario("policy-wrong-answer4",0,$doc[0],$doc[1],"wrong-answer","dns");
    scenario("policy-wrong-answer6",0,$doc[2],$doc[3],"wrong-answer","dns");
}else{
scenario("plain4",0,$doc[0],$doc[1],"success");
scenario("plain6",0,$doc[2],$doc[3],"success");
scenario("plain-wrong-password",0,$doc[0],$doc[1],"wrong-password");
scenario("tls12",2,$doc[0],$doc[1],"success");
scenario("tls13",3,$doc[2],$doc[3],"success");
scenario("tls-wrong-ca",3,$doc[0],$doc[1],"wrong-ca");
scenario("tls-wrong-name",2,$doc[0],$doc[1],"wrong-name");
scenario("tls-wrong-password",3,$doc[0],$doc[1],"wrong-password");
}
print encode_json({status=>'passed',checks=>scalar @results,ordinary_sha256=>sha256_hex(slurp($ordinary)),tls_sha256=>sha256_hex(slurp($tls)),
    namespace=>{only_interface=>'lo',no_default_route=>JSON::PP::true,namespace_different_from_parent=>JSON::PP::true,addresses=>\@doc},results=>\@results}),"\n";
