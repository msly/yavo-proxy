#!/usr/bin/env perl
# Stock independent system OpenSSL s_server + real candidate TLS SOCKS
# traffic. This witness only runs in a verified new private user+net ns.
use strict;
use warnings;
use IO::Socket::IP;
use IO::Select;
use POSIX qw(WNOHANG);
use Socket qw(SHUT_WR);
use Errno qw(ECONNRESET EPIPE);
use JSON::PP;
use Digest::SHA qw(sha256_hex);
use Time::HiRes qw(time sleep);
use Cwd qw(abs_path);
use File::Basename qw(dirname);
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
if (@ARGV && $ARGV[0] eq '--tun-guest') {
    exit tun_guest(@ARGV[1..$#ARGV]);
}
my ($host_net,$host_user,$binary,$runner)=@ARGV;
die "arguments\n" unless (@ARGV==3||@ARGV==4) && $binary=~m{^/} && -f $binary && -x $binary && !-l $binary;
my $here=readlink('/proc/self/ns/net');my $user=readlink('/proc/self/ns/user');
my $parent=readlink('/proc/'.getppid().'/ns/net');
die "refuse outer namespace\n" unless defined($here)&&defined($user)&&defined($parent)&&$here ne $host_net&&$user ne $host_user&&$here eq $parent&&$>==0;
%ENV=(PATH=>"/usr/sbin:/usr/bin:/sbin:/bin",LANG=>"C.UTF-8",HOME=>abs_path("."));
my %children;
END {for my $pid (keys %children){kill 'KILL',$pid;waitpid($pid,0)}}
sub must {die "$_[1]\n" unless $_[0]}
sub cmd {
    my (@a)=@_;
    my $pid=fork();must(defined($pid),"fork");
    if(!$pid){open STDOUT,'>>','cert-tool.log' or POSIX::_exit(126);open STDERR,'>&',\*STDOUT or POSIX::_exit(126);exec {$a[0]} @a or POSIX::_exit(127)}
    waitpid($pid,0);must($?==0,"tool failed: $a[0]");
}
sub capture {
    my (@a)=@_;open my $f,'-|',@a or die "exec $a[0]";
    local $/;my $out=<$f>;close $f or die "command failed: $a[0]";
    return $out//'';
}
my $links=decode_json(capture('/usr/sbin/ip','-j','link','show'));
must(@$links==1&&$links->[0]{ifname} eq 'lo',"not a private empty namespace");
for my $family ('-4','-6'){my $r=decode_json(capture('/usr/sbin/ip',$family,'-j','route','show','table','main'));must(!@$r,"unexpected route")}
cmd('/usr/sbin/ip','link','set','dev','lo','up');
my $ssl='/usr/bin/openssl';
for my $ca ('good','wrong'){
    cmd($ssl,'req','-x509','-newkey','rsa:2048','-nodes','-sha256','-days','1','-subj',"/CN=Private fixture $ca",
        '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',"$ca.key",'-out',"$ca.pem");
}
for my $name ('valid','wrong-san'){
    cmd($ssl,'req','-new','-newkey','rsa:2048','-nodes','-sha256','-subj','/CN=hop.portable.test','-keyout',"$name.key",'-out',"$name.csr");
    open my $ef,'>','ext' or die $!;
    print $ef "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:".($name eq 'valid'?'hop.portable.test':'other.portable.test')."\n";
    close $ef or die $!;
    cmd($ssl,'x509','-req','-in',"$name.csr",'-CA','good.pem','-CAkey','good.key','-CAcreateserial','-days','1','-sha256','-extfile','ext','-out',"$name.pem");
}
sub cloexec {my ($f)=@_;my $flags=fcntl($f,F_GETFD,0);must(defined $flags&&defined fcntl($f,F_SETFD,$flags|FD_CLOEXEC),"cloexec")}
sub process {
    my ($log,@a)=@_;
    pipe(my $in_r,my $in_w) or die $!;pipe(my $out_r,my $out_w) or die $!;
    cloexec($_) for ($in_r,$in_w,$out_r,$out_w);
    my $pid=fork();must(defined($pid),"fork fixture");
    if(!$pid){
        close $in_w;close $out_r;
        open STDIN,'<&',$in_r or POSIX::_exit(126);open STDOUT,'>&',$out_w or POSIX::_exit(126);
        open STDERR,'>',$log or POSIX::_exit(126);close $in_r;close $out_w;
        exec {$a[0]} @a or POSIX::_exit(127);
    }
    close $in_r;close $out_w;binmode $in_w;binmode $out_r;$children{$pid}=1;
    return {pid=>$pid,in=>$in_w,out=>$out_r,log=>$log};
}
sub finish {
    my ($p,$signal)=@_;if($signal){kill $signal,$p->{pid}}
    my $end=time+6;
    while(time<$end){my $got=waitpid($p->{pid},WNOHANG);if($got==$p->{pid}){delete $children{$got};return $?}must($got==0,"waitpid");sleep .02}
    die "child did not terminate: $p->{log}";
}
sub ready {my ($f,$dir)=@_;my $sel=IO::Select->new($f);must(($dir eq 'w'?(scalar $sel->can_write(6)):(scalar $sel->can_read(6))),"I/O timeout")}
sub exact {my ($f,$n)=@_;my $out='';while(length($out)<$n){ready($f,'r');my $got=sysread($f,my $b,$n-length($out));must(defined($got)&&$got>0,"early EOF");$out.=$b}return $out}
sub tx {my($f,$data)=@_;while(length $data){ready($f,'w');my $n=syswrite($f,$data);must(defined($n)&&$n>0,"write");substr($data,0,$n,'')}}
sub line {my($f)=@_;my $out='';while(index($out,"\n")<0){$out.=exact($f,1);must(length($out)<256,"line too long")}return $out}
sub head {my($f)=@_;my $out='';while($out!~/\r\n\r\n$/){$out.=exact($f,1);must(length($out)<2048,"head too long")}return $out}
sub listener {my ($host)=@_;$host//="127.0.0.1";my $s=IO::Socket::IP->new(LocalHost=>$host,LocalPort=>0,Listen=>5,Proto=>'tcp') or die "listen: $!";return $s}
sub connect_local {my($port,$host)=@_;$host//="127.0.0.1";my $s=IO::Socket::IP->new(PeerHost=>$host,PeerPort=>$port,Type=>Socket::SOCK_STREAM(),Timeout=>5) or die "connect: $!";return $s}
sub wait_listen {
    my ($port)=@_;my $needle=sprintf('0100007F:%04X',$port);my $end=time+6;
    while(time<$end){open my $f,'<','/proc/net/tcp' or die $!;while(<$f>){my @v=split;return 1 if @v>3&&$v[1] eq $needle&&$v[3] eq '0A'}close $f;sleep .02}
    die "server never listened";
}
my @results;
sub scenario {
    my ($label,$version,$certificate,$ca,$success)=@_;
    my $origin=listener();cloexec($origin);my $target=$origin->sockport;
    my $reserved=listener();my $port=$reserved->sockport;close $reserved;
    my $serv=process("$label-server.stderr",$ssl,'s_server','-accept',"127.0.0.1:$port",
        '-cert',"$certificate.pem",'-key',"$certificate.key","-tls1_$version",'-quiet','-no_ign_eof','-state','-naccept','1');
    wait_listen($port);
    open my $policy,'>',"$label.json" or die $!;
    print $policy encode_json({version=>2,protocol=>'http',listenPort=>0,timeoutMs=>6000,
       targets=>["127.0.0.1:$target"],routes=>{"127.0.0.1:$target"=>'hop'},
       socks5Upstream=>{name=>'hop',ip=>'127.0.0.1',port=>0+$port}});
    close $policy;
    my $proxy=process("$label-proxy.stderr",'/usr/bin/prlimit','--nofile=24:24','--',$binary,'--config',"$label.json",
                      '--tls-name','hop.portable.test','--tls-ca',"$ca.pem");
    close $proxy->{in};my $ready=line($proxy->{out});must($ready=~/^listen=127\.0\.0\.1:([1-9][0-9]*)\n$/,"proxy readiness $ready");
    my $front=connect_local($1);cloexec($front);
    tx($front,"CONNECT 127.0.0.1:$target HTTP/1.1\r\nHost: 127.0.0.1:$target\r\n\r\n");
    if($success){
        must(exact($serv->{out},3) eq "\x05\x01\x00","actual secure SOCKS greeting");
        tx($serv->{in},"\x05\x00");
        my $request="\x05\x01\x00\x01\x7f\x00\x00\x01".pack('n',$target);
        must(exact($serv->{out},length($request)) eq $request,"actual authorized target");
        my $direct=connect_local($target);my $backend=$origin->accept;must($backend,"origin accept");
        tx($serv->{in},"\x05\x00\x00\x01\x7f\x00\x00\x01".pack('n',$direct->sockport));
        must(head($front)=~/^HTTP\/1\.1 200 /,"connect status");
        my $data=("portable\0\xff"x1024);my $back=("response\xff\0"x1031);
        tx($front,$data);my $decrypted=exact($serv->{out},length $data);must($decrypted eq $data,"TLS data");
        tx($direct,$decrypted);must(exact($backend,length $data) eq $data,"actual origin data");
        tx($backend,$back);my $from=exact($direct,length $back);must($from eq $back,"real origin response");
        tx($serv->{in},$from);must(exact($front,length $back) eq $back,"TLS reverse response");
        close $direct;close $backend;
        shutdown($front,SHUT_WR);close $front;close $serv->{in};
        my $st=finish($serv,undef);must($st==0,"successful TLS server exit ($st)");
        open my $log,'<',$serv->{log} or die $!;local $/;my $s=<$log>;close $log;
        must($s=~/close notify/i,"TLS close_notify evidence absent");
        push @results,{label=>$label,version=>"TLS1.$version",verified=>JSON::PP::true,exact_bytes=>[length($data),length($back)],close_notify=>JSON::PP::true};
    }else{
        must(head($front)=~/^HTTP\/1\.1 502 /,"failed TLS must not fall back");
        close $front;close $serv->{in};
        my $st=finish($serv,undef);
        my $bytes='';while(1){my $n=sysread($serv->{out},my $chunk,1024);must(defined $n,"server stdout");last unless $n;$bytes.=$chunk;must(length($bytes)<=1024,"unexpected decrypted bytes")}
        must($bytes eq ''&&!IO::Select->new($origin)->can_read(.15),"rejected TLS reached SOCKS or origin");
        push @results,{label=>$label,version=>"TLS1.$version",verified=>JSON::PP::false,no_decrypted_socks=>JSON::PP::true,server_wait_status=>$st};
    }
    my $st=finish($proxy,'TERM');must($st==15||$st==0,"proxy exit $st");
    close $origin;close $serv->{out};close $proxy->{out};
}
sub tun_guest {
    my ($outer,$ip,$port,$should)=@_;
    must(@_==4&&readlink('/proc/self/ns/net') ne $outer&&$>==0,"guest namespace");
    my $links=decode_json(capture('/usr/sbin/ip','-j','link','show'));
    must(@$links==2&&join(',',sort map {$_->{ifname}} @$links) eq 'lo,yavo-guest0',"guest own interfaces");
    for my $family ('-4','-6'){my $route=decode_json(capture('/usr/sbin/ip',$family,'-j','route','show','default'));must(!@$route,"guest default route")}
    return 17 if $should eq "never";
    my $sock=IO::Socket::IP->new(PeerHost=>$ip,PeerPort=>$port,Type=>Socket::SOCK_STREAM(),Timeout=>5);
    if(!$sock){must($should eq "denied","guest connect");print "guest-denied\n";return 0}
    my $data="tun-tls\0\xff"x512;
    my $back="tls-guest-response\xff\0"x515;
    if($should eq "ok"){
        tx($sock,$data);must(exact($sock,length $back) eq $back,"guest TLS reverse response");
        shutdown($sock,SHUT_WR);close $sock;print "guest-ok\n";return 0;
    }
    must($should eq "denied","bad control");
    # Hev can complete the local handshake before upstream authorization.
    # A rejected TLS route must then close/reset without guest payload.
    my $sel=IO::Select->new($sock);
    if($sel->can_write(2)){local $SIG{PIPE}='IGNORE';my $written=syswrite($sock,$data);must(defined($written)||$! == EPIPE||$! == ECONNRESET,"unexpected rejection write error: $!")}
    must($sel->can_read(6),"TLS rejection did not close guest socket");
    my $got=sysread($sock,my $b,128);must((defined($got)&&$got==0)||(!defined($got)&&$! == ECONNRESET),"rejected TLS exposed bytes or unexpected read failure: $!");
    close $sock;print "guest-denied\n";return 0;
}
sub tun_scenario {
    my ($label,$version,$certificate,$ca,$success,$ip)=@_;
    my $origin=listener($ip);cloexec($origin);my $target=$origin->sockport;
    my $reserved=listener();my $port=$reserved->sockport;close $reserved;
    my $serv=process("$label-server.stderr",$ssl,'s_server','-accept',"127.0.0.1:$port",
        '-cert',"$certificate.pem",'-key',"$certificate.key","-tls1_$version",'-quiet','-no_ign_eof','-state','-naccept','1');
    wait_listen($port);
    my $endpoint=index($ip,':')>=0?"[$ip]:$target":"$ip:$target";
    open my $policy,'>',"$label.json" or die $!;
    print $policy encode_json({version=>2,protocol=>'socks5',listenPort=>0,timeoutMs=>6000,ipv6=>JSON::PP::true,
       targets=>[$endpoint],routes=>{$endpoint=>'hop'},
       socks5Upstreams=>[{name=>'hop',ip=>'127.0.0.1',port=>0+$port,tlsName=>'hop.portable.test',tlsCa=>"$ca.pem"}]});
    close $policy;
    my $mgr=process("$label-manager.stderr",'/usr/bin/prlimit','--nofile=32:32','--',$runner,'--config',"$label.json",
                    '--tls-tcp','--','/usr/bin/perl',abs_path($0),'--tun-guest',$here,$ip,$target,$success?'ok':'denied');
    close $mgr->{in};
    if($success){
        must(exact($serv->{out},3) eq "\x05\x01\x00","actual TUN secure SOCKS greeting");
        tx($serv->{in},"\x05\x00");
        my $six=index($ip,':')>=0;
        my $family=$six?Socket::AF_INET6():Socket::AF_INET();
        my $request="\x05\x01\x00".($six?"\x04":"\x01").Socket::inet_pton($family,$ip).pack('n',$target);
        must(exact($serv->{out},length($request)) eq $request,"actual TUN authorized target");
        my $direct=connect_local($target,$ip);my $backend=$origin->accept;must($backend,"origin accept");
        my $bound="\x05\x00\x00".($six?"\x04":"\x01").Socket::inet_pton($family,$direct->sockhost).pack('n',$direct->sockport);
        tx($serv->{in},$bound);
        my $data="tun-tls\0\xff"x512;my $back="tls-guest-response\xff\0"x515;
        my $decrypted=exact($serv->{out},length $data);must($decrypted eq $data,"actual TLS TUN bytes");
        tx($direct,$decrypted);must(exact($backend,length $data) eq $data,"origin reached through actual TUN TLS");
        tx($backend,$back);my $from=exact($direct,length $back);must($from eq $back,"actual origin response");
        tx($serv->{in},$from);must(line($mgr->{out}) eq "guest-ok\n","actual guest response");
        close $direct;close $backend;close $serv->{in};
        must(finish($mgr,undef)==0,"actual guest command/manager shutdown");
        must(finish($serv,undef)==0,"TLS server shutdown");
        push @results,{label=>$label,version=>"TLS1.$version",verified=>JSON::PP::true,actual_tun=>JSON::PP::true,ip=>$ip,exact_bytes=>[length($data),length($back)]};
    }else{
        must(line($mgr->{out}) eq "guest-denied\n","failed TLS must not publish guest data");
        close $serv->{in};my $status=finish($serv,undef);must(finish($mgr,undef)==0,"failed-route guest cleanup");
        my $bytes='';while(1){my $n=sysread($serv->{out},my $chunk,1024);must(defined $n,"server stdout");last unless $n;$bytes.=$chunk;must(length($bytes)<=1024,"unexpected decrypted bytes")}
        must($bytes eq ''&&!IO::Select->new($origin)->can_read(.15),"TLS rejected target reached SOCKS or direct origin");
        push @results,{label=>$label,version=>"TLS1.$version",verified=>JSON::PP::false,actual_tun=>JSON::PP::true,no_fallback=>JSON::PP::true,server_wait_status=>$status};
    }
    close $origin;close $serv->{out};close $mgr->{out};
}
if(defined $runner){
    must($runner=~m{^/}&&-f $runner&&-x $runner&&!-l $runner,"real manager runner");
    cmd('/usr/sbin/ip','addr','add','192.0.2.1/32','dev','lo');
    cmd('/usr/sbin/ip','-6','addr','add','2001:db8::1/128','dev','lo','nodad');
    tun_scenario('tun-tls12',2,'valid','good',1,'192.0.2.1');
    tun_scenario('tun-tls13',3,'valid','good',1,'2001:db8::1');
    tun_scenario('tun-wrong-ca',3,'valid','wrong',0,'192.0.2.1');
    tun_scenario('tun-wrong-san',2,'wrong-san','good',0,'2001:db8::1');
    # A valid explicit ordinary external UDP subset mixed with a different
    # named TLS target is incompatible with the TUN TLS TCP-only entry.
    my $hop=listener();cloexec($hop);my $direct=listener('192.0.2.1');cloexec($direct);
    my $h=$hop->sockport;my $d=$direct->sockport;my $x="192.0.2.1:$d";my $tls="[2001:db8::1]:$d";
    open my $policy,'>','tun-udp-rejected.json' or die $!;
    print $policy encode_json({version=>2,protocol=>'socks5',listenPort=>0,timeoutMs=>6000,ipv6=>JSON::PP::true,
       targets=>[$x,$tls],routes=>{$x=>'direct',$tls=>'hop'},udpAssociate=>JSON::PP::true,
       udpExternal=>{sourceIp=>'192.0.2.10',targets=>[$x]},
       socks5Upstreams=>[{name=>'hop',ip=>'127.0.0.1',port=>0+$h,tlsName=>'hop.portable.test',tlsCa=>'must-not-open.pem'}]});
    close $policy;
    my $mgr=process('tun-udp-rejected.stderr',$runner,'--config','tun-udp-rejected.json','--tls-tcp','--','/usr/bin/perl',abs_path($0),'--tun-guest',$here,'192.0.2.1',$d,'never');
    close $mgr->{in};must(finish($mgr,undef)==256,"UDP TLS TUN incompatibility not rejected");
    must(sysread($mgr->{out},my $unused,128)==0,"incompatible UDP command ran");
    must(!IO::Select->new($hop,$direct)->can_read(.15),"incompatible UDP reached origin or hop");
    open my $stderr,'<',$mgr->{log} or die $!;local $/;my $err=<$stderr>;close $stderr;
    must($err=~/matching explicit UDP policy/&&$err!~/TLS CA read failed/,"UDP rejection did not precede trust read");
    push @results,{label=>'tun-udp-rejected',before_trust_or_dial=>JSON::PP::true};
    close $hop;close $direct;close $mgr->{out};
}else{
    scenario('tls12',2,'valid','good',1);
    scenario('tls13',3,'valid','good',1);
    scenario('wrong-ca',3,'valid','wrong',0);
    scenario('wrong-san',2,'wrong-san','good',0);
    scenario('recovery',3,'valid','good',1);
 }
must(readlink('/proc/self/ns/net') eq $here,"namespace changed");
sub file_sha {my ($path)=@_;must(-f $path&&!-l $path,"regular fixture executable");open my $f,'<:raw',$path or die $!;my $h=Digest::SHA->new(256)->addfile($f)->hexdigest;close $f;return $h}
my $hash=file_sha($binary);my %identities=('yavo-proxy-tls'=>$hash);
if(defined $runner){
    must(dirname($runner) eq dirname($binary)&&$runner eq dirname($binary).'/yavo-proxy-tun-run',"exact installed TUN sibling group");
    for my $name ('yavo-proxy-tun-run','yavo-proxy-tun-launch','yavo-proxy-tun-manager','yavo-proxy-tun','yavo-proxy'){
        $identities{$name}=file_sha(dirname($binary).'/'.$name);
    }
}
print encode_json({status=>'passed',checks=>scalar @results,scope=>defined($runner)?'actual private TUN manager TLS TCP, isolated documentation-address origins, 32 FD processes':'independent stock OpenSSL server; private loopback; repeated low 24 FD processes',
    binary_sha256=>$hash,binaries=>\%identities,system_openssl=>capture($ssl,'version'),results=>\@results})."\n";
