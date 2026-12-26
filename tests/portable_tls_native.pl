#!/usr/bin/env perl
# Stock independent system OpenSSL s_server + real candidate TLS SOCKS
# traffic. This witness only runs in a verified new private user+net ns.
use strict;
use warnings;
use IO::Socket::IP;
use IO::Select;
use POSIX qw(WNOHANG);
use Socket qw(SHUT_WR);
use JSON::PP;
use Digest::SHA qw(sha256_hex);
use Time::HiRes qw(time sleep);
use Cwd qw(abs_path);
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
my ($host_net,$host_user,$binary)=@ARGV;
die "arguments\n" unless @ARGV==3 && $binary=~m{^/} && -f $binary && -x $binary && !-l $binary;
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
sub listener {my $s=IO::Socket::IP->new(LocalHost=>'127.0.0.1',LocalPort=>0,Listen=>5,Proto=>'tcp') or die "listen: $!";return $s}
sub connect_local {my($port)=@_;my $s=IO::Socket::IP->new(PeerHost=>'127.0.0.1',PeerPort=>$port,Type=>Socket::SOCK_STREAM(),Timeout=>5) or die "connect: $!";return $s}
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
       socks5Upstream=>{name=>'hop',ip=>'127.0.0.1',port=>$port}});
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
scenario('tls12',2,'valid','good',1);
scenario('tls13',3,'valid','good',1);
scenario('wrong-ca',3,'valid','wrong',0);
scenario('wrong-san',2,'wrong-san','good',0);
scenario('recovery',3,'valid','good',1);
must(readlink('/proc/self/ns/net') eq $here,"namespace changed");
open my $bf,'<:raw',$binary or die $!;my $hash=Digest::SHA->new(256)->addfile($bf)->hexdigest;close $bf;
print encode_json({status=>'passed',checks=>scalar @results,scope=>'independent stock OpenSSL server; private loopback; repeated low 24 FD processes',
    binary_sha256=>$hash,system_openssl=>capture($ssl,'version'),results=>\@results})."\n";
