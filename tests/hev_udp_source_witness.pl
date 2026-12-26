#!/usr/bin/env perl
use strict;use warnings;
use IO::Socket::IP;
use IO::Select;
use IPC::Open3;
use Symbol qw(gensym);
use Socket qw(AF_INET AF_INET6 SOCK_STREAM SOCK_DGRAM inet_pton unpack_sockaddr_in pack_sockaddr_in);
use POSIX qw(WNOHANG);
use JSON::PP qw(encode_json);
use File::Temp qw(tempfile);
use Time::HiRes qw(time sleep);
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
my ($host_net,$host_user,$original,$candidate,$proxy)=@ARGV;
die "usage" unless @ARGV==5 && $>==0 &&
    readlink("/proc/self/ns/net") ne $host_net &&
    readlink("/proc/self/ns/user") ne $host_user &&
    readlink("/proc/self/ns/net") eq readlink("/proc/".getppid()."/ns/net");
my %owned;
END { for my $pid (keys %owned){kill "KILL",$pid;waitpid($pid,0)} }
my $checks=0;
my $payload=pack("C*",0,0x51,255,3);
sub must { my($ok,$label)=@_;die "$label\n" unless $ok }
sub clo {my($s)=@_;my $f=fcntl($s,F_GETFD,0);must(defined($f)&&fcntl($s,F_SETFD,$f|FD_CLOEXEC),"CLOEXEC");return $s}
sub tcp_listener {
    return clo(IO::Socket::IP->new(LocalHost=>"127.0.0.1",LocalPort=>0,Type=>SOCK_STREAM,Listen=>4) or die "tcp bind: $!");
}
sub udp_socket {
    my($ip)=@_;
    return clo(IO::Socket::IP->new(LocalHost=>$ip,LocalPort=>0,Type=>SOCK_DGRAM,Proto=>"udp",V6Only=>($ip eq "::1"?1:0)) or die "udp bind: $!");
}
sub ready {my($s,$seconds)=@_;return scalar(IO::Select->new($s)->can_read($seconds))}
sub idle {my($s,$label)=@_;must(!ready($s,0.2),$label)}
sub readn {
    my($s,$n)=@_;my $v="";my $end=time()+4;
    while(length($v)<$n){my $left=$end-time();must($left>0&&ready($s,$left),"read timeout");my $r=sysread($s,my $b,$n-length($v));must(defined($r)&&$r>0,"unexpected EOF $!");$v.=$b}
    return $v;
}
sub line {
    my($s)=@_;my $v="";while(length($v)<256){$v.=readn($s,1);return $v if $v=~/\n$/}die "long line";
}
sub write_all {my($s,$b)=@_;while(length($b)){my $n=syswrite($s,$b);must(defined($n)&&$n>0,"write");substr($b,0,$n,"")}}
sub spawn {
    my(@args)=@_;my($in,$out);my $pid=open3($in,$out,">&STDERR",@args);
    $owned{$pid}=1;$in->autoflush(1);return [$pid,$in,$out];
}
sub finish {
    my($p,$signal)=@_;close($p->[1]);close($p->[2]);my $end=time()+4;
    if($signal){must(kill("TERM",$p->[0])==1,"stop child")}
    for(;;){my $r=waitpid($p->[0],WNOHANG);must($r>=0,"wait child");if($r){my $status=$?;delete $owned{$p->[0]};must($signal?($status&127)==15:$status==0,"child status $status");return}must(time()<$end,"child timeout");sleep(.01)}
}
sub accept_tcp {my($s)=@_;must(ready($s,4),"accept timeout");return clo($s->accept or die "accept: $!")}
sub recv_udp {
    my($s)=@_;must(ready($s,4),"udp receive timeout");
    my $peer=recv($s,my $data,2048,0);must(defined($peer),"recv: $!");
    return ($peer,$data);
}
sub tx {my($s,$peer,$data)=@_;my $n=send($s,$data,0,$peer);must(defined($n)&&$n==length($data),"send datagram")}
sub header {
    my($family,$p)=@_;
    return "\0\0\0".pack("C",$family==4?1:4).inet_pton($family==4?AF_INET:AF_INET6,$family==4?"127.0.0.1":"::1").pack("n",$p);
}
sub auth {
    my($control)=@_;
    must(readn($control,3) eq pack("C*",5,1,0),"auth greeting");
    write_all($control,pack("C*",5,0));
}
sub request {
    my($control,$baseline)=@_;my $r=readn($control,10);
    must(substr($r,0,4) eq pack("C*",5,3,0,1),"UDP ASSOCIATE header");
    my $ip=substr($r,4,4);my $p=unpack("n",substr($r,8,2));
    if($baseline){must($ip eq "\0"x4&&$p==0,"pinned original unspecified UDP declaration")}
    else{must($ip eq inet_pton(AF_INET,"127.0.0.1")&&$p>0,"real nonzero local declaration")}
    return $p;
}
sub fake {
    my($case)=@_;
    my $listener=tcp_listener();my $relay=udp_socket("127.0.0.1");my $rogue=udp_socket("127.0.0.1");
    my $port=$relay->sockport;
    my $isbaseline=$case eq "baseline";
    my $kind=$isbaseline?"baseline":$case eq "good"?"fake":$case eq "resource"?"resource":"bad";
    my $p=spawn($isbaseline?$original:$candidate,$kind,$listener->sockport,4,$port,$rogue->sockport);
    my $control=accept_tcp($listener);auth($control);
    if($case eq "resource"){must(ready($control,4),"resource EOF timeout");must(sysread($control,my $b,1)==0,"resource no request")}
    else{
        my $declared=request($control,$isbaseline);
        if($isbaseline){write_all($control,pack("C*",5,2,0,1,0,0,0,0,0,0))}
        elsif($case eq "bad-address"){write_all($control,pack("C*",5,0,0,1,127,0,0,2).pack("n",$port))}
        elsif($case eq "bad-reserved"){write_all($control,pack("C*",5,0,1,1,127,0,0,1).pack("n",$port))}
        elsif($case eq "bad-port"){write_all($control,pack("C*",5,0,0,1,127,0,0,1,0,0))}
        elsif($case eq "bad-family"){write_all($control,pack("C*",5,0,0,4).inet_pton(AF_INET6,"::ffff:127.0.0.1").pack("n",$port))}
        elsif($case eq "eof"){close($control)}
        else{
            must($case eq "good","fake case");
            write_all($control,pack("C*",5,0,0,1,127,0,0,1).pack("n",$port));
            my $bound=line($p->[2]);must($bound=~/^BOUND (\d+) (\d+)\n$/&&$1==$declared&&$2==$port,"actual fd/declared/BND identity");
            my($peer,$wire)=recv_udp($relay);my($from,$ip)=unpack_sockaddr_in($peer);
            must($from==$declared&&$ip eq inet_pton(AF_INET,"127.0.0.1")&&$wire eq header(4,$port).$payload,"actual source and bytes");
            tx($rogue,$peer,$wire); # connected UDP must not accept the wrong relay source
            my $bad=$wire;substr($bad,0,1,"\1");tx($relay,$peer,$bad);
            $bad=$wire;substr($bad,2,1,"\1");tx($relay,$peer,$bad);
            tx($relay,$peer,$wire);
            my($peer2,$empty)=recv_udp($relay);
            must($peer2 eq $peer&&$empty eq header(4,$port),"actual empty request");tx($relay,$peer,$empty);
        }
    }
    my $last=line($p->[2]);must($last eq ($case eq "good"?"PASSED clean empty\n":"REJECTED clean\n"),"fake result $case: $last");
    finish($p,0);close($control) unless $case eq "eof";close($listener);close($relay);close($rogue);
    $checks++;print "fake $case passed\n";
}
sub actual {
    my($family)=@_;my $ip=$family==4?"127.0.0.1":"::1";
    my $origin=udp_socket($ip);my $denied=udp_socket($ip);my $rogue=udp_socket("127.0.0.1");
    my $target=$origin->sockport;my $other=$denied->sockport;
    my $authority=$family==4?"$ip:$target":"[$ip]:$target";
    my($fh,$path)=tempfile("hev-udp-policy-XXXXXX",DIR=>".",UNLINK=>1);
    print {$fh} encode_json({version=>2,protocol=>"socks5",listenPort=>0,timeoutMs=>7000,
      ipv6=>JSON::PP::true,udpAssociate=>JSON::PP::true,targets=>[$authority],
      udpTargets=>[$authority],routes=>{$authority=>"direct"}});close($fh);
    my $server=spawn($proxy,"--config",$path);
    my $line=line($server->[2]);must($line=~/^listen=127\.0\.0\.1:(\d+)\n$/,"proxy bound: $line");my $socks=$1;
    my $old=spawn($original,"baseline",$socks,$family,$target,$other);
    must(line($old->[2]) eq "REJECTED clean\n","real proxy rejects original source");
    finish($old,0);idle($origin,"original must not dial target");$checks++;
    # Twice with the same live Yavo proxy to prove subsequent reuse.
    for(1..2){
        my $client=spawn($candidate,"actual",$socks,$family,$target,$other);
        my $bound=line($client->[2]);must($bound=~/^BOUND (\d+) (\d+)\n$/&&$1>0&&$2>0,"candidate BND");my $relay=$2;
        my($peer,$bytes)=recv_udp($origin);must($bytes eq $payload,"actual bytes");tx($origin,$peer,$bytes);
        my($peer2,$empty)=recv_udp($origin);must($peer2 eq $peer&&length($empty)==0,"actual zero bytes");tx($origin,$peer2,$empty);
        must(line($client->[2]) eq "REJECT-WINDOW\n","negative window");
        idle($origin,"FRAG must not dial");idle($denied,"unlisted target must not dial");
        tx($rogue,pack_sockaddr_in($relay,inet_pton(AF_INET,"127.0.0.1")),header($family,$target).$payload);
        idle($origin,"wrong source must not dial");write_all($client->[1],"G");
        must(line($client->[2]) eq "PASSED clean empty\n","actual client result");finish($client,0);
        tx($rogue,pack_sockaddr_in($relay,inet_pton(AF_INET,"127.0.0.1")),header($family,$target).$payload);
        idle($origin,"after control close no target");
        $checks++;
    }
    finish($server,1);close($origin);close($denied);close($rogue);
    unlink($path);print "actual family $family passed original reject + two valid/eof\n";
}
fake($_) for qw(baseline bad-address bad-port bad-family bad-reserved eof resource good);
actual(4);actual(6);
must($checks==14,"check count");
print encode_json({status=>"passed",checks=>$checks,actual_yavo_ipv4_ipv6=>JSON::PP::true,
 original_zero_rejected=>JSON::PP::true,source_binding_and_bnd=>JSON::PP::true,
 empty_datagram_and_binary=>JSON::PP::true,invalid_source_rsv_frag_and_target=>JSON::PP::true,
 wrong_bnd_eof_and_emfile=>JSON::PP::true,fd_cleanup_and_recovery=>JSON::PP::true,
 scope=>"private same-network-namespace actual Hev core and real Yavo loopback relay; no TUN UDP or external targets"}),"\n";
