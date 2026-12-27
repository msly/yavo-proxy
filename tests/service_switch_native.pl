#!/usr/bin/env perl
# Actual installation/current switch and process identity. A private
# short-lived user+network namespace is mandatory. No systemd/host changes.
use strict;use warnings;use IO::Socket::IP;use IO::Select;use Socket qw(SOCK_STREAM SHUT_WR);
use POSIX qw(:sys_wait_h _exit);use Time::HiRes qw(time sleep);use JSON::PP;use Digest::SHA qw(sha256_hex);
use Cwd qw(abs_path);use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
my($outside_net,$outside_user,$old,$new)=@ARGV;
die "args\n" unless @ARGV==4&&$old=~m{^/}&&$new=~m{^/}&&-f $old&&! -l $old&&-f $new&&! -l $new;
my $net=readlink('/proc/self/ns/net');my $user=readlink('/proc/self/ns/user');my $parent=readlink('/proc/'.getppid().'/ns/net');
die "refuse outer namespace\n" unless defined($net)&&defined($user)&&defined($parent)&&$net ne $outside_net&&$user ne $outside_user&&$net eq $parent&&$>==0;
%ENV=(PATH=>"/usr/sbin:/usr/bin:/sbin:/bin",HOME=>abs_path("."),LANG=>"C.UTF-8");
umask 0077;
my %owned;
END{for(keys %owned){kill 'KILL',$_;waitpid($_,0)}}
sub cloexec{my($f)=@_;my $flags=fcntl($f,F_GETFD,0);die "fd flags" unless defined $flags;die "CLOEXEC" unless fcntl($f,F_SETFD,$flags|FD_CLOEXEC);}
sub must{die "$_[1]\n" unless $_[0]}
sub capture{my(@a)=@_;open my $f,'-|',@a or die $!;local $/;my $s=<$f>//'';close $f or die "command failed: $a[0]";return $s}
sub cmd{my(@a)=@_;system {$a[0]} @a;must($?==0,"command failed: $a[0]")}
sub slurp{local $/;open my $f,'<',$_[0] or die "$_[0]: $!";binmode$f;return <$f>}
sub sha{sha256_hex(slurp($_[0]))}
sub tx{my($f,$data)=@_;while(length$data){my $n=syswrite($f,$data);must(defined($n)&&$n>0,"write");substr($data,0,$n,'')}}
sub ready{my($f)=@_;must(IO::Select->new($f)->can_read(8),"read deadline")}
sub exact{my($f,$n)=@_;my $s='';while(length($s)<$n){ready($f);my $r=sysread($f,my $b,$n-length($s));must(defined($r)&&$r>0,"premature EOF");$s.=$b}return $s}
sub until_end{my($f,$end,$limit)=@_;my $s='';while(index($s,$end)<0){$s.=exact($f,1);must(length($s)<$limit,"response limit")}return $s}
sub expect_eof{my($f)=@_;ready($f);my $n=sysread($f,my $b,1);must(defined($n)&&$n==0,"unexpected extra data")}
my $links=decode_json(capture('/usr/sbin/ip','-j','link','show'));
must(@$links==1&&$links->[0]{ifname} eq 'lo',"not isolated lo");
for my $f ('-4','-6'){must(!@{decode_json(capture('/usr/sbin/ip',$f,'-j','route','show','table','main'))},"unexpected initial route")}
cmd('/usr/sbin/ip','link','set','dev','lo','up');
for my $f ('-4','-6'){must(!@{decode_json(capture('/usr/sbin/ip',$f,'-j','route','show','default'))},"default route")}
my $work=abs_path('.');
mkdir 'old',0700 or die $!;mkdir 'new',0700 or die $!;
cmd('/usr/bin/tar','--no-same-owner','-xzf',$old,'-C','old');cmd('/usr/bin/tar','--no-same-owner','-xzf',$new,'-C','new');
my $old_root="$work/old/yavo-proxy-linux";my $new_root="$work/new/yavo-proxy-linux";
my $prefix="$work/isolated-prefix";
my $manifest_old=sha("$old_root/MANIFEST.sha256");my $manifest_new=sha("$new_root/MANIFEST.sha256");
must($manifest_old ne $manifest_new,"identical package state");
my $sha_old=sha("$old_root/bin/yavo-proxy");my $sha_new=sha("$new_root/bin/yavo-proxy");must($sha_old ne $sha_new,"identical binary");
my $origin=IO::Socket::IP->new(LocalHost=>'127.0.0.1',LocalPort=>0,Listen=>8,Type=>SOCK_STREAM);must($origin,"origin");cloexec($origin);
my $port=0+$origin->sockport;
my $config="$work/private-config.json";
open my $cfg,'>',$config or die $!;print $cfg encode_json({version=>1,protocol=>'http',listenPort=>0,timeoutMs=>4000,targetIp=>'127.0.0.1',targetPorts=>[$port]});close $cfg;
my $cfg_sha=sha($config);
sub check_config{my($binary)=@_;must(capture($binary,'--check-config',$config) eq "config=ok\n","config preflight")}
sub start_proxy{
    my($label,$want)=@_;my $binary="$prefix/current/bin/yavo-proxy";check_config($binary);
    pipe(my $out,my $outw) or die $!;my $pid=fork();must(defined $pid,"fork");
    if(!$pid){close $out;open STDOUT,'>&',$outw or _exit(126);open STDERR,'>',"$label.stderr" or _exit(126);close $outw;exec {$binary} $binary,'--config',$config or _exit(127)}
    close $outw;$owned{$pid}=1;
    my $line=until_end($out,"\n",256);must($line=~/^listen=127\.0\.0\.1:([1-9][0-9]*)\n$/,"readiness");
    my $listen=0+$1;
    my $actual=sha("/proc/$pid/exe");must($actual eq $want,"actual executable identity");
    return {pid=>$pid,out=>$out,port=>$listen,sha=>$actual};
}
sub transfer{
    my($p,$label)=@_;
    my $front=IO::Socket::IP->new(PeerHost=>'127.0.0.1',PeerPort=>$p->{port},Type=>SOCK_STREAM,Timeout=>8);must($front,"front connect");
    tx($front,"CONNECT 127.0.0.1:$port HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
    must(until_end($front,"\r\n\r\n",2048)=~/^HTTP\/1\.1 200 /,"CONNECT");
    ready($origin);my $backend=$origin->accept;must($backend,"target accept");
    my $a="switch-$label\0\xff";my $b="return-$label\xff\0";
    tx($front,$a);must(exact($backend,length$a) eq $a,"target bytes");
    tx($backend,$b);must(exact($front,length$b) eq $b,"client bytes");
    shutdown($front,SHUT_WR);shutdown($backend,SHUT_WR);expect_eof($front);expect_eof($backend);
    close $front;close $backend;
    must(sha("/proc/$p->{pid}/exe") eq $p->{sha}&&sha($config) eq $cfg_sha,"config/process changed implicitly");
}
sub stop_proxy{
    my($p)=@_;kill 'TERM',$p->{pid};my $end=time+8;
    while(time<$end){my $got=waitpid($p->{pid},WNOHANG);if($got==$p->{pid}){my $status=$?;delete $owned{$got};must($status==15,"ordinary owned stop status");expect_eof($p->{out});close $p->{out};return;}must($got==0,"wait");sleep .02}
    die "owned proxy did not stop";
}
sub install_log{
    my($name,@args)=@_;my $text=capture(@args);
    open my $f,'>',"$name.install.stdout" or die $!;print $f $text;close $f;
}
sub preflight_status{
    my($name,$binary,$path)=@_;my $pid=fork();must(defined $pid,"preflight fork");
    if(!$pid){open STDOUT,'>',"$name.pre.stdout" or _exit(126);open STDERR,'>',"$name.pre.stderr" or _exit(126);exec {$binary} $binary,'--check-config',$path or _exit(127)}
    waitpid($pid,0);return $?;
}
my @rows;
install_log("old-install","$old_root/install.sh",'install','--prefix',$prefix);
my $p=start_proxy('old',$sha_old);transfer($p,'old-start');push @rows,{label=>'old-running',actual=>$p->{sha},current=>sha("$prefix/current/bin/yavo-proxy")};
check_config("$old_root/bin/yavo-proxy");check_config("$new_root/bin/yavo-proxy");
install_log("upgrade","$new_root/install.sh",'install','--prefix',$prefix);
must(sha("$prefix/current/bin/yavo-proxy") eq $sha_new,"new current");
# New-only schema is not silently accepted by the previous release.
my $dns=IO::Socket::IP->new(LocalHost=>'127.0.0.1',LocalPort=>0,Listen=>8,Type=>SOCK_STREAM);
my $hop;
must($dns,"bootstrap preflight sentinel");
for(1..8){
    $hop=IO::Socket::IP->new(LocalHost=>'127.0.0.2',LocalPort=>0,Listen=>8,Type=>SOCK_STREAM);
    must($hop,"upstream preflight sentinel bind");
    last if $dns->sockport!=$hop->sockport&&$hop->sockport!=$port;
    close $hop;undef $hop;
}
must($hop,"new schema distinct sentinel ports");
cloexec($dns);cloexec($hop);
my $future="$work/new-only-config.json";
open my $newcfg,'>',$future or die $!;
my $target="127.0.0.1:$port";
print $newcfg encode_json({version=>2,protocol=>'http',listenPort=>0,timeoutMs=>4000,targets=>[$target],
    routes=>{$target=>'future'},outbounds=>[{name=>'future',type=>'socks5',hostname=>'proxy.example.test',port=>0+$hop->sockport,remote=>JSON::PP::true,answerCidrs=>['192.0.2.0/24']}],
    bootstrapResolver=>{ip=>'127.0.0.1',port=>0+$dns->sockport,timeoutMs=>500}});
close $newcfg;
must(preflight_status("old-new-schema","$prefix/releases/$manifest_old/bin/yavo-proxy",$future)==512,"old must reject new-only configuration");
must(preflight_status("new-new-schema","$prefix/releases/$manifest_new/bin/yavo-proxy",$future)==0&&slurp("new-new-schema.pre.stdout") eq "config=ok\n","new offline preflight");
must(!IO::Select->new($dns,$hop)->can_read(.15),"configuration preflight dialed");close $dns;close $hop;
transfer($p,'old-after-upgrade');push @rows,{label=>'upgrade-pointer-only',actual=>$p->{sha},current=>sha("$prefix/current/bin/yavo-proxy")};
stop_proxy($p);$p=start_proxy('new',$sha_new);transfer($p,'new-after-restart');push @rows,{label=>'new-restarted',actual=>$p->{sha},current=>sha("$prefix/current/bin/yavo-proxy")};
check_config("$prefix/releases/$manifest_old/bin/yavo-proxy");
install_log("rollback","$new_root/install.sh",'rollback','--prefix',$prefix);
must(sha("$prefix/current/bin/yavo-proxy") eq $sha_old,"rollback current");
transfer($p,'new-after-rollback');push @rows,{label=>'rollback-pointer-only',actual=>$p->{sha},current=>sha("$prefix/current/bin/yavo-proxy")};
stop_proxy($p);$p=start_proxy('old-restored',$sha_old);transfer($p,'old-after-restart');push @rows,{label=>'old-restarted',actual=>$p->{sha},current=>sha("$prefix/current/bin/yavo-proxy")};stop_proxy($p);
close $origin;
print encode_json({status=>'passed',checks=>scalar @rows,old_archive=>sha($old),new_archive=>sha($new),
    old_binary=>$sha_old,new_binary=>$sha_new,configuration_unchanged=>sha($config) eq $cfg_sha?JSON::PP::true:JSON::PP::false,
    actual_transfer_each=>JSON::PP::true,old_rejects_new_schema=>JSON::PP::true,new_offline_no_dns=>JSON::PP::true,systemd_started=>JSON::PP::false,namespace_only_lo=>JSON::PP::true,rows=>\@rows}),"\n";
