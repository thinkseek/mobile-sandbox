#!/usr/bin/perl
# Zero-dependency macOS Desktop Automation & Observation Agent (built-in Perl 5 + core modules).
# Runs inside macOS guest (macos-1 on 127.0.0.1:17781, macos-2 on 127.0.0.1:17782)
# exposing native pbcopy/pbpaste UTF-8 clipboard, lsappinfo foreground app, `open` app/URL
# launch, /Applications bundle inventory, DiagnosticReports crash/system logs, and zsh exec.

use strict;
use warnings;
use utf8;
use Encode qw(encode decode);
use File::Basename qw(dirname);
use File::Path qw(make_path);
use IO::Socket::INET;
use JSON::PP qw(encode_json decode_json);
use MIME::Base64 qw(encode_base64 decode_base64);

my $PORT = int($ARGV[0] || 17781);
$SIG{PIPE} = 'IGNORE';

sub sh_quote {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/'/'\\''/g;
    return "'$s'";
}

sub utf8_str {
    my ($raw) = @_;
    return '' unless defined $raw;
    return eval { decode('UTF-8', $raw) } // $raw;
}

sub run_cmd {
    my ($cmd, $stdin_bytes, $timeout_sec) = @_;
    $timeout_sec = 8 unless $timeout_sec && $timeout_sec > 0;
    my $in_tmp = "";
    if (defined $stdin_bytes) {
        $in_tmp = "/tmp/.ms-agent-in-$$-" . int(rand(100000));
        if (open my $fh, '>:raw', $in_tmp) {
            print $fh $stdin_bytes;
            close $fh;
        }
    }
    my $out_tmp = "/tmp/.ms-agent-out-$$-" . int(rand(100000));
    my $pid = fork();
    if (!defined $pid) {
        unlink $in_tmp if $in_tmp;
        return (-1, "fork failed");
    }
    if ($pid == 0) {
        if ($in_tmp) {
            open(STDIN, '<', $in_tmp);
        } else {
            open(STDIN, '<', '/dev/null');
        }
        open(STDOUT, '>', $out_tmp);
        open(STDERR, '>&STDOUT');
        exec('/bin/sh', '-c', $cmd);
        exit 127;
    }
    my $deadline = time() + $timeout_sec;
    my $done = 0;
    my $status = 0;
    while (time() <= $deadline) {
        my $w = waitpid($pid, 1); # WNOHANG
        if ($w == $pid) {
            $status = $? >> 8;
            $done = 1;
            last;
        }
        select(undef, undef, undef, 0.02);
    }
    if (!$done) {
        kill('KILL', $pid);
        waitpid($pid, 0);
        unlink $in_tmp if $in_tmp;
        unlink $out_tmp;
        return (124, "command timeout after ${timeout_sec}s");
    }
    my $out = "";
    if (open my $ofh, '<:raw', $out_tmp) {
        local $/;
        $out = <$ofh> // "";
        close $ofh;
    }
    unlink $in_tmp if $in_tmp;
    unlink $out_tmp;
    return ($status, $out);
}

sub get_foreground {
    my ($rc, $out) = run_cmd("lsappinfo front 2>/dev/null", undef, 4);
    my $asn = utf8_str($out);
    $asn =~ s/^\s+|\s+$//g;
    my ($app, $bid, $pid, $path) = ("", "", 0, "");
    if ($rc == 0 && $asn ne "") {
        my (undef, $info) = run_cmd("lsappinfo info -app " . sh_quote($asn), undef, 4);
        my $uinfo = utf8_str($info);
        $app = $1 if $uinfo =~ /^"([^"]+)"/m;
        $bid = $1 if $uinfo =~ /bundleID="([^"]+)"/;
        $path = $1 if $uinfo =~ /bundle path="([^"]+)"/;
        $pid = int($1) if $uinfo =~ /\bpid\s*=\s*(\d+)/;
    }
    return {
        ok => JSON::PP::true,
        platform => "macos",
        app => $app,
        bundle_id => $bid,
        pid => $pid,
        path => $path,
        title => $app,
        method => "lsappinfo",
    };
}

sub read_bundle_id {
    my ($plist) = @_;
    return "" unless -f $plist;
    if (open my $fh, '<:raw', $plist) {
        local $/;
        my $raw = <$fh> // "";
        close $fh;
        if ($raw =~ m{<key>CFBundleIdentifier</key>\s*<string>([^<]+)</string>}s) {
            return $1;
        }
    }
    my ($rc, $out) = run_cmd("/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' " . sh_quote($plist), undef, 2);
    if ($rc == 0) {
        chomp $out;
        return utf8_str($out);
    }
    return "";
}

sub get_apps {
    my @apps;
    for my $dir ("/Applications", "/System/Applications", "/System/Applications/Utilities") {
        next unless -d $dir;
        opendir(my $dh, $dir) or next;
        while (my $entry = readdir($dh)) {
            next unless $entry =~ /\.app$/;
            my $bid = read_bundle_id("$dir/$entry/Contents/Info.plist");
            (my $name = $entry) =~ s/\.app$//;
            push @apps, { name => $name, bundle_id => $bid, path => "$dir/$entry" };
        }
        closedir($dh);
    }
    @apps = sort { lc($a->{name}) cmp lc($b->{name}) } @apps;
    return { ok => JSON::PP::true, platform => "macos", count => scalar(@apps), apps => \@apps };
}

sub get_logs {
    my ($lines) = @_;
    $lines = 25 unless $lines && $lines > 0;
    $lines = 100 if $lines > 100;
    my $crashes = 0;
    my @crash_files;
    for my $cdir ("$ENV{HOME}/Library/Logs/DiagnosticReports", "/Library/Logs/DiagnosticReports") {
        next unless -d $cdir;
        opendir(my $dh, $cdir) or next;
        while (my $f = readdir($dh)) {
            next unless $f =~ /\.(crash|ips|hang)$/i;
            $crashes++;
            push @crash_files, $f if @crash_files < 10;
        }
        closedir($dh);
    }
    my @entries;
    for my $lf ("/var/log/system.log", "/var/log/install.log") {
        next unless -r $lf;
        my ($rc, $out) = run_cmd("tail -n $lines " . sh_quote($lf), undef, 3);
        if ($rc == 0 && $out ne "") {
            push @entries, grep { /\S/ } split /\r?\n/, utf8_str($out);
            last if @entries >= $lines;
        }
    }
    if (!@entries) {
        my ($rc, $out) = run_cmd("log show --last 1m --style compact 2>/dev/null | tail -n $lines", undef, 4);
        @entries = grep { /\S/ } split /\r?\n/, utf8_str($out) if $rc == 0;
    }
    return {
        ok => JSON::PP::true,
        platform => "macos",
        count => scalar(@entries),
        crashes => $crashes,
        crash_files => \@crash_files,
        entries => \@entries,
    };
}

sub get_processes {
    my (undef, $out) = run_cmd("ps -axo pid=,pcpu=,rss=,comm= | head -n 45", undef, 4);
    my @procs;
    for my $line (split /\r?\n/, utf8_str($out)) {
        if ($line =~ /^\s*(\d+)\s+([0-9.]+)\s+(\d+)\s+(.+?)\s*$/) {
            push @procs, { pid => int($1), cpu_pct => $2 + 0, mem_mb => int(($3 + 512) / 1024), name => $4 };
        }
    }
    return { ok => JSON::PP::true, platform => "macos", count => scalar(@procs), processes => \@procs };
}

sub get_network {
    my (undef, $out) = run_cmd("lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | head -n 30; netstat -anp tcp 2>/dev/null | grep -E 'LISTEN|ESTABLISHED' | head -n 25", undef, 4);
    my @lines = grep { /\S/ } split /\r?\n/, utf8_str($out);
    return { ok => JSON::PP::true, platform => "macos", count => scalar(@lines), connections => \@lines };
}

sub send_json {
    my ($client, $status, $obj) = @_;
    my $body = encode_json($obj);
    my $len = length($body);
    my $reason = $status == 200 ? "OK" : ($status == 400 ? "Bad Request" : ($status == 404 ? "Not Found" : "Error"));
    print $client "HTTP/1.1 $status $reason\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: $len\r\nConnection: close\r\n\r\n$body";
}

my $server = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1',
    LocalPort => $PORT,
    Proto     => 'tcp',
    Listen    => 32,
    ReuseAddr => 1,
) or die "Cannot bind 127.0.0.1:$PORT: $!\n";

while (my $client = $server->accept()) {
    eval {
        binmode($client, ':raw');
        my $req_line = <$client>;
        return unless defined $req_line;
        my ($method, $target) = $req_line =~ /^([A-Z]+)\s+(\S+)/;
        return unless $method && $target;
        my $content_len = 0;
        while (my $h = <$client>) {
            last if $h eq "\r\n" || $h eq "\n";
            $content_len = int($1) if $h =~ /^Content-Length:\s*(\d+)/i;
        }
        my $raw_body = "";
        if ($content_len > 0 && $content_len <= 12582912) {
            my $rem = $content_len;
            while ($rem > 0) {
                my $buf = "";
                my $n = read($client, $buf, $rem);
                last unless $n;
                $raw_body .= $buf;
                $rem -= $n;
            }
        }
        my ($path, $query) = split /\?/, $target, 2;
        $path =~ s{/+$}{};
        $path = '/' if $path eq '';
        my %qs;
        if (defined $query) {
            for my $kv (split /&/, $query) {
                my ($k, $v) = split /=/, $kv, 2;
                $qs{$k} = $v // "" if defined $k;
            }
        }
        my $body = ($raw_body ne '') ? (eval { decode_json($raw_body) } || {}) : {};

        if ($method eq 'GET' && ($path eq '/health' || $path eq '/')) {
            my (undef, $ver) = run_cmd("sw_vers -productVersion 2>/dev/null", undef, 3);
            chomp $ver;
            my (undef, $hn) = run_cmd("hostname 2>/dev/null", undef, 3);
            chomp $hn;
            send_json($client, 200, {
                ok => JSON::PP::true,
                platform => "macos",
                host => $hn || "Mac",
                user => $ENV{USER} || "darwin",
                pid => $$,
                port => $PORT,
                os_version => $ver || "macOS",
            });
        } elsif ($method eq 'GET' && $path eq '/foreground') {
            send_json($client, 200, get_foreground());
        } elsif ($method eq 'GET' && $path eq '/clipboard') {
            my ($rc, $out) = run_cmd("LANG=en_US.UTF-8 LC_CTYPE=UTF-8 pbpaste", undef, 4);
            send_json($client, 200, { ok => ($rc == 0 ? JSON::PP::true : JSON::PP::false), text => utf8_str($out) });
        } elsif ($method eq 'POST' && $path eq '/clipboard') {
            my $txt = defined $body->{text} ? $body->{text} : "";
            my $bytes = encode('UTF-8', $txt);
            my ($rc, $err) = run_cmd("LANG=en_US.UTF-8 LC_CTYPE=UTF-8 pbcopy", $bytes, 4);
            send_json($client, $rc == 0 ? 200 : 500, { ok => ($rc == 0 ? JSON::PP::true : JSON::PP::false), length => length($txt), ($rc != 0 ? (error => utf8_str($err)) : ()) });
        } elsif ($method eq 'POST' && $path eq '/launch') {
            my $url = $body->{url} // "";
            my $bid = $body->{bundle_id} // "";
            my $app = $body->{app} // "";
            my $cmd = $url ne "" ? ("open " . sh_quote($url))
                    : $bid ne "" ? ("open -b " . sh_quote($bid))
                    : $app ne "" ? ("open -a " . sh_quote($app))
                    : "";
            if ($cmd eq "") {
                send_json($client, 400, { ok => JSON::PP::false, error => "missing_app_or_url" });
            } else {
                my ($rc, $out) = run_cmd($cmd, undef, 6);
                send_json($client, $rc == 0 ? 200 : 500, { ok => ($rc == 0 ? JSON::PP::true : JSON::PP::false), launched => ($url || $bid || $app), output => utf8_str($out) });
            }
        } elsif ($method eq 'GET' && $path eq '/apps') {
            send_json($client, 200, get_apps());
        } elsif ($method eq 'GET' && $path eq '/logs') {
            send_json($client, 200, get_logs(int($qs{lines} || 25)));
        } elsif ($method eq 'GET' && $path eq '/processes') {
            send_json($client, 200, get_processes());
        } elsif ($method eq 'GET' && $path eq '/network') {
            send_json($client, 200, get_network());
        } elsif ($method eq 'POST' && $path eq '/exec') {
            my $cmd = $body->{command} // "";
            if ($cmd eq "") {
                send_json($client, 400, { ok => JSON::PP::false, error => "missing_command" });
            } else {
                my ($rc, $out) = run_cmd("/bin/zsh -lc " . sh_quote($cmd), undef, 15);
                send_json($client, 200, { ok => ($rc == 0 ? JSON::PP::true : JSON::PP::false), exit_code => $rc, stdout => utf8_str($out) });
            }
        } elsif ($method eq 'POST' && $path eq '/file/push') {
            my $rp = $body->{remote_path} // "";
            my $b64 = $body->{content_base64} // "";
            if ($rp eq "") {
                send_json($client, 400, { ok => JSON::PP::false, error => "missing_remote_path" });
            } else {
                my $raw = decode_base64($b64);
                my $dir = dirname($rp);
                make_path($dir) if $dir && !-d $dir;
                if (open my $fh, '>:raw', $rp) {
                    print $fh $raw;
                    close $fh;
                    send_json($client, 200, { ok => JSON::PP::true, remote_path => $rp, bytes => length($raw) });
                } else {
                    send_json($client, 500, { ok => JSON::PP::false, error => "write_failed: $!" });
                }
            }
        } elsif ($method eq 'POST' && $path eq '/file/pull') {
            my $rp = $body->{remote_path} // "";
            if ($rp eq "" || !-f $rp) {
                send_json($client, 404, { ok => JSON::PP::false, error => "file_not_found", remote_path => $rp });
            } elsif ((-s $rp) > 8388608) {
                send_json($client, 413, { ok => JSON::PP::false, error => "file_too_large", bytes => (-s $rp) });
            } elsif (open my $fh, '<:raw', $rp) {
                local $/;
                my $raw = <$fh> // "";
                close $fh;
                send_json($client, 200, { ok => JSON::PP::true, remote_path => $rp, bytes => length($raw), content_base64 => encode_base64($raw, '') });
            } else {
                send_json($client, 500, { ok => JSON::PP::false, error => "read_failed: $!" });
            }
        } else {
            send_json($client, 404, { ok => JSON::PP::false, error => "not_found", path => $path });
        }
    };
    if ($@) {
        eval { send_json($client, 500, { ok => JSON::PP::false, error => "$@" }); };
    }
    close($client);
}
