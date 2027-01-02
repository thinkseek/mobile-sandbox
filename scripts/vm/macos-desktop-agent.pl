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
my $AGENT_TOKEN = $ENV{VM_AGENT_TOKEN} // "";
if ($AGENT_TOKEN eq '') {
    my $tok_file = $ENV{VM_AGENT_TOKEN_FILE} // (($ENV{HOME} || "/Users/darwin") . "/.vm-agent-token");
    if (-f $tok_file && open my $tfh, '<', $tok_file) {
        local $/ = undef;
        $AGENT_TOKEN = <$tfh> // "";
        close $tfh;
        $AGENT_TOKEN =~ s/^\s+|\s+$//g;
    }
}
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
        if (ref($cmd) eq 'ARRAY') {
            exec(@$cmd);
        } else {
            exec('/bin/sh', '-c', $cmd);
        }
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
        select(undef, undef, undef, 0.003);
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
    # Single lsappinfo invocation (was 2 separate forks ~650ms -> ~250ms).
    my ($rc, $info) = run_cmd("lsappinfo info -only name -only bundleid -only pid -only bundlepath -app \$(lsappinfo front) 2>/dev/null", undef, 4);
    my ($app, $bid, $pid, $path) = ("", "", 0, "");
    if ($rc == 0) {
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

my $APPS_CACHE = undef;
my $APPS_CACHE_AT = 0;

sub get_apps {
    my $now = time();
    if ($APPS_CACHE && ($now - $APPS_CACHE_AT) < 15) {
        return $APPS_CACHE;
    }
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
    $APPS_CACHE = { ok => JSON::PP::true, platform => "macos", count => scalar(@apps), apps => \@apps };
    $APPS_CACHE_AT = $now;
    return $APPS_CACHE;
}

my $WINS_CACHE = undef;
my $WINS_CACHE_AT = 0;
my $WINS_REFRESH_PID = 0;
my $WINS_TMP = "/tmp/.ms-agent-wins-$PORT.json";

sub _spawn_windows_refresh {
    if ($WINS_REFRESH_PID > 0) {
        my $w = waitpid($WINS_REFRESH_PID, 1);
        if ($w == 0 && kill(0, $WINS_REFRESH_PID)) {
            return;
        }
        $WINS_REFRESH_PID = 0;
    }
    my $jxa = 'ObjC.import("CoreGraphics"); ObjC.import("Foundation");'
            . ' var raw = $.CGWindowListCopyWindowInfo($.kCGWindowListOptionOnScreenOnly, 0);'
            . ' var arr = ObjC.deepUnwrap(ObjC.castRefToObject(raw)) || [];'
            . ' var out = [];'
            . ' for (var i = 0; i < arr.length && out.length < 40; i++) {'
            . '   var w = arr[i]; var b = w.kCGWindowBounds || {};'
            . '   var bw = Math.round(b.Width || 0), bh = Math.round(b.Height || 0);'
            . '   if (bw <= 2 || bh <= 2) continue;'
            . '   var layer = w.kCGWindowLayer || 0;'
            . '   if (layer < 0 || layer > 25) continue;'
            . '   var bx = Math.round(b.X || 0), by = Math.round(b.Y || 0);'
            . '   out.push({ owner: String(w.kCGWindowOwnerName || ""), pid: w.kCGWindowOwnerPID || 0,'
            . '     name: String(w.kCGWindowName || ""), layer: layer,'
            . '     x: bx, y: by, w: bw, h: bh, cx: Math.round(bx + bw/2), cy: Math.round(by + bh/2) });'
            . ' }'
            . ' JSON.stringify(out);';
    my $pid = fork();
    return unless defined $pid;
    if ($pid == 0) {
        open(STDIN, '<', '/dev/null');
        open(STDOUT, '>', "$WINS_TMP.new");
        open(STDERR, '>', '/dev/null');
        my $rc = system('/usr/bin/osascript', '-l', 'JavaScript', '-e', $jxa);
        rename("$WINS_TMP.new", $WINS_TMP) if $rc == 0 && -s "$WINS_TMP.new";
        exit 0;
    }
    $WINS_REFRESH_PID = $pid;
}

sub get_windows {
    my ($fresh) = @_;
    # Reap any finished async refreshers without blocking
    1 while waitpid(-1, 1) > 0;
    if (-f $WINS_TMP) {
        my $mt = (stat($WINS_TMP))[9] || 0;
        if ($mt > $WINS_CACHE_AT && open my $fh, '<:raw', $WINS_TMP) {
            local $/;
            my $raw = <$fh> // "";
            close $fh;
            my $arr = ($raw =~ /\[/) ? eval { decode_json($raw) } : undef;
            if (ref($arr) eq 'ARRAY') {
                $WINS_CACHE = { ok => JSON::PP::true, platform => "macos", count => scalar(@$arr), windows => $arr };
                $WINS_CACHE_AT = $mt;
            }
        }
    }
    my $now = time();
    if (!$fresh && $WINS_CACHE) {
        _spawn_windows_refresh() if ($now - $WINS_CACHE_AT) >= 3;
        return $WINS_CACHE;
    }
    my $jxa = 'ObjC.import("CoreGraphics"); ObjC.import("Foundation");'
            . ' var raw = $.CGWindowListCopyWindowInfo($.kCGWindowListOptionOnScreenOnly, 0);'
            . ' var arr = ObjC.deepUnwrap(ObjC.castRefToObject(raw)) || [];'
            . ' var out = [];'
            . ' for (var i = 0; i < arr.length && out.length < 40; i++) {'
            . '   var w = arr[i]; var b = w.kCGWindowBounds || {};'
            . '   var bw = Math.round(b.Width || 0), bh = Math.round(b.Height || 0);'
            . '   if (bw <= 2 || bh <= 2) continue;'
            . '   var layer = w.kCGWindowLayer || 0;'
            . '   if (layer < 0 || layer > 25) continue;'
            . '   var bx = Math.round(b.X || 0), by = Math.round(b.Y || 0);'
            . '   out.push({ owner: String(w.kCGWindowOwnerName || ""), pid: w.kCGWindowOwnerPID || 0,'
            . '     name: String(w.kCGWindowName || ""), layer: layer,'
            . '     x: bx, y: by, w: bw, h: bh, cx: Math.round(bx + bw/2), cy: Math.round(by + bh/2) });'
            . ' }'
            . ' JSON.stringify(out);';
    my ($rc, $out) = run_cmd(['/usr/bin/osascript', '-l', 'JavaScript', '-e', $jxa], undef, 4);
    my $wins = ($rc == 0 && $out =~ /\[/) ? (eval { decode_json($out) } || []) : [];
    $WINS_CACHE = { ok => JSON::PP::true, platform => "macos", count => scalar(@$wins), windows => $wins };
    $WINS_CACHE_AT = $now;
    return $WINS_CACHE;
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
    my $fetch_n = $lines + 5;
    my ($lrc, $lout) = run_cmd("/usr/bin/log show --last 1m --style compact 2>/dev/null | tail -n $fetch_n", undef, 5);
    if ($lrc == 0 && $lout ne "") {
        @entries = grep {
            /\S/
            && $_ !~ /^\s*Timestamp\s+Ty\b/
            && $_ !~ /^\s*Filtering the log data\b/
        } split /\r?\n/, utf8_str($lout);
    }
    if (!@entries) {
        for my $lf ("/var/log/system.log", "/var/log/install.log") {
            next unless -r $lf;
            my ($rc, $out) = run_cmd("tail -n $lines " . sh_quote($lf), undef, 3);
            if ($rc == 0 && $out ne "") {
                push @entries, grep { /\S/ } split /\r?\n/, utf8_str($out);
                last if @entries >= $lines;
            }
        }
    }
    if (@entries > $lines) {
        @entries = @entries[-$lines..-1];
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
    my (undef, $out) = run_cmd("ps -axo pid=,pcpu=,rss=,comm= -m | head -n 250", undef, 4);
    my @procs;
    for my $line (split /\r?\n/, utf8_str($out)) {
        if ($line =~ /^\s*(\d+)\s+([0-9.]+)\s+(\d+)\s+(.+?)\s*$/) {
            push @procs, { pid => int($1), cpu_pct => $2 + 0, mem_mb => int(($3 + 512) / 1024), name => $4 };
        }
    }
    return { ok => JSON::PP::true, platform => "macos", count => scalar(@procs), processes => \@procs };
}

sub get_network {
    my (undef, $out) = run_cmd("/usr/sbin/lsof -nP -iTCP 2>/dev/null | tail -n +2 | head -n 40", undef, 4);
    my @lines = grep { /\S/ } split /\r?\n/, utf8_str($out);
    if (!@lines) {
        my (undef, $ns) = run_cmd("/usr/sbin/netstat -anp tcp 2>/dev/null | grep -E 'LISTEN|ESTABLISHED' | head -n 30", undef, 4);
        @lines = grep { /\S/ } split /\r?\n/, utf8_str($ns);
    }
    return { ok => JSON::PP::true, platform => "macos", count => scalar(@lines), connections => \@lines };
}

sub send_json {
    my ($client, $status, $obj) = @_;
    my $body = encode_json($obj);
    my $len = length($body);
    my $reason = $status == 200 ? "OK"
               : $status == 400 ? "Bad Request"
               : $status == 401 ? "Unauthorized"
               : $status == 403 ? "Forbidden"
               : $status == 404 ? "Not Found"
               : $status == 413 ? "Payload Too Large"
               : "Error";
    print $client "HTTP/1.1 $status $reason\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: $len\r\nConnection: close\r\n\r\n$body";
}

# Cache static host/OS info once at startup so /health responds in ~2ms instead of 650ms.
my (undef, $CACHED_OS_VER) = run_cmd(['/usr/bin/sw_vers', '-productVersion'], undef, 3);
chomp($CACHED_OS_VER //= "macOS");
my (undef, $CACHED_HOSTNAME) = run_cmd(['/bin/hostname'], undef, 3);
chomp($CACHED_HOSTNAME //= "Mac");
# Pre-warm native CGWindowList cache in background right after boot.
_spawn_windows_refresh();

my $server = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1',
    LocalPort => $PORT,
    Proto     => 'tcp',
    Listen    => 32,
    ReuseAddr => 1,
) or die "Cannot bind 127.0.0.1:$PORT: $!\n";

while (my $client = $server->accept()) {
    eval {
        my $peer = $client->peerhost() // "";
        if ($peer ne '127.0.0.1' && $peer ne '10.0.2.2' && $peer ne '::1') {
            send_json($client, 403, { ok => JSON::PP::false, error => "forbidden_peer", peer => $peer });
            return;
        }
        binmode($client, ':raw');
        my $req_line = <$client>;
        return unless defined $req_line;
        my ($method, $target) = $req_line =~ /^([A-Z]+)\s+(\S+)/;
        return unless $method && $target;
        my $content_len = 0;
        my $req_token = "";
        while (my $h = <$client>) {
            last if $h eq "\r\n" || $h eq "\n";
            $content_len = int($1) if $h =~ /^Content-Length:\s*(\d+)/i;
            if ($h =~ /^X-Agent-Token:\s*(.+?)\r?\n?$/i) { $req_token = $1; $req_token =~ s/^\s+|\s+$//g; }
        }
        my ($path, $query) = split /\?/, $target, 2;
        $path =~ s{/+$}{};
        $path = '/' if $path eq '';
        if ($AGENT_TOKEN ne '' && $path ne '/' && $path ne '/health') {
            my $diff = length($req_token) ^ length($AGENT_TOKEN);
            for (my $i = 0; $i < length($AGENT_TOKEN) && $i < length($req_token); $i++) {
                $diff |= ord(substr($req_token, $i, 1)) ^ ord(substr($AGENT_TOKEN, $i, 1));
            }
            if ($diff != 0) {
                send_json($client, 401, { ok => JSON::PP::false, error => "unauthorized" });
                return;
            }
        }
        if ($content_len > 12582912) {
            send_json($client, 413, { ok => JSON::PP::false, error => "body_too_large" });
            return;
        }
        my $raw_body = "";
        if ($content_len > 0) {
            my $rem = $content_len;
            while ($rem > 0) {
                my $buf = "";
                my $n = read($client, $buf, $rem);
                last unless $n;
                $raw_body .= $buf;
                $rem -= $n;
            }
        }
        my %qs;
        if (defined $query) {
            for my $kv (split /&/, $query) {
                my ($k, $v) = split /=/, $kv, 2;
                $qs{$k} = $v // "" if defined $k;
            }
        }
        my $body = ($raw_body ne '') ? (eval { decode_json($raw_body) } || {}) : {};

        if ($method eq 'GET' && ($path eq '/health' || $path eq '/')) {
            send_json($client, 200, {
                ok => JSON::PP::true,
                platform => "macos",
                host => $CACHED_HOSTNAME || "Mac",
                user => $ENV{USER} || "darwin",
                pid => $$,
                port => $PORT,
                auth => ($AGENT_TOKEN ne '' ? JSON::PP::true : JSON::PP::false),
                os_version => $CACHED_OS_VER || "macOS",
            });
        } elsif ($method eq 'GET' && $path eq '/foreground') {
            send_json($client, 200, get_foreground());
        } elsif ($method eq 'GET' && $path eq '/windows') {
            send_json($client, 200, get_windows($qs{fresh} ? 1 : 0));
        } elsif ($method eq 'GET' && $path eq '/clipboard') {
            local $ENV{LANG} = 'en_US.UTF-8';
            local $ENV{LC_CTYPE} = 'UTF-8';
            my ($rc, $out) = run_cmd(['/usr/bin/pbpaste'], undef, 4);
            send_json($client, 200, { ok => ($rc == 0 ? JSON::PP::true : JSON::PP::false), text => utf8_str($out) });
        } elsif ($method eq 'POST' && $path eq '/clipboard') {
            local $ENV{LANG} = 'en_US.UTF-8';
            local $ENV{LC_CTYPE} = 'UTF-8';
            my $txt = defined $body->{text} ? $body->{text} : "";
            my $bytes = encode('UTF-8', $txt);
            my ($rc, $err) = run_cmd(['/usr/bin/pbcopy'], $bytes, 4);
            send_json($client, $rc == 0 ? 200 : 500, { ok => ($rc == 0 ? JSON::PP::true : JSON::PP::false), length => length($txt), ($rc != 0 ? (error => utf8_str($err)) : ()) });
        } elsif ($method eq 'POST' && $path eq '/launch') {
            my $url = $body->{url} // "";
            my $bid = $body->{bundle_id} // "";
            my $app = $body->{app} // "";
            my $argv = $url ne "" ? ['/usr/bin/open', $url]
                     : $bid ne "" ? ['/usr/bin/open', '-b', $bid]
                     : $app ne "" ? ['/usr/bin/open', '-a', $app]
                     : undef;
            if (!$argv) {
                send_json($client, 400, { ok => JSON::PP::false, error => "missing_app_or_url" });
            } else {
                my ($rc, $out) = run_cmd($argv, undef, 6);
                _spawn_windows_refresh() if $rc == 0;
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
                send_json($client, 200, { ok => ($rc == 0 ? JSON::PP::true : JSON::PP::false), exitCode => $rc, exit_code => $rc, stdout => utf8_str($out), stderr => "" });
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
