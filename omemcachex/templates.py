from __future__ import annotations

from typing import Dict, Tuple

TEMPLATE_MEMCACHED_CONF = """# ── OMemcacheX hardened baseline — /etc/memcached.conf (memcached 1.6+) ──
# Loopback only (add a private address only behind a firewall)
-l 127.0.0.1,::1
-p 11211
# Disable UDP (CVE-2018-1000115 amplification)
-U 0
# Unprivileged service account
-u memcache
# Explicit memory / connection budget
-m 512
-c 2048
-t 4
-R 20
-I 1m
# Authentication: ASCII authfile (0600, owned by memcache) — or use -S for SASL
-Y /etc/memcached/authfile
# Dangerous admin commands off
-F
-X
-W
# Reap idle clients
-o idle_timeout=600
# TLS (uncomment when crossing hosts)
# -Z
# -o ssl_chain_cert=/etc/memcached/tls/chain.pem,ssl_key=/etc/memcached/tls/key.pem,ssl_min_version=tlsv1.2
# Logging: errors only (never -vv in production)
-P /run/memcached/memcached.pid
"""

TEMPLATE_VARNISH_DEFAULT = """# ── OMemcacheX hardened baseline — /etc/default/varnish or unit drop-in ──
# systemd: /etc/systemd/system/varnish.service.d/override.conf
[Service]
ExecStart=
ExecStart=/usr/sbin/varnishd -F \\
  -a :6081 \\
  -a proxy=127.0.0.1:8443,PROXY \\
  -T localhost:6082 \\
  -S /etc/varnish/secret \\
  -j unix,user=vcache,ccgroup=varnish \\
  -f /etc/varnish/default.vcl \\
  -s malloc,1g \\
  -r cc_command,vcc_allow_inline_c,vcc_unsafe_path \\
  -p vcc_allow_inline_c=off \\
  -p vcc_unsafe_path=off \\
  -p timeout_idle=5 \\
  -p http_req_hdr_len=8k -p http_resp_hdr_len=8k -p http_req_size=32k
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
# Secret: head -c 64 /dev/urandom > /etc/varnish/secret && chmod 0600 /etc/varnish/secret
"""

TEMPLATE_VCL = """vcl 4.1;
# ── OMemcacheX hardened baseline default.vcl ──
import std;
backend default {
    .host = "127.0.0.1";
    .port = "8080";
    .probe = { .url = "/healthz"; .interval = 5s; .timeout = 2s; .window = 5; .threshold = 3; }
}
acl purge {
    "127.0.0.1";
    "::1";
}
sub vcl_recv {
    unset req.http.proxy;                       # httpoxy
    unset req.http.X-Forwarded-Host;            # unkeyed header poisoning
    unset req.http.X-Original-URL;
    if (req.method == "PURGE" || req.method == "BAN") {
        if (!client.ip ~ purge) {
            return (synth(405, "Not allowed"));
        }
        if (req.method == "BAN") {
            ban("req.http.host == " + req.http.host + " && req.url ~ ^" + req.url);
            return (synth(200, "Banned"));
        }
        return (purge);
    }
    if (req.http.upgrade ~ "(?i)websocket") {
        return (pipe);
    }
    if (req.method != "GET" && req.method != "HEAD") {
        return (pass);
    }
    if (req.http.Authorization || req.http.Cookie ~ "(?i)(session|auth|token)") {
        return (pass);
    }
}
sub vcl_pipe {
    if (req.http.upgrade) {
        set bereq.http.upgrade = req.http.upgrade;
        set bereq.http.connection = req.http.connection;
    } else {
        set bereq.http.connection = "close";
    }
}
sub vcl_hash {
    hash_data(req.url);
    if (req.http.host) {
        hash_data(req.http.host);
    } else {
        hash_data(server.ip);
    }
    return (lookup);
}
sub vcl_backend_response {
    if (beresp.http.Set-Cookie || beresp.http.Cache-Control ~ "(?i)private|no-store|no-cache") {
        set beresp.uncacheable = true;
        set beresp.ttl = 120s;
        return (deliver);
    }
    set beresp.grace = 1h;
}
sub vcl_deliver {
    unset resp.http.Via;
    unset resp.http.X-Varnish;
    unset resp.http.Server;
    unset resp.http.X-Powered-By;
}
"""

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "1": ("memcached.conf", TEMPLATE_MEMCACHED_CONF),
    "2": ("varnishd flags / unit", TEMPLATE_VARNISH_DEFAULT),
    "3": ("default.vcl", TEMPLATE_VCL),
}

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════
