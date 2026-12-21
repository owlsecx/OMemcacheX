from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Set

from .audit_engine import audit_targets
from .classify import discover
from .colours import C, color
from .config_store import CONFIG
from .context import Ctx
from .rendering import render_score
from .scoring import grade_color
from .templates import TEMPLATE_MEMCACHED_CONF, TEMPLATE_VCL
from .ui_primitives import err, info, ok, print_header

_DEMO_MC_VULN = """# OMemcacheX demo — deliberately insecure /etc/memcached.conf
-d
-m 0
-p 11211
-U 11211
-u root
-l 0.0.0.0
-c 200000
-R 1000
-I 64m
-A
-vv
-r
-a 777
-o no_maxconns_fast
-o ext_path=/tmp/extstore:1g
--bogus-flag
"""

_DEMO_MC_SYSCONFIG = """# demo /etc/sysconfig/memcached
PORT="11211"
USER="memcached"
MAXCONN="1024"
CACHESIZE="64"
OPTIONS="-l 203.0.113.10 -Z -o ssl_min_version=tlsv1.1,ssl_chain_cert=/etc/memcached/chain.pem"
"""

_DEMO_MC_STATS = """STAT version 1.4.25
STAT maxbytes 67108864
STAT maxconns 1024
STAT tcpport 11211
STAT udpport 11211
STAT inter NULL
STAT domain_socket NULL
STAT umask 700
STAT auth_enabled_sasl no
STAT item_size_max 1048576
STAT maxconns_fast no
STAT flush_enabled yes
END
"""

_DEMO_MC_UNIT = """[Unit]
Description=memcached daemon (demo)

[Service]
User=root
EnvironmentFile=-/etc/sysconfig/memcached
ExecStart=/usr/bin/memcached -s /tmp/memcached.sock -a 0777 -m 64 -c 1024 $OPTIONS

[Install]
WantedBy=multi-user.target
"""

_DEMO_VD_DEFAULT = """# demo /etc/default/varnish
START=yes
DAEMON_OPTS="-a :6081,PROXY -T 0.0.0.0:6082 -f /etc/varnish/default.vcl -S /etc/varnish/secret \\
  -j none -d -s malloc -p vcc_allow_inline_c=on -p vcc_unsafe_path=on \\
  -p feature=+esi_disable_xml_check,+esi_ignore_https -p http_resp_hdr_len=1M \\
  -p debug=+syncvsl -p syslog_cli_traffic=off -p timeout_idle=3600 -M 198.51.100.7:6083"
"""

_DEMO_VD_SECRET = "varnish\n"

_DEMO_VCL_VULN = """# OMemcacheX demo — deliberately insecure VCL (Varnish 3 style header missing)
import std;
backend default {
    .host = "93.184.216.34";
    .port = "80";
}
acl purge {
    "0.0.0.0"/0;
    "cache-admin.example.com";
}
acl trusted {
    "8.0.0.0"/8;
}
sub vcl_recv {
    if (req.method == "PURGE") {
        return (purge);
    }
    if (req.method == "BAN") {
        if (std.ip(req.http.X-Forwarded-For, "0.0.0.0") ~ trusted) {
            ban("obj.http.x-tag ~ " + req.http.X-Ban-Tag);
            return (synth(200, "Banned"));
        }
    }
    if (req.http.X-Refresh) {
        set req.hash_always_miss = true;
    }
    if (req.http.Authorization != "Basic YWRtaW46c2VjcmV0") {
        std.log("auth=" + req.http.Authorization);
    }
    if (req.method == "POST") {
        return (hash);
    }
    set req.backend_hint = default;
    unset req.http.Cookie;
    return (pipe);
}
sub vcl_hash {
    hash_data(req.url);
    return (lookup);
}
sub vcl_backend_response {
    set beresp.ttl = 3650d;
    set beresp.grace = 30d;
    set beresp.do_esi = true;
    return (deliver);
}
sub vcl_deliver {
    set resp.http.X-Backend = beresp.backend.name;
    set resp.http.X-Host = req.http.X-Forwarded-Host;
}
sub vcl_synth {
    synthetic("<h1>Error</h1><p>" + req.url + "</p>");
    return (deliver);
}
sub inline_c {
    C{ system("id"); }C
}
"""

_DEMO_MC_HARD = TEMPLATE_MEMCACHED_CONF
_DEMO_VCL_HARD = TEMPLATE_VCL
_DEMO_VD_HARD = """# demo hardened /etc/default/varnish
DAEMON_OPTS="-a 127.0.0.1:6081 -T localhost:6082 -S /etc/varnish/secret \\
  -j unix,user=vcache,ccgroup=varnish -f /etc/varnish/default.vcl -s malloc,1g \\
  -r cc_command,vcc_allow_inline_c,vcc_unsafe_path -p timeout_idle=5"
"""

_DEMO_EXPECT_VULN: Set[str] = {
    "MCX-002", "MCX-004", "MCX-010", "MCX-030", "MCX-032", "MCX-040", "MCX-041", "MCX-042",
    "MCX-043", "MCX-044", "MCX-050", "MCX-051", "MCX-052", "MCX-054", "MCX-060", "MCX-064",
    "MCX-066", "MCX-003", "MCX-021", "MCX-022", "MCX-001", "VER-001", "MCX-065",
    "MCX-063", "MCX-013", "MCX-012", "MCX-061", "MCX-011",
    "VNX-001", "VNX-006", "VNX-007", "VNX-009", "VNX-010", "VNX-013", "VNX-014", "VNX-015",
    "VNX-016", "VNX-017", "VNX-018", "VNX-020", "VNX-022", "VNX-023", "VNX-024", "VNX-025",
    "VNX-027",
    "VCL-001", "VCL-002", "VCL-003", "VCL-005", "VCL-006", "VCL-007", "VCL-008", "VCL-009",
    "VCL-012", "VCL-014", "VCL-015", "VCL-016", "VCL-017", "VCL-018", "VCL-019", "VCL-020",
    "VCL-021", "VCL-022", "VCL-023", "VCL-030", "VCL-031", "VCL-032", "VCL-033", "VCL-034",
    "VCL-035", "VCL-036", "VCL-040", "VCL-042",
}

def _demo_write(base: Path, rel: str, text: str, mode: int = 0o644) -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def build_demo_tree(base: Path, hardened: bool) -> None:
    if hardened:
        _demo_write(base, "etc/memcached.conf", _DEMO_MC_HARD)
        _demo_write(base, "etc/memcached/authfile",
                    "cacheapp:Vq9!xR2#mT7$wL4@pZ8^nC1&kD6*hJ3%\n", 0o600)
        _demo_write(base, "etc/default/varnish", _DEMO_VD_HARD)
        _demo_write(base, "etc/varnish/secret",
                    "3f9c1a7e5b2d8046c9e1f7a3b5d20c4e8a6f1b3d5c7e9a0b2d4f6a8c0e1b3d5f7\n", 0o600)
        _demo_write(base, "etc/varnish/default.vcl", _DEMO_VCL_HARD)
        return
    _demo_write(base, "etc/memcached.conf", _DEMO_MC_VULN, 0o666)
    _demo_write(base, "etc/sysconfig/memcached", _DEMO_MC_SYSCONFIG)
    _demo_write(base, "etc/systemd/system/memcached.service", _DEMO_MC_UNIT)
    _demo_write(base, "etc/memcached/authfile", "app:changeme\n", 0o644)
    _demo_write(base, "etc/memcached/stats-settings.stats", _DEMO_MC_STATS)
    _demo_write(base, "etc/default/varnish", _DEMO_VD_DEFAULT)
    _demo_write(base, "etc/varnish/secret", _DEMO_VD_SECRET, 0o644)
    _demo_write(base, "etc/varnish/default.vcl", _DEMO_VCL_VULN)

def run_demo(verbose: bool = True) -> int:
    """Self-test: vulnerable tree must trigger every expected rule; hardened tree must be clean."""
    rc = 0
    with tempfile.TemporaryDirectory(prefix="omemcachex-demo-") as td:
        vroot, hroot = Path(td) / "vuln", Path(td) / "hard"
        build_demo_tree(vroot, False)
        build_demo_tree(hroot, True)
        # add a -Y reference so the authfile checks run on the vulnerable tree
        with open(vroot / "etc/memcached.conf", "a", encoding="utf-8") as fh:
            fh.write("-Y /etc/memcached/authfile\n")
        old = dict(CONFIG)
        CONFIG["show_secrets"] = False
        try:
            vctx, hctx = Ctx(str(vroot)), Ctx(str(hroot))
            vfiles = discover(vroot) + [vroot / "etc/memcached/stats-settings.stats"]
            vres = audit_targets(vfiles, vctx)
            hres = audit_targets(discover(hroot), hctx)
        finally:
            CONFIG.clear(); CONFIG.update(old)
    got = {f["rule"] for r in vres["reports"] for f in r["findings"]}
    missing = sorted(_DEMO_EXPECT_VULN - got)
    bad_hard = [f for r in hres["reports"] for f in r["findings"]
                if f["severity"] in ("critical", "high", "medium")]
    leaked = [f for r in vres["reports"] for f in r["findings"]
              if "changeme" in f["evidence"] or "YWRtaW46c2VjcmV0" in f["evidence"]]
    if verbose:
        print_header("OMemcacheX self-test — vulnerable tree")
        for r in vres["reports"]:
            sc = r["score"]
            print(f"  {color(r['target'], C.CYAN):<50} {r['kind_label']:<28} "
                  f"{color(sc['grade'], grade_color(sc['grade']))} ({sc['score']})  "
                  f"{len(r['findings'])} findings")
        render_score(vres["overall"], "Vulnerable overall")
        print_header("OMemcacheX self-test — hardened tree")
        for r in hres["reports"]:
            sc = r["score"]
            print(f"  {color(r['target'], C.CYAN):<50} {r['kind_label']:<28} "
                  f"{color(sc['grade'], grade_color(sc['grade']))} ({sc['score']})")
        render_score(hres["overall"], "Hardened overall")
        print()
        info("Expected detections: " + str(len(_DEMO_EXPECT_VULN)) + "   triggered: " +
             str(len(got & _DEMO_EXPECT_VULN)))
    if missing:
        rc = 3
        err("Missed expected detections: " + ", ".join(missing))
    if bad_hard:
        rc = 3
        for f in bad_hard:
            err("Hardened baseline flagged: " + f["rule"] + " " + f["title"] + " — " + f["evidence"])
    if leaked:
        rc = 3
        err("Secret leaked unmasked in evidence: " + leaked[0]["rule"])
    if rc == 0:
        ok("Self-test passed — all expected detections fired, hardened baseline clean, "
           "secrets masked.")
    return rc

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════
