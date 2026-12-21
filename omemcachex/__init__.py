# OMemcacheX — Memcached & Varnish Cache Hardening Auditor
# Audits Memcached and Varnish caches off disk (read-only): stdlib parsers read
# memcached.conf / sysconfig / systemd units / stats output, Varnish varnishd
# daemon options / units, and VCL (with brace matching and comment/string
# masking). Rules cover Memcached network exposure and UDP amplification, SASL,
# TLS, privilege and resource limits, dangerous commands; Varnish admin CLI
# binding, secret-file strength and jail; and VCL ACLs, cache poisoning,
# sensitive-header handling and risky code. Findings map to CWE + MITRE ATT&CK
# with file:line evidence, a score and grade, and TXT / MD / JSON / CSV / SARIF
# export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
