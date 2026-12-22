<h1 align="center">🦉 OMemcacheX</h1>

<p align="center"><b>Memcached & Varnish Cache Hardening Auditor</b><br/>
Memcached flags · SASL · TLS · UDP amplification · Varnish admin CLI · secret · jail · VCL ACLs · CWE · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit cache configurations only on hosts you own or
> are permitted to assess. OMemcacheX is read-only and never connects to a
> running Memcached or Varnish instance.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OMemcacheX audits **Memcached** and **Varnish** caches **off disk**. Stdlib
parsers read Memcached (`memcached.conf`, `sysconfig`, systemd units, `stats`
output) and Varnish (`varnishd` daemon options, units) plus **VCL** (with brace
matching and comment/string masking). A catalogue of rules then covers Memcached
**network exposure** and **UDP amplification**, **SASL**, **TLS**, **privilege**
and **resource** limits and dangerous commands; Varnish **admin-CLI** binding,
**secret-file** strength and **jail**; and VCL **ACLs**, **cache poisoning**,
**sensitive-header** handling and risky code. Findings map to **CWE** and **MITRE
ATT&CK** with severity, **file:line** evidence and remediation, carry a score and
grade, and export to TXT, Markdown, JSON, CSV and SARIF with CI gating.

## 💭 Why I built this

An open Memcached on `0.0.0.0/UDP` is a classic reflection-amplification source,
and Varnish adds its own traps: an admin CLI on a public interface, a world-
readable secret, a VCL that answers `PURGE` from any ACL or leaks the
`Authorization` header into the cache key. Memcached args, sysconfig, units, VCL
syntax — each is parsed differently. I wanted one offline tool that reads them
the way the daemons do, knows the full checklist for both caches, maps each gap
to CWE/ATT&CK, and emits SARIF for CI — without ever touching a live service.

## ✨ Features

- **Memcached** — `memcached.conf` / sysconfig / unit / `stats` parsing; exposure, UDP amplification, SASL, TLS, privilege, resources, commands, version
- **Varnish** — `varnishd` options / units; admin-CLI binding, secret strength, jail, feature flags, version
- **VCL** — brace-aware parser; ACLs, cache poisoning, sensitive-header handling, risky code
- **Discovery** — audit files, or discover configs under a root / this host, with type auto-classification
- **Mapping** — CWE + MITRE ATT&CK, severity, file:line evidence, remediation, secret masking
- **Score & grade**, CI gating (`--min-severity` / `--fail-on`), `--demo` self-test, hardened `--template`
- Export: **TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI

## 📥 Install

```bash
git clone https://github.com/owlsecx/OMemcacheX.git
cd OMemcacheX
pip install .          # installs the `OMemcacheX` command
# or: python3 -m omemcachex
```

## 🚀 Usage

```bash
OMemcacheX                                             # interactive menu
OMemcacheX -c /etc/memcached.conf                       # audit (auto-classified)
OMemcacheX -c /etc/varnish/default.vcl --type vcl
OMemcacheX --root /mnt/image --scan                     # discover & audit under a root
OMemcacheX -c /etc/memcached.conf --sarif -o mcx.sarif --min-severity medium --fail-on high
OMemcacheX --list-rules | --explain MCX-001 | --template memcached | --demo
```

Exit codes: `0` ok · `1` error · `2` `--fail-on` threshold reached · `3` demo self-test failed.

## 🗂️ Project layout

A Python package (`omemcachex/`): `colours`, `ui_primitives`, `constants`,
`config_store`, `finding_model`, `rule_registry`, `finding`, `context`,
`helpers`, `memcached_model`, `memcached_checks`, `varnish_model`,
`varnish_checks`, `vcl_model`, `vcl_checks`, `classify`, `scoring`,
`audit_engine`, `rendering`, `exports`, `templates`, `demo`, `interactive`,
`cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OMemcacheX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
