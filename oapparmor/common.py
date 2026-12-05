#!/usr/bin/env python3
# ============================================================
#           OAppArmor — Offline AppArmor Profile Auditor
#     Parse | Modes | Flags | File Rules | Exec Transitions
#   Capabilities | Network | Mount | D-Bus | Coverage | SARIF
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0.0  — Professional Edition
#   License : MIT
#   Python  : 3.8+
#
#   Changelog v1.0.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Tolerant AppArmor policy parser — profiles, hats,
#          child profiles, flags, include / include if exists,
#          abi, alias, variables (@{VAR}), conditionals, and
#          every rule class: file, capability, network, mount,
#          remount, umount, pivot_root, ptrace, signal, dbus,
#          unix, change_profile, rlimit, userns, io_uring, mqueue
#   [NEW]  Offline scan of /etc/apparmor.d under any --root
#          (mounted images, backups, container rootfs)
#   [NEW]  Variable expansion from tunables/ with sane defaults
#   [NEW]  AppArmor-glob → regex engine with deny-precedence
#          evaluation of sensitive targets (/proc/*/mem, shadow…)
#   [NEW]  45+ detection rules mapped to CWE + MITRE ATT&CK
#          with severity, rationale and concrete remediation
#   [NEW]  Disabled (disable/) and force-complain detection
#   [NEW]  High-risk binary coverage check (known list)
#   [NEW]  Per-profile score + overall A+…F grade
#   [NEW]  Reports: TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  CI gate: --fail-on SEVERITY, --min-severity filter
#   [NEW]  --demo self-test with synthetic weak/hardened tree
#   [NEW]  Read-only by design — never modifies policy
# ============================================================
#
#   MIT License — Copyright (c) 2026 khaled.s.haddad (owlsec.org)
#   Permission is granted, free of charge, to use, copy, modify,
#   merge, publish and distribute this software, provided the
#   copyright notice is kept. Provided "AS IS", without warranty.
# ============================================================

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple



__version__ = "1.0.0"


__author__  = "khaled.s.haddad"


__website__ = "owlsec.org"



# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OAppArmor"


_CONFIG_FILE  = _APP_DIR / "config.json"



_DEFAULT_CONFIG: Dict[str, Any] = {
    "root":              "/",
    "min_severity":      "info",
    "follow_includes":   True,
    "coverage_check":    True,
    "coverage_installed_only": True,
    "show_pass":         False,
    "max_files":         5000,
    "max_file_kb":       2048,
    "include_depth":     12,
    "save_dir":          str(_APP_DIR),
    "clipboard":         True,
}



_LAST: Dict[str, Any] = {"report": None}



# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]



_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5



_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}



_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}



_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}



# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata)
# ═══════════════════════════════════════════════════════════════

CATEGORIES: Dict[str, str] = {
    "mode":       "Profile Mode / Flags",
    "lifecycle":  "Profile Lifecycle",
    "file":       "File Access",
    "exec":       "Execute Transitions",
    "proc":       "Process / Memory",
    "capability": "Capabilities",
    "network":    "Network",
    "mount":      "Mount / Namespaces",
    "ipc":        "IPC (D-Bus / Signal / Unix)",
    "structure":  "Structure / Includes",
    "coverage":   "Binary Coverage",
}



# ═══════════════════════════════════════════════════════════════
# LEXER — tolerant AppArmor policy tokenizer
# ═══════════════════════════════════════════════════════════════
# Rules end with ',', directives with newline; a block '{' is surrounded by
# whitespace, any other '{' opens a glob alternation (/usr/{bin,sbin}/x).

_NL_TERMINATED = re.compile(
    r"^(?:#include\b|include\b|@\{[^}\s]+\}\s*\+?=|\$\w+\s*=|alias\b.*->.*[^,]$)")



# ═══════════════════════════════════════════════════════════════
# STATEMENT CLASSIFIER
# ═══════════════════════════════════════════════════════════════

_QUALIFIERS = ("audit", "deny", "allow", "owner", "other", "quiet")


_KEYWORDS = ("capability", "network", "mount", "remount", "umount", "pivot_root",
             "ptrace", "signal", "dbus", "unix", "change_profile", "change_hat",
             "userns", "io_uring", "mqueue", "file", "link", "all", "set", "rlimit",
             "abi", "alias", "include", "#include")


_PERM_RE = re.compile(r"^[rwaklmixuUpPcCdDb]+$")


_INCLUDE_RE = re.compile(r'^#?include\s+(if\s+exists\s+)?(?:<([^>]+)>|"([^"]+)"|(\S+))')


_VAR_RE = re.compile(r"^(@\{[A-Za-z0-9_]+\})\s*(\+?=)\s*(.*)$")


_PAREN_RE = re.compile(r"\(([^)]*)\)")


_PEER_RE = re.compile(r"peer\s*=\s*(\([^)]*\)|\S+)")



# ═══════════════════════════════════════════════════════════════
# BLOCK HEADER PARSER
# ═══════════════════════════════════════════════════════════════

_FLAGS_TAIL_RE = re.compile(r"\s*(?:flags\s*=\s*)?\(([^()]*)\)\s*$")


_FLAGS_BARE_RE = re.compile(r"\s+flags\s*=\s*([A-Za-z_,=]+)\s*$")


_XATTR_RE = re.compile(r"\s+xattrs\s*=\s*\([^)]*\)")



# ═══════════════════════════════════════════════════════════════
# VARIABLES & GLOB ENGINE
# ═══════════════════════════════════════════════════════════════

# Fallback values used when tunables/ is not available under --root.
_DEFAULT_VARS: Dict[str, List[str]] = {
    "@{HOMEDIRS}":   ["/home/"],
    "@{HOME}":       ["@{HOMEDIRS}/*/", "/root/"],
    "@{PROC}":       ["/proc/"],
    "@{sys}":        ["/sys/"],
    "@{run}":        ["/run/", "/var/run/"],
    "@{pid}":        ["[0-9]*"],
    "@{pids}":       ["[0-9]*"],
    "@{tid}":        ["[0-9]*"],
    "@{uid}":        ["[0-9]*"],
    "@{multiarch}":  ["*-linux-gnu*"],
    "@{etc_ro}":     ["/etc/"],
    "@{etc_rw}":     ["/etc/"],
    "@{bin}":        ["/{,usr/}bin"],
    "@{sbin}":       ["/{,usr/}sbin"],
    "@{lib}":        ["/{usr/,}lib{,32,64}"],
    "@{libexec}":    ["/{usr/,}libexec"],
    "@{user_share_dirs}": ["@{HOME}/.local/share/"],
    "@{user_cache_dirs}": ["@{HOME}/.cache/"],
    "@{user_config_dirs}": ["@{HOME}/.config/"],
    "@{XDG_DESKTOP_DIR}": ["Desktop"],
    "@{XDG_DOWNLOAD_DIR}": ["Downloads"],
    "@{XDG_DOCUMENTS_DIR}": ["Documents"],
    "@{XDG_CONFIG_HOME}": ["@{HOME}/.config"],
    "@{XDG_DATA_HOME}": ["@{HOME}/.local/share"],
    "@{XDG_CACHE_HOME}": ["@{HOME}/.cache"],
    "@{flatpak_exports_root}": ["/var/lib/flatpak/exports"],
    "@{hex}":        ["[0-9a-fA-F]*"],
}



_VAR_TOKEN_RE = re.compile(r"@\{([A-Za-z0-9_]+)\}")


_MAX_EXPANSIONS = 48



_REGEX_CACHE: Dict[str, Optional["re.Pattern[str]"]] = {}



# ═══════════════════════════════════════════════════════════════
# POLICY CONTEXT — root, tunables, include resolution
# ═══════════════════════════════════════════════════════════════

_SKIP_DIRS = {"abstractions", "tunables", "local", "disable", "force-complain", "cache",
              "cache.d", "abi", "apache2.d", "program-chunks", "libvirt", "includes"}


_BACKUP_RE = re.compile(r"(\.(dpkg-(old|new|dist|bak|tmp)|rpm(new|save|orig)|orig|bak|swp|save|"
                        r"pacnew|pacsave|ucf-(old|new|dist)|disabled)$|~$|^#.*#$|^\.)")


_NON_PROFILE_NAMES = {"README", "readme", "LICENSE", "Makefile"}



# ═══════════════════════════════════════════════════════════════
# SENSITIVE TARGET CATALOGUE  (probe paths used for evaluation)
# ═══════════════════════════════════════════════════════════════

_AUTH_FILES = ["/etc/shadow", "/etc/passwd", "/etc/gshadow", "/etc/group",
               "/etc/sudoers", "/etc/sudoers.d/oaa_x", "/etc/pam.d/common-auth",
               "/etc/pam.d/sshd", "/etc/ld.so.preload", "/etc/security/limits.conf",
               "/root/.ssh/authorized_keys", "/etc/crontab", "/etc/cron.d/oaa_x",
               "/etc/systemd/system/oaa_x.service", "/etc/profile.d/oaa_x.sh"]


_CRED_FILES = ["/etc/shadow", "/etc/gshadow", "/etc/ssh/ssh_host_ed25519_key",
               "/home/oaa_u/.ssh/id_rsa", "/root/.ssh/id_ed25519",
               "/home/oaa_u/.gnupg/private-keys-v1.d/oaa_x.key",
               "/home/oaa_u/.aws/credentials", "/etc/krb5.keytab",
               "/home/oaa_u/.mozilla/firefox/oaa_p/logins.json"]


_RAW_DEVICES = ["/dev/mem", "/dev/kmem", "/dev/port", "/dev/sda", "/dev/sda1",
                "/dev/nvme0n1", "/dev/mapper/oaa_x", "/sys/kernel/debug/oaa_x",
                "/dev/kvm", "/sys/firmware/efi/efivars/oaa_x"]


_POLICY_FILES = ["/etc/apparmor.d/oaa_x", "/etc/apparmor/parser.conf",
                 "/sys/kernel/security/apparmor/policy/oaa_x",
                 "/sys/kernel/security/apparmor/.load", "/var/cache/apparmor/oaa_x",
                 "/etc/apparmor.d/local/oaa_x"]


_SYSCODE = ["/usr/bin/oaa_x", "/bin/oaa_x", "/usr/sbin/oaa_x", "/sbin/oaa_x",
            "/usr/lib/x86_64-linux-gnu/oaa_x.so", "/lib/oaa_x.so", "/usr/local/bin/oaa_x",
            "/usr/lib/systemd/system/oaa_x.service"]


_PROC_MEM = ["/proc/1/mem", "/proc/4242/mem"]


_PROC_WIDE = ["/proc/4242/oaa_zz", "/proc/4242/environ"]


_PROC_SYS = ["/proc/sys/kernel/oaa_x", "/proc/sys/net/ipv4/oaa_x"]


_HOME_PROBE = ["/home/oaa_u/.bashrc", "/home/oaa_u/.config/autostart/oaa_x.desktop",
               "/root/.bashrc"]


_TMP_PROBE = ["/tmp/oaa_x", "/var/tmp/oaa_x", "/dev/shm/oaa_x"]


_GLOBAL_PROBE = ["/etc/shadow", "/usr/bin/oaa_x", "/var/lib/oaa_x/oaa_y", "/opt/oaa_x"]


_SHELLS = ["/bin/sh", "/usr/bin/sh", "/bin/bash", "/usr/bin/bash", "/bin/dash",
           "/usr/bin/dash", "/usr/bin/zsh", "/usr/bin/python3", "/usr/bin/python3.11",
           "/usr/bin/perl", "/usr/bin/ruby", "/usr/bin/lua", "/usr/bin/env",
           "/usr/bin/busybox", "/usr/bin/nc", "/usr/bin/socat", "/usr/bin/php",
           "/usr/bin/node", "/usr/bin/tclsh", "/usr/bin/awk", "/usr/bin/find"]


_BINDIR_PROBE = ["/usr/bin/oaa_zz", "/usr/sbin/oaa_zz", "/bin/oaa_zz"]



_CAP_GROUPS: Dict[str, Tuple[str, List[str]]] = {
    "AA061": ("sys_admin", ["sys_admin"]),
    "AA062": ("sys_module", ["sys_module"]),
    "AA063": ("sys_ptrace", ["sys_ptrace"]),
    "AA064": ("dac", ["dac_override", "dac_read_search"]),
    "AA065": ("kernel", ["sys_rawio", "mac_admin", "mac_override", "bpf"]),
    "AA066": ("identity", ["setuid", "setgid", "setpcap", "chown", "fowner", "fsetid",
                           "setfcap"]),
    "AA067": ("netadmin", ["net_admin", "net_raw"]),
    "AA068": ("other", ["sys_chroot", "sys_boot", "sys_time", "sys_resource", "perfmon",
                        "syslog", "audit_control", "audit_write", "linux_immutable",
                        "sys_tty_config", "sys_pacct", "wake_alarm", "block_suspend",
                        "checkpoint_restore", "ipc_owner", "lease", "mknod", "kill",
                        "sys_nice", "audit_read"]),
}


_CAP_SEVERITY: Dict[str, str] = {"bpf": "high", "kill": "low", "sys_nice": "low",
                                 "audit_write": "low", "mknod": "medium", "lease": "low",
                                 "wake_alarm": "low", "block_suspend": "low",
                                 "sys_tty_config": "low", "ipc_owner": "low",
                                 "chown": "medium", "net_raw": "medium"}


_ALL_CAPS: Set[str] = set()



_PRIV_DBUS = ["org.freedesktop.systemd1", "org.freedesktop.PolicyKit1",
              "org.freedesktop.login1", "org.freedesktop.NetworkManager",
              "org.freedesktop.UDisks2", "org.freedesktop.Accounts",
              "org.freedesktop.PackageKit", "org.freedesktop.hostname1",
              "org.freedesktop.timedate1", "org.freedesktop.machine1",
              "fi.w1.wpa_supplicant1", "org.freedesktop.resolve1"]



_KNOWN_FLAGS = {"complain", "enforce", "unconfined", "kill", "prompt", "default_allow",
                "attach_disconnected", "no_attach_disconnected", "chroot_relative",
                "namespace_relative", "mediate_deleted", "delegate_deleted",
                "chroot_attach", "chroot_no_attach", "audit", "interruptible",
                "debug", "complain_mode"}



# ═══════════════════════════════════════════════════════════════
# HIGH-RISK BINARY LIST  (coverage check)
# ═══════════════════════════════════════════════════════════════

HIGH_RISK_BINARIES: List[Tuple[str, List[str], str]] = [
    ("Firefox",           ["/usr/lib/firefox/firefox", "/usr/lib/firefox-esr/firefox-esr",
                           "/usr/bin/firefox"], "browser"),
    ("Chromium",          ["/usr/lib/chromium/chromium", "/usr/bin/chromium"], "browser"),
    ("Thunderbird",       ["/usr/lib/thunderbird/thunderbird", "/usr/bin/thunderbird"], "mail"),
    ("Evince",            ["/usr/bin/evince"], "document viewer"),
    ("LibreOffice",       ["/usr/lib/libreoffice/program/soffice.bin"], "office"),
    ("nginx",             ["/usr/sbin/nginx"], "web server"),
    ("Apache httpd",      ["/usr/sbin/apache2", "/usr/sbin/httpd"], "web server"),
    ("MySQL / MariaDB",   ["/usr/sbin/mysqld", "/usr/sbin/mariadbd"], "database"),
    ("PostgreSQL",        ["/usr/lib/postgresql/*/bin/postgres"], "database"),
    ("BIND named",        ["/usr/sbin/named"], "dns"),
    ("dnsmasq",           ["/usr/sbin/dnsmasq"], "dns/dhcp"),
    ("ISC dhclient",      ["/sbin/dhclient", "/usr/sbin/dhclient"], "dhcp"),
    ("CUPS",              ["/usr/sbin/cupsd"], "printing"),
    ("cups-browsed",      ["/usr/sbin/cups-browsed"], "printing"),
    ("Samba smbd",        ["/usr/sbin/smbd"], "file sharing"),
    ("NTP / chronyd",     ["/usr/sbin/ntpd", "/usr/sbin/chronyd"], "time"),
    ("Avahi",             ["/usr/sbin/avahi-daemon"], "mdns"),
    ("tcpdump",           ["/usr/bin/tcpdump", "/usr/sbin/tcpdump"], "packet capture"),
    ("man",               ["/usr/bin/man"], "untrusted input parser"),
    ("Postfix",           ["/usr/lib/postfix/sbin/master"], "mail server"),
    ("Dovecot",           ["/usr/sbin/dovecot"], "mail server"),
    ("rsyslogd",          ["/usr/sbin/rsyslogd"], "logging"),
    ("OpenVPN",           ["/usr/sbin/openvpn"], "vpn"),
    ("libvirtd",          ["/usr/sbin/libvirtd"], "virtualisation"),
    ("Docker daemon",     ["/usr/bin/dockerd", "/usr/sbin/dockerd"], "containers"),
    ("containerd",        ["/usr/bin/containerd"], "containers"),
    ("Squid",             ["/usr/sbin/squid"], "proxy"),
    ("Transmission",      ["/usr/bin/transmission-daemon"], "p2p"),
    ("ClamAV clamd",      ["/usr/sbin/clamd"], "untrusted input parser"),
    ("Wireshark dumpcap", ["/usr/bin/dumpcap"], "packet capture"),
]



_CSV_FIELDS = ["id", "severity", "category", "title", "profile", "file", "line", "detail",
               "evidence", "cwe", "mitre", "remediation"]



# ═══════════════════════════════════════════════════════════════
# SELF-TEST  (--demo)
# ═══════════════════════════════════════════════════════════════

_DEMO_TUNABLES = """# demo tunables
@{HOMEDIRS}=/home/
@{HOME}=@{HOMEDIRS}/*/ /root/
@{PROC}=/proc/
@{sys}=/sys/
@{pid}={[1-9],[1-9][0-9],[1-9][0-9][0-9]*}
"""



_DEMO_BASE = """# demo abstractions/base
  /etc/ld.so.cache r,
  /{usr/,}lib{,32,64}/** mr,
  /dev/null rw,
  /dev/urandom r,
"""



_DEMO_WEAK = """# OAppArmor demo — deliberately weak profile
abi <abi/3.0>,
include <tunables/global>

profile weakapp /usr/bin/weakapp flags=(complain,attach_disconnected) {
  include <abstractions/base>

  capability sys_admin,
  capability dac_override sys_module sys_ptrace,
  network,
  mount,
  pivot_root,
  ptrace,
  signal,
  dbus,

  /** rwk,
  /** ux,
  /etc/shadow r,
  @{PROC}/*/mem rw,
  /tmp/** rwix,
  /usr/bin/{bash,sh} ux,
  change_profile -> unconfined,

  ^helper {
    /usr/bin/helper rix,
  }
}
"""



_DEMO_LEGACY = """# legacy profile that is unconfined AND disabled
profile legacy /usr/bin/legacy flags=(unconfined) {
  /usr/bin/legacy mr,
}
"""



_DEMO_STUB = """abi <abi/3.0>,
include <tunables/global>
profile stub /usr/bin/stub {
  include <abstractions/base>
}
"""



_DEMO_MALFORMED = """profile broken /usr/bin/broken {
  /usr/bin/broken
  capability chown,
  this is not a rule,
"""



_DEMO_HARDENED = """# OAppArmor demo — hardened, enforced profile
abi <abi/3.0>,
include <tunables/global>

profile hardened /usr/bin/hardened {
  include <abstractions/base>

  capability net_bind_service,
  network inet stream,
  network inet6 stream,

  /usr/bin/hardened mr,
  /etc/hardened/** r,
  owner /var/lib/hardened/** rw,
  /usr/bin/hardened-helper Px,

  deny @{PROC}/*/mem rw,
  deny /etc/shadow rw,
  deny capability sys_admin,

  include if exists <local/usr.bin.hardened>
}
"""



# (profile, rule id) pairs that MUST be detected
_DEMO_EXPECT_WEAK: List[Tuple[str, str]] = [
    ("weakapp", "AA001"), ("weakapp", "AA004"), ("weakapp", "AA020"), ("weakapp", "AA040"),
    ("weakapp", "AA042"), ("weakapp", "AA061"), ("weakapp", "AA062"), ("weakapp", "AA063"),
    ("weakapp", "AA064"), ("weakapp", "AA070"), ("weakapp", "AA080"), ("weakapp", "AA081"),
    ("weakapp", "AA052"), ("weakapp", "AA053"), ("weakapp", "AA090"), ("weakapp", "AA024"),
    ("weakapp", "AA050"), ("weakapp", "AA025"), ("weakapp", "AA045"), ("weakapp", "AA023"),
    ("legacy", "AA002"), ("legacy", "AA010"), ("stub", "AA101"), ("broken", "AA103"),
    ("nginx", "AA120"),
]


_DEMO_EXPECT_HARD_PASS = ["AA900", "AA901", "AA902", "AA903"]



# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OAppArmor --scan                              audit /etc/apparmor.d
  OAppArmor --root /mnt/image --scan            audit a mounted image offline
  OAppArmor --profile /etc/apparmor.d/usr.sbin.nginx
  OAppArmor --scan --min-severity high --format md -o report.md
  OAppArmor --scan --format sarif -o oapparmor.sarif --fail-on high
  OAppArmor --scan --coverage                   high-risk binary coverage
  OAppArmor --inventory                         profile/mode table only
  OAppArmor --list-rules | --explain AA040
  OAppArmor --demo                              self-test (exit 3 on miss)

exit codes:
  0 ok · 1 error · 2 --fail-on threshold reached · 3 self-test failure
"""

__all__ = ['Any', 'CATEGORIES', 'Dict', 'HIGH_RISK_BINARIES', 'Iterable', 'List', 'Optional', 'Path', 'SEVERITIES', 'Set', 'Tuple', '_ALL_CAPS', '_APP_DIR', '_AUTH_FILES', '_BACKUP_RE', '_BINDIR_PROBE', '_CAP_GROUPS', '_CAP_SEVERITY', '_CONFIG_FILE', '_CRED_FILES', '_CSV_FIELDS', '_DEFAULT_CONFIG', '_DEFAULT_VARS', '_DEMO_BASE', '_DEMO_EXPECT_HARD_PASS', '_DEMO_EXPECT_WEAK', '_DEMO_HARDENED', '_DEMO_LEGACY', '_DEMO_MALFORMED', '_DEMO_STUB', '_DEMO_TUNABLES', '_DEMO_WEAK', '_EPILOG', '_FLAGS_BARE_RE', '_FLAGS_TAIL_RE', '_GLOBAL_PROBE', '_HOME_PROBE', '_INCLUDE_RE', '_KEYWORDS', '_KNOWN_FLAGS', '_LAST', '_MAX_EXPANSIONS', '_NL_TERMINATED', '_NON_PROFILE_NAMES', '_PAREN_RE', '_PEER_RE', '_PERM_RE', '_POLICY_FILES', '_PRIV_DBUS', '_PROC_MEM', '_PROC_SYS', '_PROC_WIDE', '_QUALIFIERS', '_RAW_DEVICES', '_REGEX_CACHE', '_SARIF_LEVEL', '_SEV_ICON', '_SEV_PENALTY', '_SEV_RANK', '_SHELLS', '_SKIP_DIRS', '_SYSCODE', '_TMP_PROBE', '_VAR_RE', '_VAR_TOKEN_RE', '_XATTR_RE', '__author__', '__version__', '__website__', 'annotations', 'argparse', 'csv', 'datetime', 'hashlib', 'io', 'json', 'os', 're', 'shutil', 'subprocess', 'sys', 'tempfile', 'textwrap', 'threading', 'time', 'timezone', 'traceback']

