from .common import *  # noqa: F401,F403



def _r(cat: str, sev: str, title: str, cwe: str, mitre: str, desc: str, fix: str) -> Dict[str, str]:
    return {"category": cat, "severity": sev, "title": title, "cwe": cwe,
            "mitre": mitre, "description": desc, "remediation": fix}



RULES: Dict[str, Dict[str, str]] = {
    # ── mode / flags ──
    "AA001": _r("mode", "high", "Profile in complain (learning) mode",
                "CWE-693", "T1562.001",
                "Complain mode only logs violations; nothing is actually blocked, so the "
                "confined program runs effectively unrestricted.",
                "Develop the profile with aa-logprof, then switch to enforce: "
                "remove flags=(complain) and reload with apparmor_parser -r <file>."),
    "AA002": _r("mode", "critical", "Profile flagged 'unconfined'",
                "CWE-693", "T1562.001",
                "flags=(unconfined) attaches the profile but applies no confinement; the "
                "application keeps full DAC privileges and can transition anywhere.",
                "Replace the unconfined flag with a real rule set, or remove the profile "
                "if it only exists to name the binary."),
    "AA003": _r("mode", "medium", "Profile flagged 'kill' / 'prompt' / 'default_allow'",
                "CWE-693", "T1562.001",
                "Non-standard mode flags change enforcement semantics; default_allow in "
                "particular turns the profile into an allow-list of denials.",
                "Use the default enforce mode and express restrictions explicitly."),
    "AA004": _r("mode", "low", "attach_disconnected flag set",
                "CWE-706", "T1611",
                "attach_disconnected makes paths outside the namespace appear attached to "
                "'/', which can make rules match objects outside the intended tree.",
                "Only keep attach_disconnected for container/sandbox workloads that "
                "need it, and pair it with attach_disconnected.path= where supported."),
    "AA005": _r("mode", "low", "chroot_relative / namespace_relative path mediation",
                "CWE-706", "T1611",
                "Relative path mediation means rules are evaluated relative to the chroot, "
                "so '/etc/shadow' in the rule may refer to a different file on the host.",
                "Prefer the default namespace-relative mediation, and review every rule "
                "with the chroot layout in mind."),
    "AA006": _r("mode", "info", "Profile has mediate_deleted / complain-on-child flags",
                "CWE-693", "T1562.001",
                "Unusual flags were found; they are reported for visibility.",
                "Confirm each flag is intentional and documented."),
    # ── lifecycle ──
    "AA010": _r("lifecycle", "high", "Profile disabled (symlinked in disable/)",
                "CWE-693", "T1562.001",
                "A link in /etc/apparmor.d/disable/ prevents the profile from being loaded "
                "at boot; the binary runs unconfined.",
                "Remove the link from /etc/apparmor.d/disable/ and load the profile with "
                "apparmor_parser -r, or aa-enforce <profile>."),
    "AA011": _r("lifecycle", "medium", "Profile forced into complain (force-complain/)",
                "CWE-693", "T1562.001",
                "A link in /etc/apparmor.d/force-complain/ loads the profile in complain "
                "mode regardless of its flags.",
                "Remove the force-complain link once the profile is tuned (aa-enforce)."),
    "AA012": _r("lifecycle", "info", "Backup / package-manager leftover in policy directory",
                "CWE-1164", "T1562.001",
                "Files like *.dpkg-old, *.rpmnew or editor backups in apparmor.d can be "
                "confusing and may be loaded by custom tooling.",
                "Review and remove stale copies from /etc/apparmor.d."),
    # ── file ──
    "AA020": _r("file", "critical", "Global write/lock on the whole filesystem (/** w)",
                "CWE-732", "T1222",
                "A rule granting write/append/lock on '/**' (or equivalent) lets the program "
                "modify any file DAC allows, defeating confinement.",
                "Replace the global rule with the specific directories the program writes, "
                "e.g. owner @{HOME}/.config/app/** rw,"),
    "AA021": _r("file", "high", "Global read on the whole filesystem (/** r)",
                "CWE-200", "T1005",
                "A rule granting read on '/**' exposes every readable secret to a "
                "compromised process.",
                "Restrict reads to the data and libraries the program needs."),
    "AA022": _r("file", "critical", "Bare 'file,' rule grants all file access",
                "CWE-732", "T1222",
                "The bare 'file,' rule allows every file permission on every path.",
                "Remove 'file,' and list explicit path rules."),
    "AA023": _r("file", "critical", "Write access to authentication / privilege files",
                "CWE-732", "T1098",
                "The profile may modify /etc/shadow, /etc/passwd, /etc/sudoers, PAM or "
                "ld.so.preload, allowing account takeover or privilege escalation.",
                "Remove write permission to these files, and add explicit deny rules "
                "(deny /etc/shadow w,) as defence in depth."),
    "AA024": _r("file", "high", "Read access to credential stores",
                "CWE-522", "T1003.008",
                "The profile can read password hashes, SSH private keys or similar secrets.",
                "Remove the read permission or add 'deny /etc/shadow r,' / "
                "'deny @{HOME}/.ssh/** r,'."),
    "AA025": _r("file", "high", "Write + execute on the same path (W^X violation)",
                "CWE-94", "T1105",
                "A path that is both writable and executable lets an attacker drop and run "
                "a payload inside the profile.",
                "Split writable data directories from executable locations; never combine "
                "w and ix/px/ux/m on the same glob."),
    "AA026": _r("file", "critical", "Raw device / kernel memory access",
                "CWE-269", "T1006",
                "Access to /dev/mem, /dev/kmem, /dev/port, raw block devices or "
                "/sys/kernel writable nodes bypasses the filesystem and the kernel.",
                "Remove raw device access, or limit it to a single device node read-only."),
    "AA027": _r("file", "medium", "Writable home directory tree without owner qualifier",
                "CWE-732", "T1546.004",
                "Write on @{HOME}/** (or /home/**) lets the program alter shell rc files, "
                "SSH config and autostart entries of every user.",
                "Use 'owner' and narrow the path to the application's own directory."),
    "AA028": _r("file", "low", "Shared temp write without 'owner'",
                "CWE-377", "T1074.001",
                "Writes to /tmp or /var/tmp without the owner qualifier allow interference "
                "with other users' temporary files.",
                "Prefix temp rules with 'owner' and use a specific sub-path."),
    "AA029": _r("file", "medium", "Executable mmap (m) on writable path",
                "CWE-94", "T1055.009",
                "Granting 'm' on a writable path allows mapping attacker-written files as "
                "executable memory (shared-library injection).",
                "Remove 'm' from writable globs; only libraries in read-only system paths "
                "should be mappable."),
    "AA030": _r("file", "medium", "Broad link (l) permission",
                "CWE-59", "T1222",
                "Hard-link permission on a broad glob can be abused to make protected "
                "files reachable under attacker-controlled names.",
                "Restrict link permission to specific files, or use 'link subset' rules."),
    "AA031": _r("file", "high", "Writable AppArmor policy / security configuration",
                "CWE-284", "T1562.001",
                "The profile can modify /etc/apparmor*, /sys/kernel/security or the policy "
                "cache, letting it rewrite its own confinement.",
                "Remove write access to policy locations and deny them explicitly."),
    "AA032": _r("file", "medium", "Writable system binaries / libraries",
                "CWE-732", "T1574",
                "Write to /usr/**, /bin/**, /lib/** etc. allows trojaning binaries executed "
                "by other, more privileged processes.",
                "Drop write permissions on system code locations."),
    # ── exec ──
    "AA040": _r("exec", "critical", "Unconfined execute of everything (/** ux)",
                "CWE-250", "T1059",
                "Any program launched by the profile escapes confinement entirely.",
                "Use px/cx with dedicated profiles, or ix for a short list of helpers."),
    "AA041": _r("exec", "high", "Unconfined execute transition (ux / Ux)",
                "CWE-250", "T1059",
                "The listed program is executed outside of AppArmor; a compromise of the "
                "parent can pivot through it.",
                "Replace ux/Ux with Px (dedicated profile) or Cx (child profile)."),
    "AA042": _r("exec", "critical", "Shell or interpreter executed unconfined",
                "CWE-78", "T1059.004",
                "An unconfined shell/interpreter (sh, bash, python, perl…) is a direct "
                "escape hatch: any command can be run without policy.",
                "Remove the ux rule; if a shell is required, use Cx -> a tight child profile."),
    "AA043": _r("exec", "medium", "Unscrubbed exec transition (lowercase ux/px/cx)",
                "CWE-454", "T1574.006",
                "Lower-case transitions keep LD_PRELOAD and other dangerous environment "
                "variables, enabling library injection into the target.",
                "Use the upper-case form (Ux/Px/Cx) so glibc secure-exec scrubs the environment."),
    "AA044": _r("exec", "high", "Broad inherit execute (ix on large glob)",
                "CWE-250", "T1059",
                "ix on '/**' or whole bin directories lets the program run any binary "
                "under its own (possibly wide) permissions.",
                "List the specific helpers needed with ix."),
    "AA045": _r("exec", "high", "Unrestricted change_profile",
                "CWE-269", "T1548",
                "change_profile without a narrow target (or '-> unconfined') lets the task "
                "switch itself to a weaker or unconfined profile.",
                "Restrict change_profile to explicit target profiles, never unconfined."),
    "AA046": _r("exec", "info", "Execute transitions present",
                "CWE-250", "T1059",
                "Summary of exec transitions for review.",
                "Confirm every transition target has its own profile."),
    # ── proc ──
    "AA050": _r("proc", "high", "Process memory access to /proc/*/mem allowed",
                "CWE-269", "T1055",
                "Read/write on /proc/<pid>/mem allows reading secrets from or injecting code "
                "into other processes.",
                "Remove the rule and add 'deny @{PROC}/*/mem rw,'."),
    "AA051": _r("proc", "medium", "Broad /proc access without deny for /proc/*/mem",
                "CWE-269", "T1055",
                "The profile grants a wide /proc glob but contains no explicit deny for "
                "/proc/*/mem, so future rule changes can silently expose process memory.",
                "Add 'deny @{PROC}/@{pid}/mem rw,' (or deny @{PROC}/*/mem rw,)."),
    "AA052": _r("proc", "high", "Unrestricted ptrace",
                "CWE-269", "T1055.008",
                "A bare 'ptrace,' or 'ptrace (trace)' without peer= allows debugging and "
                "injecting into other processes.",
                "Restrict ptrace to 'ptrace (read) peer=@{profile_name},' or remove it."),
    "AA053": _r("proc", "medium", "Unrestricted signal sending",
                "CWE-269", "T1489",
                "A bare 'signal,' rule allows sending any signal to any process, including "
                "killing security tools.",
                "Restrict with 'signal (send) set=(term) peer=<profile>,'."),
    "AA054": _r("proc", "high", "ptrace on unconfined peers",
                "CWE-269", "T1055.008",
                "Tracing unconfined processes lets a confined process control code that "
                "runs outside of AppArmor.",
                "Remove peer=unconfined from ptrace rules."),
    "AA055": _r("proc", "medium", "Kernel tunables writable (/proc/sys)",
                "CWE-15", "T1562",
                "Write access to /proc/sys/** allows changing kernel security settings.",
                "Remove write access to /proc/sys; limit to specific read-only keys."),
    # ── capability ──
    "AA060": _r("capability", "critical", "All capabilities granted (bare 'capability,')",
                "CWE-250", "T1548",
                "The bare capability rule grants every POSIX capability the process holds.",
                "List only the capabilities required (see capabilities(7))."),
    "AA061": _r("capability", "critical", "Capability sys_admin granted",
                "CWE-250", "T1611",
                "CAP_SYS_ADMIN is the 'new root': mount, namespaces, BPF, quotas and many "
                "escape paths.",
                "Remove sys_admin; refactor the program to use narrower capabilities."),
    "AA062": _r("capability", "critical", "Capability sys_module granted",
                "CWE-250", "T1547.006",
                "CAP_SYS_MODULE allows loading kernel modules — full kernel compromise.",
                "Remove sys_module; load modules from init, not from the confined program."),
    "AA063": _r("capability", "high", "Capability sys_ptrace granted",
                "CWE-250", "T1055",
                "CAP_SYS_PTRACE lets the process trace any process regardless of uid.",
                "Remove sys_ptrace unless the binary is a debugger."),
    "AA064": _r("capability", "high", "Capability dac_override / dac_read_search granted",
                "CWE-250", "T1222",
                "DAC override bypasses Unix file permissions; only AppArmor rules remain.",
                "Remove dac_override/dac_read_search; fix file ownership instead."),
    "AA065": _r("capability", "critical", "Kernel-integrity capability granted",
                "CWE-250", "T1014",
                "sys_rawio, mac_admin, mac_override, or bpf allow direct hardware/kernel or "
                "LSM manipulation.",
                "Remove the capability."),
    "AA066": _r("capability", "medium", "Identity-changing capability granted",
                "CWE-250", "T1548.001",
                "setuid/setgid/setpcap/chown/fowner/fsetid let the process change identity "
                "or ownership.",
                "Keep only for daemons that drop privileges, and document why."),
    "AA067": _r("capability", "medium", "Network-admin capability granted",
                "CWE-250", "T1562.004",
                "net_admin/net_raw allow firewall changes, sniffing and spoofing.",
                "Remove unless the program is a network management tool."),
    "AA068": _r("capability", "medium", "Other sensitive capability granted",
                "CWE-250", "T1548",
                "sys_chroot, sys_boot, sys_time, sys_resource, perfmon, syslog, audit_control "
                "or similar privileged capabilities were granted.",
                "Remove capabilities not strictly needed."),
    # ── network ──
    "AA070": _r("network", "medium", "Unrestricted network access (bare 'network,')",
                "CWE-284", "T1071",
                "All address families and socket types are allowed.",
                "Restrict to e.g. 'network inet stream,' and 'network inet6 stream,'."),
    "AA071": _r("network", "high", "Raw / packet sockets allowed",
                "CWE-284", "T1040",
                "raw or packet sockets enable sniffing and crafting arbitrary packets.",
                "Remove 'network raw' / 'network packet' unless strictly required."),
    "AA072": _r("network", "low", "Netlink sockets allowed",
                "CWE-284", "T1562.004",
                "netlink gives access to routing, audit and other kernel interfaces.",
                "Limit to the specific netlink type (e.g. 'network netlink dgram,')."),
    # ── mount ──
    "AA080": _r("mount", "high", "Mount allowed without mediation",
                "CWE-269", "T1611",
                "A bare 'mount,' (or one without fstype/options/target) lets the process "
                "mount over system paths, e.g. bind-mount over /etc.",
                "Restrict: mount fstype=tmpfs options=(rw,nosuid,nodev) -> /run/app/,"),
    "AA081": _r("mount", "high", "pivot_root allowed without mediation",
                "CWE-269", "T1611",
                "Unrestricted pivot_root allows swapping the root filesystem.",
                "Restrict with 'pivot_root oldroot=/x/ /new/ -> child,' or remove."),
    "AA082": _r("mount", "medium", "umount / remount allowed without mediation",
                "CWE-269", "T1611",
                "Unrestricted umount/remount can drop protective mounts or flip ro→rw.",
                "Scope umount/remount to specific mount points."),
    "AA083": _r("mount", "medium", "User namespace creation allowed",
                "CWE-269", "T1611",
                "'userns,' lets the process create unprivileged user namespaces, a common "
                "kernel attack surface.",
                "Remove 'userns' unless the program is a sandbox/container runtime."),
    "AA084": _r("mount", "low", "io_uring allowed",
                "CWE-269", "T1068",
                "io_uring has had numerous privilege-escalation bugs.",
                "Remove io_uring permissions unless required."),
    # ── ipc ──
    "AA090": _r("ipc", "medium", "Unrestricted D-Bus access (bare 'dbus,')",
                "CWE-284", "T1559",
                "Any method on any bus may be called, including systemd, polkit and "
                "NetworkManager privileged interfaces.",
                "Restrict by bus=, path=, interface= and peer=(label=…)."),
    "AA091": _r("ipc", "medium", "D-Bus access to privileged system services",
                "CWE-284", "T1559",
                "Rules target org.freedesktop.systemd1, PolicyKit1, login1 or similar "
                "privileged interfaces.",
                "Limit to the specific members needed and require peer labels."),
    "AA092": _r("ipc", "low", "Unrestricted unix socket access (bare 'unix,')",
                "CWE-284", "T1559",
                "All unix-domain socket operations are allowed.",
                "Restrict with type=, addr= and peer=(label=…)."),
    "AA093": _r("ipc", "low", "Unrestricted POSIX message queues",
                "CWE-284", "T1559",
                "A bare 'mqueue,' rule allows all message queue operations.",
                "Restrict mqueue rules to named queues."),
    # ── structure ──
    "AA100": _r("structure", "medium", "Empty profile (no rules)",
                "CWE-1188", "T1562.001",
                "An attached profile without rules denies everything (or, with complain, "
                "logs everything); usually a stub that was never finished.",
                "Generate rules with aa-genprof or remove the stub."),
    "AA101": _r("structure", "low", "Only abstractions/base included, no tightening",
                "CWE-1188", "T1562.001",
                "The profile includes only <abstractions/base> and has no own rules or "
                "denies — confinement intent is unclear.",
                "Add explicit rules for the program, including deny rules for sensitive paths."),
    "AA102": _r("structure", "low", "Included file not found",
                "CWE-1164", "T1562.001",
                "An include directive (without 'if exists') points to a missing file; "
                "apparmor_parser will refuse to load the profile.",
                "Fix the include path or use 'include if exists'."),
    "AA103": _r("structure", "low", "Malformed or unparseable statement",
                "CWE-1164", "T1562.001",
                "The parser could not understand a statement; it may be silently ignored "
                "or cause the profile to fail to load.",
                "Validate with 'apparmor_parser -QTK <file>' and correct the syntax."),
    "AA104": _r("structure", "info", "No abi declaration",
                "CWE-1164", "T1562.001",
                "Without 'abi <abi/x.y>,' the profile is compiled against the old pinned "
                "feature set and newer mediation (unix, dbus, userns…) may be skipped.",
                "Add 'abi <abi/3.0>,' (or newer) at the top of the profile."),
    "AA105": _r("structure", "medium", "Profile attachment glob is overly broad",
                "CWE-706", "T1562.001",
                "The attachment matches many binaries (e.g. /usr/bin/*), confining "
                "unrelated programs with a profile designed for one.",
                "Attach to a single, absolute executable path."),
    "AA106": _r("structure", "info", "Profile has no deny rules",
                "CWE-1188", "T1562.001",
                "Deny rules make intent explicit and survive future allow-rule changes.",
                "Consider deny rules for secrets such as /etc/shadow and @{PROC}/*/mem."),
    "AA107": _r("structure", "medium", "Profile has no 'owner' qualifiers on home access",
                "CWE-732", "T1005",
                "Home directory rules without 'owner' grant access to every user's files.",
                "Prefix home-directory rules with 'owner'."),
    # ── coverage ──
    "AA120": _r("coverage", "medium", "High-risk binary has no AppArmor profile",
                "CWE-693", "T1190",
                "A commonly attacked binary is installed but no profile attaches to it.",
                "Install the distribution profile (apparmor-profiles / apparmor-profiles-extra) "
                "or create one with aa-genprof."),
    "AA121": _r("coverage", "high", "High-risk binary profile is disabled or not enforcing",
                "CWE-693", "T1190",
                "A profile exists for a high-risk binary but is disabled, complain or unconfined.",
                "Enforce the profile with aa-enforce."),
    # ── passes ──
    "AA900": _r("mode", "pass", "Profile enforced",
                "", "", "Profile loads in enforce mode.", ""),
    "AA901": _r("proc", "pass", "Explicit deny for /proc/*/mem",
                "", "", "Process memory is explicitly denied.", ""),
    "AA902": _r("capability", "pass", "No dangerous capabilities",
                "", "", "No high-risk capabilities granted.", ""),
    "AA903": _r("exec", "pass", "No unconfined exec transitions",
                "", "", "No ux/Ux transitions.", ""),
}
