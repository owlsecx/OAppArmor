from .common import *  # noqa: F401,F403
from .checks import grade_color
from .config import CONFIG, save_config
from .demo import run_demo
from .findings import sev_at_least, sev_label
from .report import _FORMATS, format_report, mode_label, offer_clipboard, offer_export, render_coverage, render_findings, render_profiles, render_report, render_summary, top_actions
from .rules import RULES
from .scan import filter_report, scan_files, scan_root, scan_text
from .ui import C, Spinner, ask, banner, clear, color, confirm, err, hint, info, ok, pause, print_header, section, table, terminal_width, warn, wrap_print
from . import state



# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep



def _ask_root() -> str:
    r = ask("Root directory to audit", CONFIG.get("root", "/"))
    return r.strip().strip("'\"") or "/"



def _run_scan(root: str, coverage: Optional[bool] = None) -> Dict[str, Any]:
    info("Scanning " + str(Path(root) / "etc" / "apparmor.d") + " (read-only) ...")
    with Spinner("parsing & auditing"):
        rep = scan_root(root, coverage)
    _remember(rep)
    return rep



def _get_report() -> Optional[Dict[str, Any]]:
    rep = _LAST.get("report")
    if rep and confirm("Use last scan (" + rep.get("root", "?") + ")?", True):
        return rep
    rep = _run_scan(_ask_root())
    if rep.get("error"):
        err(rep["error"])
        return None
    return rep



def module_scan() -> None:
    print_header("Full Policy Scan")
    root = _ask_root()
    rep = _run_scan(root)
    render_report(rep, CONFIG.get("min_severity", "info"), bool(CONFIG.get("show_pass")))
    if not rep.get("error"):
        top = top_actions(rep, 5)
        if top:
            section("Top Priority Fixes")
            for i, x in enumerate(top, 1):
                print(f"  │ {color(str(i) + '.', C.BOLD)} {sev_label(x['severity'])} "
                      f"{x['title']} {color('[' + x['profile'] + ']', C.DIM)}")
        offer_export(rep, "scan")



def module_profile() -> None:
    print_header("Audit Single Profile File(s)")
    raw = ask("Profile file path(s), space separated")
    if not raw:
        err("No file given."); return
    paths = [p.strip("'\"") for p in raw.split()]
    with Spinner("auditing"):
        rep = scan_files(paths)
    _remember(rep)
    render_report(rep, CONFIG.get("min_severity", "info"), bool(CONFIG.get("show_pass")))
    offer_export(rep, Path(paths[0]).name)



def module_inventory() -> None:
    print_header("Profile Inventory & Modes")
    rep = _get_report()
    if not rep:
        return
    render_summary(rep)
    section("Profiles")
    rows = []
    for p in rep["profiles"]:
        fl = ",".join(p["flags"]) or "—"
        rows.append([p["name"][:36], p["kind"], mode_label(p["mode"]), fl[:28],
                     (p["attach"] or "—")[:34], str(p["rules"]), grade_color(p["grade"])])
    table(["PROFILE", "KIND", "MODE", "FLAGS", "ATTACH", "RULES", "GRADE"], rows, max_col=40)



def module_caps_net() -> None:
    print_header("Capability & Network Matrix")
    rep = _get_report()
    if not rep:
        return
    danger = set()
    for _rid, (_g, lst) in _CAP_GROUPS.items():
        if _rid in ("AA061", "AA062", "AA063", "AA064", "AA065"):
            danger.update(lst)
    rows = []
    for p in rep["profiles"]:
        caps = p.get("capabilities", [])
        cs = ", ".join(color(c, C.RED) if (c in danger or c == "ALL") else c for c in caps) or color("none", C.DIM)
        net = ", ".join(p.get("network", [])) or color("none", C.DIM)
        rows.append([p["name"][:34], mode_label(p["mode"]), cs, net])
    table(["PROFILE", "MODE", "CAPABILITIES", "NETWORK"], rows, max_col=60)
    hint("Red capabilities are kernel-escape class (sys_admin, sys_module, ptrace, dac_*, rawio, mac_*).")



def module_exec() -> None:
    print_header("Execute-Transition Review")
    rep = _get_report()
    if not rep:
        return
    rows = []
    for p in rep["profiles"]:
        for e in p.get("exec", []):
            mode, _sp, path = e.partition(" ")
            low = mode.lower()
            if "u" in low:
                clr = C.RED + C.BOLD
                kind = "UNCONFINED"
            elif "p" in low:
                clr = C.GREEN
                kind = "profile"
            elif "c" in low:
                clr = C.CYAN
                kind = "child"
            else:
                clr = C.YELLOW
                kind = "inherit"
            scrub = "scrubbed" if any(ch.isupper() for ch in mode) or kind == "inherit" else "ENV KEPT"
            rows.append([p["name"][:30], color(mode, clr), kind, scrub, path[:44]])
    if not rows:
        ok("No exec transitions found."); return
    table(["PROFILE", "MODE", "TARGET", "ENV", "PATH"], rows)
    hint("Prefer Px/Cx (scrubbed) to dedicated profiles; avoid ux/Ux entirely.")



def module_coverage() -> None:
    print_header("High-Risk Binary Coverage")
    root = _ask_root()
    only = confirm("Only report binaries installed under root?", bool(CONFIG.get("coverage_installed_only", True)))
    old = CONFIG.get("coverage_installed_only", True)
    CONFIG["coverage_installed_only"] = only
    try:
        rep = _run_scan(root, coverage=True)
    finally:
        CONFIG["coverage_installed_only"] = old
    render_coverage(rep)
    cov = [f for f in rep["findings"] if f["category"] == "coverage"]
    render_findings(cov, verbose=False)
    offer_export(rep, "coverage")



def module_weak_modes() -> None:
    print_header("Disabled / Complain / Unconfined Profiles")
    rep = _get_report()
    if not rep:
        return
    weak = [p for p in rep["profiles"] if p["mode"] != "enforce"]
    if not weak:
        ok("Every profile is in enforce mode."); return
    rows = [[p["name"][:40], mode_label(p["mode"]), "yes" if p["disabled"] else "no",
             "yes" if p["force_complain"] else "no", Path(p["file"]).name] for p in weak]
    table(["PROFILE", "MODE", "DISABLED", "FORCE-COMPLAIN", "FILE"], rows)
    section("Suggested commands (review before running)")
    for p in weak:
        if p["kind"] != "profile":
            continue
        fn = p["file"]
        if p["disabled"]:
            print("  │ " + color("sudo rm /etc/apparmor.d/disable/" + Path(fn).name, C.GREEN))
        print("  │ " + color("sudo aa-enforce " + fn, C.GREEN))
    hint("OAppArmor is read-only — these commands are printed, never executed.")



def module_rules() -> None:
    print_header("Rule Catalogue")
    render_rule_list()



def render_rule_list() -> None:
    rows = []
    for rid, m in RULES.items():
        if m["severity"] == "pass":
            continue
        rows.append([color(rid, C.MAGENTA), sev_label(m["severity"]), CATEGORIES.get(m["category"], m["category"])[:22],
                     m["title"][:52], m["cwe"], m["mitre"]])
    table(["ID", "SEVERITY", "CATEGORY", "TITLE", "CWE", "MITRE"], rows, max_col=56)
    info(str(len(rows)) + " detection rules + " + str(sum(1 for m in RULES.values() if m["severity"] == "pass"))
         + " pass checks")



def explain_rule(rid: str) -> bool:
    m = RULES.get(rid.upper())
    if not m:
        err("Unknown rule id: " + rid)
        return False
    print_header(rid.upper() + " — " + m["title"])
    print(f"  │ Severity : {sev_label(m['severity'])}")
    print(f"  │ Category : {CATEGORIES.get(m['category'], m['category'])}")
    print(f"  │ CWE      : {m['cwe'] or '—'}")
    print(f"  │ MITRE    : {m['mitre'] or '—'}")
    section("Why it matters")
    wrap_print(m["description"])
    section("Remediation")
    wrap_print(m["remediation"] or "—", clr=C.GREEN)
    return True



def module_explain() -> None:
    print_header("Explain a Rule")
    rid = ask("Rule ID (e.g. AA040)")
    if rid:
        explain_rule(rid)



def module_paste() -> None:
    print_header("Offline Analysis — Pasted Profile")
    info("Paste profile text; finish with a line containing only EOF")
    lines: List[str] = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "EOF":
            break
        lines.append(ln)
    text = "\n".join(lines)
    if not text.strip():
        err("Nothing pasted."); return
    rep = scan_text(text, "<pasted>", CONFIG.get("root", "/"))
    _remember(rep)
    render_report(rep, CONFIG.get("min_severity", "info"), bool(CONFIG.get("show_pass")))
    offer_export(rep, "pasted")



def module_export() -> None:
    print_header("Export Last Report")
    rep = _LAST.get("report")
    if not rep:
        warn("No report in memory — run a scan first."); return
    offer_export(rep, "scan")
    txt = format_report(rep, "txt", filter_report(rep, CONFIG.get("min_severity", "info")))
    offer_clipboard(txt)



def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<24} {color(str(CONFIG[k])[:50], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 1000000:
                        raise ValueError("value must be 1–1000000")
                elif k == "min_severity":
                    nv = v.lower()
                    if nv not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
            if k == "root" and not (Path(CONFIG[k]).expanduser() / "etc" / "apparmor.d").is_dir():
                warn("No etc/apparmor.d under that root (yet).")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")



def module_about() -> None:
    print_header("About OAppArmor")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : GPL-3.0")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Rule categories")
    for cat, name in CATEGORIES.items():
        n = sum(1 for m in RULES.values() if m["category"] == cat and m["severity"] != "pass")
        print(f"  │ {name:<30} {color('■' * n, C.CYAN)} {n}")
    print()
    hint("Fully offline and read-only: OAppArmor never loads, changes or reloads policy.")
    hint("Use --root to audit mounted images, backups or container root filesystems.")
    hint("Scores: critical −40, high −20, medium −8, low −3 per finding (per profile).")



# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Policy Scan",    "audit every profile under root"),
    ("2",  C.GREEN,   "Audit Profile File",  "one or more specific profile files"),
    ("3",  C.CYAN,    "Profile Inventory",   "modes, flags, attachments, grades"),
    ("4",  C.CYAN,    "Caps & Network",      "capability / network matrix"),
    ("5",  C.CYAN,    "Exec Transitions",    "ux / Px / Cx / ix review"),
    ("6",  C.CYAN,    "Weak Modes",          "disabled, complain, unconfined"),
    ("7",  C.MAGENTA, "Binary Coverage",     "high-risk binaries without profiles"),
    ("8",  C.MAGENTA, "Paste Profile",       "offline analysis of pasted policy"),
    ("9",  C.MAGENTA, "Rule Catalogue",      "all checks with CWE / MITRE"),
    ("10", C.BLUE,    "Explain Rule",        "rationale & remediation by ID"),
    ("11", C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV / SARIF"),
    ("12", C.BLUE,    "Self-Test",           "synthetic weak + hardened tree"),
    ("S",  C.YELLOW,  "Settings",            "root, severity floor, includes ..."),
    ("A",  C.YELLOW,  "About",               "version & rule model"),
    ("X",  C.RED,     "Exit",                ""),
]



_DISPATCH = {
    "1":  module_scan,
    "2":  module_profile,
    "3":  module_inventory,
    "4":  module_caps_net,
    "5":  module_exec,
    "6":  module_weak_modes,
    "7":  module_coverage,
    "8":  module_paste,
    "9":  module_rules,
    "10": module_explain,
    "11": module_export,
    "12": lambda: run_demo(verbose=True),
    "S":  module_settings,
    "A":  module_about,
}



def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if state._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)



def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0



def _id_list(vals: Optional[List[str]]) -> List[str]:
    out: List[str] = []
    for v in vals or []:
        out.extend(x.strip().upper() for x in v.split(",") if x.strip())
    return out



def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OAppArmor", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OAppArmor — offline, read-only AppArmor profile auditor")
    parser.add_argument("--root", metavar="DIR", help="filesystem root to audit (default /)")
    parser.add_argument("--policy-dir", metavar="DIR", help="override policy dir (default ROOT/etc/apparmor.d)")
    parser.add_argument("--profile", metavar="FILE", action="append",
                        help="audit a specific profile file (repeatable)")
    parser.add_argument("--stdin", action="store_true", help="read a profile from standard input")
    parser.add_argument("--scan", action="store_true", help="scan every profile under the policy dir")
    parser.add_argument("--inventory", action="store_true", help="print profile/mode inventory only")
    parser.add_argument("--coverage", dest="coverage", action="store_true", default=None,
                        help="check high-risk binary coverage")
    parser.add_argument("--no-coverage", dest="coverage", action="store_false",
                        help="skip the coverage check")
    parser.add_argument("--coverage-all", action="store_true",
                        help="coverage: report binaries even if not installed under root")
    parser.add_argument("--no-includes", action="store_true", help="do not resolve include files")
    parser.add_argument("--min-severity", choices=SEVERITIES[:-1], help="hide findings below this level")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1], metavar="SEV",
                        help="exit 2 if any finding at/above SEV (critical|high|medium|low|info)")
    parser.add_argument("--only", action="append", metavar="IDS", help="only these rule ids (comma list)")
    parser.add_argument("--exclude", action="append", metavar="IDS", help="suppress rule ids (comma list)")
    parser.add_argument("--format", choices=list(_FORMATS), help="output format (txt|md|json|csv|sarif)")
    parser.add_argument("--json", action="store_true", help="shorthand for --format json")
    parser.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    parser.add_argument("--show-pass", action="store_true", help="include passed checks")
    parser.add_argument("--list-rules", action="store_true", help="list detection rules and exit")
    parser.add_argument("--explain", metavar="ID", help="explain a rule id and exit")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("-q", "--quiet", action="store_true", help="terse terminal output")
    parser.add_argument("--version", action="version", version=f"OAppArmor {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        state._NO_COLOR = True
    if args.no_includes:
        CONFIG["follow_includes"] = False
    if args.coverage_all:
        CONFIG["coverage_installed_only"] = False
        if args.coverage is None:
            args.coverage = True

    if args.list_rules:
        if args.json or args.format == "json":
            return _emit(json.dumps(RULES, indent=2), args.output)
        render_rule_list()
        return 0
    if args.explain:
        return 0 if explain_rule(args.explain) else 1
    if args.demo:
        return run_demo(verbose=not args.quiet)

    fmt = "json" if args.json else (args.format or "txt")
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    if min_sev not in SEVERITIES:
        min_sev = "info"
    root = args.root or CONFIG.get("root", "/")
    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] root is not a directory: {args.root}", file=sys.stderr)
        return 1

    if args.stdin:
        rep = scan_text(sys.stdin.read(), "<stdin>", root)
    elif args.profile:
        rep = scan_files(args.profile, args.root)
    elif args.scan or args.inventory or args.root or args.policy_dir or args.coverage:
        live = sys.stdout.isatty() and fmt == "txt" and not args.output and not args.quiet
        if live:
            info("Scanning " + str(Path(args.policy_dir) if args.policy_dir
                                   else Path(root) / "etc" / "apparmor.d") + " ...")
        rep = scan_root(root, args.coverage, progress=live, aa_dir=args.policy_dir)
    else:
        parser.print_help()
        return 0

    _remember(rep)
    if rep.get("error") and not rep.get("profiles"):
        if fmt != "txt":
            _emit(format_report(rep, fmt, []), args.output)
        print(f"[ERROR] {rep['error']}", file=sys.stderr)
        return 1

    fs = filter_report(rep, min_sev, args.show_pass, _id_list(args.exclude), _id_list(args.only))
    rc = 0
    if args.output or fmt != "txt":
        rc = _emit(format_report(rep, fmt, fs), args.output)
    elif args.inventory:
        render_summary(rep)
        render_profiles(rep)
    else:
        print_header("OAppArmor Report — " + rep.get("root", ""))
        render_summary(rep)
        if not args.quiet:
            render_profiles(rep)
            if rep.get("coverage"):
                render_coverage(rep)
        render_findings(fs, verbose=not args.quiet)
        if rep.get("errors") and not args.quiet:
            section("Warnings")
            for e in rep["errors"][:20]:
                warn(e["text"])
    if args.fail_on:
        gate = [f for f in fs if f["severity"] != "pass" and sev_at_least(f["severity"], args.fail_on)]
        if gate:
            print(f"[FAIL] {len(gate)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            rc = 2
    return rc



# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
