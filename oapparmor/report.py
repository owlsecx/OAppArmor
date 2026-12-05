from .common import *  # noqa: F401,F403
from .checks import grade_color
from .config import CONFIG
from .findings import sev_label
from .rules import RULES
from .scan import filter_report
from .ui import C, _MODE_COLOR, _SEV_COLOR, color, err, hint, info, ok, print_header, section, table, warn



# ═══════════════════════════════════════════════════════════════
# TERMINAL RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0.0, min(100.0, score)) / 100))
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)



def mode_label(m: str) -> str:
    return color(m, _MODE_COLOR.get(m, C.WHITE))



def render_summary(rep: Dict[str, Any]) -> None:
    s = rep["summary"]
    section("Summary")
    print(f"  │ Root          : {color(rep['root'], C.CYAN)}")
    print(f"  │ Policy dir    : {color(rep['policy_dir'], C.CYAN)}")
    print(f"  │ Files / profs : {rep['files_scanned']} file(s), {s['profiles']} profile(s)")
    if rep.get("tunables"):
        print(f"  │ Tunables      : {len(rep['tunables'])} file(s) loaded")
    else:
        print(f"  │ Tunables      : {color('built-in defaults', C.DIM)}")
    modes = ", ".join(mode_label(k) + "=" + str(v) for k, v in sorted(s["modes"].items())) or "—"
    print(f"  │ Modes         : {modes}")
    cnt = s["counts"]
    parts = [color(str(cnt.get(k, 0)) + " " + k, _SEV_COLOR[k]) for k in SEVERITIES[:-1]]
    print(f"  │ Findings      : {' · '.join(parts)}")
    print(f"  │ Score         : {score_bar(s['score'])} {s['score']}/100  grade {grade_color(s['grade'])}")
    print(f"  │ Elapsed       : {s['elapsed']}s")



def render_profiles(rep: Dict[str, Any]) -> None:
    rows = rep.get("profiles", [])
    if not rows:
        return
    section("Profile Inventory")
    trs = []
    for r in rows:
        c = r["counts"]
        trs.append([r["name"][:40], r["kind"], mode_label(r["mode"]), str(r["rules"]),
                    color(str(c["critical"]), C.RED + C.BOLD) if c["critical"] else "0",
                    color(str(c["high"]), C.RED) if c["high"] else "0",
                    str(c["medium"]), grade_color(r["grade"])])
    table(["PROFILE", "KIND", "MODE", "RULES", "CRIT", "HIGH", "MED", "GRADE"], trs)



def render_findings(findings: List[Dict[str, Any]], verbose: bool = True, limit: int = 0) -> None:
    section("Findings (" + str(len(findings)) + ")")
    if not findings:
        ok("No findings at the selected severity.")
        return
    ordered = sorted(findings, key=lambda f: (f["profile"].split("//")[0], f["profile"],
                                              -_SEV_RANK.get(f["severity"], 0), f["line"]))
    shown = ordered[:limit] if limit else ordered
    cur = None
    for f in shown:
        if f["profile"] != cur:
            cur = f["profile"]
            print(f"  │")
            print(f"  ├─ {color(cur, C.BOLD + C.CYAN)}  {color(Path(f['file']).name, C.DIM)}")
        loc = ":" + str(f["line"]) if f["line"] else ""
        print(f"  │  {sev_label(f['severity'])} {color(f['id'], C.MAGENTA)} {f['title']}"
              + color("  (" + Path(f["file"]).name + loc + ")", C.DIM))
        if verbose and f["severity"] != "pass":
            print(f"  │      {color('detail', C.DIM)} : {f['detail']}")
            if f.get("evidence"):
                print(f"  │      {color('rule  ', C.DIM)} : {color(f['evidence'][:110], C.YELLOW)}")
            if f.get("cwe") or f.get("mitre"):
                print(f"  │      {color('map   ', C.DIM)} : {f.get('cwe', '')}  MITRE {f.get('mitre', '')}")
            if f.get("remediation"):
                print(f"  │      {color('fix   ', C.DIM)} : {color(f['remediation'][:160], C.GREEN)}")
    if limit and len(findings) > limit:
        hint(str(len(findings) - limit) + " more finding(s) — export the report for the full list.")



def render_coverage(rep: Dict[str, Any]) -> None:
    rows = rep.get("coverage", [])
    section("High-Risk Binary Coverage")
    if not rows:
        info("No known high-risk binaries found under root (or coverage disabled).")
        return
    trs = []
    for r in rows:
        st = r["status"]
        clr = C.GREEN if st == "enforced" else C.RED if st == "missing" else C.ORANGE
        trs.append([r["binary"], r["path"], r["role"], color(st, clr),
                    ", ".join(r["profiles"])[:30] or "—"])
    table(["BINARY", "PATH", "ROLE", "STATUS", "PROFILE"], trs, max_col=40)



def render_report(rep: Dict[str, Any], min_sev: str = "info", show_pass: bool = False,
                  verbose: bool = True) -> None:
    print_header("OAppArmor Report — " + rep.get("root", ""))
    if rep.get("error"):
        err(rep["error"])
    render_summary(rep)
    render_profiles(rep)
    if rep.get("coverage"):
        render_coverage(rep)
    render_findings(filter_report(rep, min_sev, show_pass), verbose)
    if rep.get("errors"):
        section("Warnings")
        for e in rep["errors"][:20]:
            warn(e["text"])



def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    fs = [f for f in rep.get("findings", []) if f["severity"] in ("critical", "high", "medium")]
    return fs[:n]



# ═══════════════════════════════════════════════════════════════
# REPORT FORMATS — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════

def report_to_txt(rep: Dict[str, Any], findings: Optional[List[Dict[str, Any]]] = None) -> str:
    fs = findings if findings is not None else filter_report(rep)
    s = rep["summary"]
    L: List[str] = []
    L.append("=" * 72)
    L.append("OAppArmor " + __version__ + " — Offline AppArmor Profile Audit")
    L.append("Generated : " + rep["generated"])
    L.append("Root      : " + rep["root"])
    L.append("Policy dir: " + rep["policy_dir"])
    L.append("Files     : " + str(rep["files_scanned"]) + "   Profiles: " + str(s["profiles"]))
    L.append("Score     : " + str(s["score"]) + "/100   Grade: " + s["grade"])
    L.append("Counts    : " + ", ".join(k + "=" + str(s["counts"].get(k, 0)) for k in SEVERITIES[:-1]))
    L.append("Modes     : " + ", ".join(k + "=" + str(v) for k, v in sorted(s["modes"].items())))
    if rep.get("error"):
        L.append("ERROR     : " + rep["error"])
    L.append("=" * 72)
    L.append("")
    L.append("PROFILES")
    L.append("-" * 72)
    for p in rep.get("profiles", []):
        L.append("  " + p["name"].ljust(40) + " " + p["mode"].ljust(11) + " score "
                 + str(p["score"]).rjust(3) + "  " + p["grade"])
    L.append("")
    if rep.get("coverage"):
        L.append("HIGH-RISK BINARY COVERAGE")
        L.append("-" * 72)
        for r in rep["coverage"]:
            L.append("  " + r["binary"].ljust(22) + " " + r["status"].ljust(18) + " " + r["path"])
        L.append("")
    L.append("FINDINGS (" + str(len(fs)) + ")")
    L.append("-" * 72)
    for f in fs:
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        L.append("[" + f["severity"].upper() + "] " + f["id"] + " " + f["title"])
        L.append("    profile : " + f["profile"])
        L.append("    location: " + loc)
        L.append("    detail  : " + f["detail"])
        if f.get("evidence"):
            L.append("    rule    : " + f["evidence"])
        if f.get("cwe") or f.get("mitre"):
            L.append("    mapping : " + f.get("cwe", "") + " / MITRE ATT&CK " + f.get("mitre", ""))
        if f.get("remediation"):
            L.append("    fix     : " + f["remediation"])
        L.append("")
    if rep.get("errors"):
        L.append("WARNINGS")
        L.append("-" * 72)
        for e in rep["errors"]:
            L.append("  " + e["text"])
    L.append("")
    L.append("— OAppArmor by " + __author__ + " · " + __website__)
    return "\n".join(L) + "\n"



def _md_cell(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")



def report_to_md(rep: Dict[str, Any], findings: Optional[List[Dict[str, Any]]] = None) -> str:
    fs = findings if findings is not None else filter_report(rep)
    s = rep["summary"]
    L: List[str] = []
    L.append("# OAppArmor Audit Report")
    L.append("")
    L.append("| Field | Value |")
    L.append("|---|---|")
    L.append("| Generated | " + rep["generated"] + " |")
    L.append("| Root | `" + rep["root"] + "` |")
    L.append("| Policy dir | `" + rep["policy_dir"] + "` |")
    L.append("| Files / Profiles | " + str(rep["files_scanned"]) + " / " + str(s["profiles"]) + " |")
    L.append("| Score | **" + str(s["score"]) + "/100 (" + s["grade"] + ")** |")
    L.append("| Findings | " + ", ".join(k + ": " + str(s["counts"].get(k, 0)) for k in SEVERITIES[:-1]) + " |")
    L.append("")
    L.append("## Profiles")
    L.append("")
    L.append("| Profile | Kind | Mode | Rules | Crit | High | Med | Grade |")
    L.append("|---|---|---|---:|---:|---:|---:|:-:|")
    for p in rep.get("profiles", []):
        c = p["counts"]
        L.append("| `" + _md_cell(p["name"]) + "` | " + p["kind"] + " | " + p["mode"] + " | "
                 + str(p["rules"]) + " | " + str(c["critical"]) + " | " + str(c["high"]) + " | "
                 + str(c["medium"]) + " | " + p["grade"] + " |")
    L.append("")
    if rep.get("coverage"):
        L.append("## High-Risk Binary Coverage")
        L.append("")
        L.append("| Binary | Path | Status | Profile |")
        L.append("|---|---|---|---|")
        for r in rep["coverage"]:
            L.append("| " + r["binary"] + " | `" + r["path"] + "` | " + r["status"] + " | "
                     + (", ".join(r["profiles"]) or "—") + " |")
        L.append("")
    L.append("## Findings (" + str(len(fs)) + ")")
    L.append("")
    for f in fs:
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        L.append("### [" + f["severity"].upper() + "] " + f["id"] + " — " + _md_cell(f["title"]))
        L.append("")
        L.append("- **Profile:** `" + _md_cell(f["profile"]) + "`")
        L.append("- **Location:** `" + _md_cell(loc) + "`")
        L.append("- **Detail:** " + _md_cell(f["detail"]))
        if f.get("evidence"):
            L.append("- **Rule:** `" + _md_cell(f["evidence"]) + "`")
        if f.get("cwe") or f.get("mitre"):
            L.append("- **Mapping:** " + f.get("cwe", "") + " · MITRE ATT&CK " + f.get("mitre", ""))
        if f.get("remediation"):
            L.append("- **Remediation:** " + _md_cell(f["remediation"]))
        L.append("")
    L.append("---")
    L.append("_Generated by OAppArmor " + __version__ + " — " + __website__ + "_")
    return "\n".join(L) + "\n"



def report_to_json(rep: Dict[str, Any], findings: Optional[List[Dict[str, Any]]] = None) -> str:
    data = dict(rep)
    data["findings"] = findings if findings is not None else filter_report(rep)
    return json.dumps(data, indent=2, default=lambda o: sorted(o) if isinstance(o, set) else str(o))



def report_to_csv(rep: Dict[str, Any], findings: Optional[List[Dict[str, Any]]] = None) -> str:
    fs = findings if findings is not None else filter_report(rep)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    for f in fs:
        w.writerow(f)
    return buf.getvalue()



def _sarif_uri(path: str, root: str) -> str:
    try:
        rel = os.path.relpath(path, root) if root and root != "/" else path
    except ValueError:
        rel = path
    rel = rel.replace(os.sep, "/")
    return rel.lstrip("/") if not rel.startswith("..") else path



def report_to_sarif(rep: Dict[str, Any], findings: Optional[List[Dict[str, Any]]] = None) -> str:
    fs = findings if findings is not None else filter_report(rep)
    used = sorted({f["id"] for f in fs})
    rules = []
    for rid in used:
        m = RULES.get(rid, {})
        tags = [t for t in (m.get("cwe", ""), "MITRE-" + m.get("mitre", "") if m.get("mitre") else "",
                            "apparmor", m.get("category", "")) if t]
        rules.append({
            "id": rid,
            "name": re.sub(r"[^A-Za-z0-9]+", "", m.get("title", rid).title())[:60] or rid,
            "shortDescription": {"text": m.get("title", rid)},
            "fullDescription": {"text": m.get("description", "")},
            "help": {"text": m.get("remediation", ""),
                     "markdown": "**Remediation:** " + m.get("remediation", "")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(m.get("severity", "info"), "note")},
            "properties": {"tags": tags, "security-severity": {
                "critical": "9.5", "high": "7.5", "medium": "5.0", "low": "3.0",
                "info": "1.0", "pass": "0.0"}.get(m.get("severity", "info"), "1.0")},
        })
    results = []
    for f in fs:
        loc: Dict[str, Any] = {"physicalLocation": {
            "artifactLocation": {"uri": _sarif_uri(f["file"], rep.get("root", "/"))}}}
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": max(1, f["line"])}
        results.append({
            "ruleId": f["id"],
            "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f["title"] + " — " + f["detail"] + " [profile " + f["profile"] + "]"},
            "locations": [loc],
            "properties": {"severity": f["severity"], "profile": f["profile"],
                           "cwe": f.get("cwe", ""), "mitre": f.get("mitre", "")},
            "partialFingerprints": {"oapparmor/v1": hashlib.sha256(
                (f["id"] + f["profile"] + f["detail"]).encode("utf-8", "replace")).hexdigest()[:32]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OAppArmor", "version": __version__,
                                "informationUri": "https://" + __website__,
                                "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": not rep.get("error"),
                             "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}],
        }],
    }
    return json.dumps(sarif, indent=2)



_FORMATS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
            "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
            "sarif": (report_to_sarif, ".sarif")}



def format_report(rep: Dict[str, Any], fmt: str, findings: Optional[List[Dict[str, Any]]] = None) -> str:
    fn, _ext = _FORMATS.get(fmt, _FORMATS["txt"])
    return fn(rep, findings)



# ═══════════════════════════════════════════════════════════════
# SAVE / EXPORT / CLIPBOARD
# ═══════════════════════════════════════════════════════════════

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)



def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False




def offer_export(rep: Optional[Dict[str, Any]], label: str = "") -> None:
    """Format picker → save chooser."""
    if not rep:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  SARIF 2.1.0")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    key = {"1": "txt", "2": "md", "3": "json", "4": "csv", "5": "sarif"}.get(fmt, "txt")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "oapparmor-" + (label or "scan") + "-" + ts
    fs = filter_report(rep, CONFIG.get("min_severity", "info"), bool(CONFIG.get("show_pass")))
    offer_save(format_report(rep, key, fs), base + _FORMATS[key][1], ask_first=False)



def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
