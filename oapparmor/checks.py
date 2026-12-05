from .common import *  # noqa: F401,F403
from .config import CONFIG
from .findings import finding
from .policy import PolicyContext, ProfileView, expand_vars, glob_matches, make_sample, merge_variables, profile_mode
from .rules import RULES
from .ui import C, _GRADE_COLOR, color, progress_bar, stamp
from . import state



def _ev(r: Dict[str, Any]) -> str:
    return r.get("raw", "") + ("   [via " + r["via"] + "]" if r.get("via") else "")



def _rline(r: Dict[str, Any], prof: Dict[str, Any]) -> int:
    if r.get("via"):
        return prof["line"]
    return int(r.get("line", prof["line"]))



def check_mode(v: ProfileView, out: List[Dict[str, Any]]) -> None:
    p = v.p
    fl = set(p.get("flags", []))
    nm, fn, ln = p["full_name"], p["file"], p["line"]
    if "complain" in fl:
        out.append(finding("AA001", nm, fn, ln, "flags=(" + ",".join(p["flags"]) + ")",
                           p.get("header", "")))
    if "unconfined" in fl:
        out.append(finding("AA002", nm, fn, ln, "flags include 'unconfined'",
                           "flags=(" + ",".join(p["flags"]) + ")"))
    for f in ("kill", "prompt", "default_allow"):
        if f in fl:
            sev = "high" if f == "default_allow" else "medium"
            out.append(finding("AA003", nm, fn, ln, "flag '" + f + "' set", "", severity=sev))
    if "attach_disconnected" in fl:
        out.append(finding("AA004", nm, fn, ln, "attach_disconnected is set"))
    if "chroot_relative" in fl:
        out.append(finding("AA005", nm, fn, ln, "chroot_relative path mediation"))
    odd = [f for f in fl if f.split("=")[0] not in _KNOWN_FLAGS
           and not f.startswith(("error=", "attach_disconnected.path"))]
    if odd:
        out.append(finding("AA006", nm, fn, ln, "unrecognised flag(s): " + ", ".join(sorted(odd))))
    if profile_mode(p) == "enforce":
        out.append(finding("AA900", nm, fn, ln, "enforce mode"))



def check_lifecycle(v: ProfileView, out: List[Dict[str, Any]]) -> None:
    p = v.p
    if p.get("parent"):
        return
    if p.get("disabled"):
        out.append(finding("AA010", p["full_name"], p["file"], p["line"],
                           "disable/" + Path(p["file"]).name + " exists"))
    if p.get("force_complain"):
        out.append(finding("AA011", p["full_name"], p["file"], p["line"],
                           "force-complain/" + Path(p["file"]).name + " exists"))



def check_files(v: ProfileView, out: List[Dict[str, Any]]) -> None:
    p = v.p
    nm, fn = p["full_name"], p["file"]
    seen: Set[Tuple[str, int]] = set()

    def add(rid: str, r: Dict[str, Any], detail: str, sev: Optional[str] = None) -> None:
        key = (rid, id(r))
        if key in seen:
            return
        seen.add(key)
        out.append(finding(rid, nm, fn, _rline(r, p), detail, _ev(r), severity=sev))

    for r in v.candidates():
        if r.get("deny"):
            continue
        if r.get("kind") == "file_all":
            add("AA022", r, "bare 'file,' rule")
        elif r.get("kind") == "all":
            add("AA022", r, "bare 'all,' rule grants every permission class", "critical")
    for r in v.file_rules():
        acc = r.get("access", set())
        if v.is_global(r):
            if acc & {"w", "a", "k"}:
                add("AA020", r, "global glob '" + r["path"] + "' with '" + r.get("perm_str", "") + "'")
            elif "r" in acc:
                add("AA021", r, "global glob '" + r["path"] + "' readable")
        # W^X in a single rule
        if acc & {"w", "a"} and (r.get("exec") or "m" in acc):
            add("AA025" if r.get("exec") else "AA029", r,
                "same rule grants write and " + ("exec '" + r["exec"] + "'" if r.get("exec") else "mmap"))
    # targeted probes (deny-aware)
    for t in _AUTH_FILES:
        r = v.allowed_by(t, {"w", "a"})
        if r:
            add("AA023", r, "can write " + t)
    for t in _CRED_FILES:
        r = v.allowed_by(t, {"r"})
        if r and not v.is_global(r):
            add("AA024", r, "can read " + t)
        elif r:
            add("AA024", r, "can read " + t + " (via global rule)")
    for t in _RAW_DEVICES:
        r = v.allowed_by(t, {"r", "w", "a"})
        if r:
            add("AA026", r, "access to " + t)
    for t in _POLICY_FILES:
        r = v.allowed_by(t, {"w", "a"})
        if r:
            add("AA031", r, "can write " + t)
    for t in _SYSCODE:
        r = v.allowed_by(t, {"w", "a"})
        if r and not v.is_global(r):
            add("AA032", r, "can write " + t)
    for t in _HOME_PROBE:
        r = v.allowed_by(t, {"w", "a"})
        if r and not r.get("owner") and not v.is_global(r):
            add("AA027", r, "non-owner write to " + t)
    for t in _TMP_PROBE:
        r = v.allowed_by(t, {"w", "a"})
        if r and not r.get("owner") and not v.is_global(r):
            add("AA028", r, "non-owner write to " + t)
    # home read without owner
    for r in v.file_rules():
        if r.get("owner") or v.is_global(r):
            continue
        if "r" in r.get("access", set()) and any(v.covers(r, t) for t in _HOME_PROBE[:1]):
            add("AA107", r, "home read without 'owner': " + r["path"])
    # broad link permission
    for r in v.file_rules():
        if "l" in r.get("access", set()) and ("**" in r.get("path", "") or v.is_global(r)):
            add("AA030", r, "link permission on '" + r["path"] + "'")
    # cross-rule W^X: writable rule covering an exec/mmap rule's sample path
    writers = [r for r in v.file_rules() if r.get("access", set()) & {"w", "a"}]
    for r in v.file_rules():
        ex = r.get("exec")
        mm = "m" in r.get("access", set())
        if not (ex or mm):
            continue
        for e in expand_vars(r.get("path", ""), v.vars)[:8]:
            sample = make_sample(e)
            for w in writers:
                if w is r:
                    continue
                if v.covers(w, sample) and not v.denied(sample, {"w", "a"}):
                    if ex:
                        add("AA025", r, "exec '" + ex + "' on " + r["path"] + " which is writable via '"
                            + w.get("raw", "") + "'")
                    else:
                        add("AA029", r, "mmap on " + r["path"] + " which is writable via '"
                            + w.get("raw", "") + "'")
                    break



def check_exec(v: ProfileView, out: List[Dict[str, Any]]) -> None:
    p = v.p
    nm, fn = p["full_name"], p["file"]
    trans = []
    has_ux = False
    for r in v.file_rules():
        ex = r.get("exec", "")
        if not ex:
            continue
        trans.append(ex + " " + r["path"])
        ln = _rline(r, p)
        if "u" in ex.lower():
            has_ux = True
            if v.is_global(r):
                out.append(finding("AA040", nm, fn, ln, "'" + r["path"] + " " + r["perm_str"] + "'", _ev(r)))
            else:
                hit = [s for s in _SHELLS if v.covers(r, s)]
                if hit:
                    out.append(finding("AA042", nm, fn, ln, "unconfined: " + ", ".join(hit[:4]), _ev(r)))
                else:
                    out.append(finding("AA041", nm, fn, ln, r["path"] + " -> unconfined", _ev(r)))
        elif "i" in ex and ex.replace("i", "").replace("x", "") == "":
            if v.is_global(r) or sum(1 for b in _BINDIR_PROBE if v.covers(r, b)) >= 1:
                out.append(finding("AA044", nm, fn, ln, "ix on '" + r["path"] + "'", _ev(r)))
        core = ex.replace("i", "").replace("x", "")
        if core and core in ("u", "p", "c", "pu", "cu", "up", "uc"):
            out.append(finding("AA043", nm, fn, ln, "'" + ex + "' keeps environment for " + r["path"], _ev(r)))
    for r in v.candidates():
        if r.get("kind") == "change_profile" and not r.get("deny"):
            tgt = r.get("target", "")
            if r.get("bare") or tgt in ("", "unconfined", "**", "*", "/**") or tgt.startswith("unconfined"):
                out.append(finding("AA045", nm, fn, _rline(r, p),
                                   "change_profile target: " + (tgt or "<any>"), _ev(r)))
    if trans:
        out.append(finding("AA046", nm, fn, p["line"],
                           str(len(trans)) + " transition(s): " + "; ".join(trans[:6])
                           + (" …" if len(trans) > 6 else "")))
    if not has_ux and profile_mode(p) == "enforce":
        out.append(finding("AA903", nm, fn, p["line"], "no ux/Ux"))



def check_proc(v: ProfileView, out: List[Dict[str, Any]]) -> None:
    p = v.p
    nm, fn = p["full_name"], p["file"]
    mem_hit = None
    for t in _PROC_MEM:
        mem_hit = v.allowed_by(t, {"r", "w", "a"})
        if mem_hit:
            break
    if mem_hit:
        out.append(finding("AA050", nm, fn, _rline(mem_hit, p),
                           "/proc/<pid>/mem reachable via '" + mem_hit.get("path", mem_hit.get("raw", "")) + "'",
                           _ev(mem_hit)))
    explicit_deny = v.denied(_PROC_MEM[1], {"r", "w"})
    if explicit_deny:
        out.append(finding("AA901", nm, fn, p["line"], "deny rule covers /proc/<pid>/mem"))
    elif not mem_hit:
        wide = None
        for r in v.file_rules():
            if any(v.covers(r, t) for t in _PROC_WIDE) and not v.is_global(r):
                wide = r
                break
        if wide:
            out.append(finding("AA051", nm, fn, _rline(wide, p),
                               "broad /proc rule '" + wide["path"] + "' without deny for /proc/*/mem",
                               _ev(wide)))
    for t in _PROC_SYS:
        r = v.allowed_by(t, {"w", "a"})
        if r:
            out.append(finding("AA055", nm, fn, _rline(r, p), "can write " + t, _ev(r)))
            break
    for r in v.candidates():
        if r.get("deny"):
            continue
        k = r.get("kind")
        if k == "ptrace":
            perms = set(r.get("perms", []))
            peer = r.get("peer", "")
            if "unconfined" in peer:
                out.append(finding("AA054", nm, fn, _rline(r, p), "peer=" + peer, _ev(r)))
            elif r.get("bare") or (not peer and (not perms or "trace" in perms)):
                out.append(finding("AA052", nm, fn, _rline(r, p),
                                   "ptrace " + (r.get("args") or "<all>"), _ev(r)))
        elif k == "signal":
            if r.get("bare") or (not r.get("peer") and "set=" not in r.get("args", "")):
                out.append(finding("AA053", nm, fn, _rline(r, p),
                                   "signal " + (r.get("args") or "<all>"), _ev(r)))



def check_caps(v: ProfileView, out: List[Dict[str, Any]]) -> None:
    p = v.p
    nm, fn = p["full_name"], p["file"]
    dangerous = False
    denied_caps: Set[str] = set()
    for r in v.all_rules():
        if r.get("kind") == "capability" and r.get("deny"):
            denied_caps.update(r.get("caps", []))
    for r in v.candidates():
        if r.get("kind") != "capability" or r.get("deny"):
            continue
        ln = _rline(r, p)
        caps = r.get("caps", [])
        if not caps:
            out.append(finding("AA060", nm, fn, ln, "bare 'capability,'", _ev(r)))
            dangerous = True
            continue
        for rid, (_g, lst) in _CAP_GROUPS.items():
            hit = [c for c in caps if c in lst and c not in denied_caps]
            if not hit:
                continue
            sev = None
            if rid == "AA068" or rid == "AA066" or rid == "AA067" or rid == "AA065":
                sevs = [_CAP_SEVERITY.get(c, RULES[rid]["severity"]) for c in hit]
                sev = max(sevs, key=lambda s: _SEV_RANK.get(s, 0))
            out.append(finding(rid, nm, fn, ln, "capability " + ", ".join(hit), _ev(r), severity=sev))
            if rid in ("AA061", "AA062", "AA063", "AA064", "AA065"):
                dangerous = True
        unknown = [c for c in caps if c not in _ALL_CAPS]
        if unknown:
            p["errors"].append({"line": ln, "text": "unknown capability: " + ", ".join(unknown)})
    if not dangerous and profile_mode(p) == "enforce":
        out.append(finding("AA902", nm, fn, p["line"], "no high-risk capabilities"))



def check_network(v: ProfileView, out: List[Dict[str, Any]]) -> None:
    p = v.p
    nm, fn = p["full_name"], p["file"]
    for r in v.candidates():
        if r.get("kind") != "network" or r.get("deny"):
            continue
        ln = _rline(r, p)
        toks = r.get("net", [])
        if not toks:
            out.append(finding("AA070", nm, fn, ln, "bare 'network,'", _ev(r)))
            continue
        if "raw" in toks or "packet" in toks:
            out.append(finding("AA071", nm, fn, ln, "network " + " ".join(toks), _ev(r)))
        elif "netlink" in toks and len(toks) == 1:
            out.append(finding("AA072", nm, fn, ln, "network netlink (all types)", _ev(r)))



def check_mount(v: ProfileView, out: List[Dict[str, Any]]) -> None:
    p = v.p
    nm, fn = p["full_name"], p["file"]
    for r in v.candidates():
        if r.get("deny"):
            continue
        k = r.get("kind")
        ln = _rline(r, p)
        a = r.get("args", "")
        if k == "mount":
            if r.get("bare") or ("fstype" not in a and "options" not in a and "->" not in a):
                out.append(finding("AA080", nm, fn, ln, "mount " + (a or "<anything>"), _ev(r)))
            elif "->" in a and re.search(r"->\s*/(\*\*)?\s*$", a):
                out.append(finding("AA080", nm, fn, ln, "mount onto '/' or '/**'", _ev(r)))
        elif k == "pivot_root":
            if r.get("bare") or "->" not in a and "oldroot" not in a:
                out.append(finding("AA081", nm, fn, ln, "pivot_root " + (a or "<anything>"), _ev(r)))
        elif k in ("umount", "remount"):
            if r.get("bare") or a.strip() in ("/**", "/", "**"):
                out.append(finding("AA082", nm, fn, ln, k + " " + (a or "<anything>"), _ev(r)))
        elif k == "userns":
            out.append(finding("AA083", nm, fn, ln, "userns " + (a or "create"), _ev(r)))
        elif k == "io_uring":
            out.append(finding("AA084", nm, fn, ln, "io_uring " + (a or "<all>"), _ev(r)))



def check_ipc(v: ProfileView, out: List[Dict[str, Any]]) -> None:
    p = v.p
    nm, fn = p["full_name"], p["file"]
    for r in v.candidates():
        if r.get("deny"):
            continue
        k = r.get("kind")
        ln = _rline(r, p)
        a = r.get("args", "")
        if k == "dbus":
            if r.get("bare"):
                out.append(finding("AA090", nm, fn, ln, "bare 'dbus,'", _ev(r)))
            else:
                hit = [s for s in _PRIV_DBUS if s in a or s.replace(".", "/") in a]
                if hit and "member=" not in a:
                    out.append(finding("AA091", nm, fn, ln, "privileged: " + ", ".join(hit), _ev(r)))
        elif k == "unix" and r.get("bare"):
            out.append(finding("AA092", nm, fn, ln, "bare 'unix,'", _ev(r)))
        elif k == "mqueue" and r.get("bare"):
            out.append(finding("AA093", nm, fn, ln, "bare 'mqueue,'", _ev(r)))



def check_structure(v: ProfileView, doc: Dict[str, Any], out: List[Dict[str, Any]]) -> None:
    p = v.p
    nm, fn = p["full_name"], p["file"]
    own = [r for r in v.own]
    if not own and not p["includes"] and not p["children"]:
        out.append(finding("AA100", nm, fn, p["line"], "profile body is empty"))
    elif not own and not v.local and v.only_base and not p["children"]:
        out.append(finding("AA101", nm, fn, p["line"],
                           "includes: " + ", ".join(i["target"] for i in p["includes"])))
    for inc in v.missing:
        out.append(finding("AA102", nm, fn, inc.get("line", p["line"]),
                           "missing include <" + inc.get("target", "") + ">", inc.get("raw", "")))
    for e in p.get("errors", []):
        out.append(finding("AA103", nm, fn, e.get("line", p["line"]), "unparsed: " + e.get("text", "")[:120],
                           e.get("text", "")))
    att = p.get("attach", "")
    if att and not p.get("parent"):
        broad = sum(1 for b in ("/usr/bin/oaa_q1", "/usr/sbin/oaa_q2", "/opt/oaa_q3/oaa_bin")
                    if glob_matches(att, b, v.vars))
        if broad >= 1:
            out.append(finding("AA105", nm, fn, p["line"], "attachment '" + att + "' is a wide glob"))
    if own and not v.deny_rules() and profile_mode(p) == "enforce":
        out.append(finding("AA106", nm, fn, p["line"], "no deny rules in own or included policy"))



def audit_profile(prof: Dict[str, Any], doc: Dict[str, Any], ctx: PolicyContext) -> Tuple[List[Dict[str, Any]], ProfileView]:
    out: List[Dict[str, Any]] = []
    doc_vars = merge_variables(ctx.variables, doc.get("preamble", []))
    v = ProfileView(prof, ctx, doc_vars)
    try:
        v.load_includes(bool(CONFIG.get("follow_includes", True)))
    except Exception as e:  # tolerant
        prof["errors"].append({"line": prof["line"], "text": "include resolution failed: " + str(e)})
    for fn in (check_mode, check_lifecycle, check_files, check_exec, check_proc,
               check_caps, check_network, check_mount, check_ipc):
        try:
            fn(v, out)
        except Exception as e:
            prof["errors"].append({"line": prof["line"], "text": fn.__name__ + " failed: " + str(e)})
    try:
        check_structure(v, doc, out)
    except Exception as e:
        out.append(finding("AA103", prof["full_name"], prof["file"], prof["line"],
                           "structure check failed: " + str(e)))
    return out, v



# ═══════════════════════════════════════════════════════════════
# SCAN ORCHESTRATION
# ═══════════════════════════════════════════════════════════════

def _letter(score: float) -> str:
    if score >= 97:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    if score >= 50:
        return "E"
    return "F"



def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))



def profile_score(fs: List[Dict[str, Any]]) -> int:
    pen = 0
    seen: Set[str] = set()
    for f in fs:
        key = f["id"] + "|" + f["detail"][:40]
        if key in seen:
            continue
        seen.add(key)
        pen += _SEV_PENALTY.get(f["severity"], 0)
    return max(0, 100 - pen)



def coverage_check(ctx: PolicyContext, profiles: List[Dict[str, Any]],
                   installed_only: bool = True) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    rows: List[Dict[str, Any]] = []
    out: List[Dict[str, Any]] = []
    tops = [p for p in profiles if not p.get("parent")]
    for label, paths, role in HIGH_RISK_BINARIES:
        present: List[str] = []
        for pth in paths:
            if any(ch in pth for ch in "*?["):
                try:
                    base = ctx.under_root(pth.split("*")[0].rsplit("/", 1)[0])
                    rel = pth[len(pth.split("*")[0].rsplit("/", 1)[0]) + 1:]
                    if base.is_dir():
                        for x in base.glob(rel):
                            present.append("/" + str(x.relative_to(ctx.root)).lstrip("/"))
                except (OSError, ValueError):
                    pass
            elif os.path.lexists(str(ctx.under_root(pth))):
                present.append(pth)
        installed = bool(present)
        if installed_only and not installed:
            continue
        probe = present or [p for p in paths if "*" not in p] or [paths[0].replace("*", "16")]
        matches = []
        for prof in tops:
            att = prof.get("attach") or ""
            if not att:
                continue
            try:
                if any(glob_matches(att, b, ctx.variables) for b in probe):
                    matches.append(prof)
            except Exception:
                continue
        if not matches:
            status = "missing"
            out.append(finding("AA120", label, probe[0], 0,
                               label + " (" + role + ") at " + probe[0] + " has no profile"))
        else:
            modes = [profile_mode(m) for m in matches]
            if all(m in ("disabled", "complain", "unconfined", "default_allow") for m in modes):
                status = "weak:" + "/".join(sorted(set(modes)))
                out.append(finding("AA121", label, matches[0]["file"], matches[0]["line"],
                                   label + " profile '" + matches[0]["full_name"] + "' is " + "/".join(sorted(set(modes)))))
            else:
                status = "enforced"
        rows.append({"binary": label, "path": probe[0], "role": role, "installed": installed,
                     "status": status, "profiles": [m["full_name"] for m in matches]})
    return rows, out



def audit_documents(ctx: PolicyContext, docs: List[Dict[str, Any]],
                    leftovers: Optional[List[Path]] = None, coverage: bool = False,
                    progress: bool = False) -> Dict[str, Any]:
    t0 = time.time()
    findings: List[Dict[str, Any]] = []
    prof_rows: List[Dict[str, Any]] = []
    all_profiles: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    total = len(docs)
    for idx, doc in enumerate(docs, 1):
        if progress and sys.stdout.isatty() and not state._NO_COLOR:
            sys.stdout.write("\r" + progress_bar(idx, total, label=Path(doc["file"]).name[:30] + " " * 10))
            sys.stdout.flush()
        fp = Path(doc["file"])
        for e in doc.get("errors", []):
            findings.append(finding("AA103", "<file>", doc["file"], e.get("line", 0),
                                    "unparsed: " + e.get("text", "")[:120], e.get("text", "")))
        if doc["profiles"] and not doc.get("abi"):
            findings.append(finding("AA104", doc["profiles"][0]["full_name"], doc["file"], 1,
                                    "no 'abi <abi/x.y>,' statement"))
        disabled = ctx.is_disabled(fp) if doc.get("in_policy_dir", True) else False
        forced = ctx.is_force_complain(fp) if doc.get("in_policy_dir", True) else False
        for prof in doc["profiles"]:
            prof["disabled"] = disabled
            prof["force_complain"] = forced
            try:
                fs, view = audit_profile(prof, doc, ctx)
            except Exception as e:
                fs = [finding("AA103", prof.get("full_name", "?"), doc["file"], prof.get("line", 0),
                              "audit failure: " + str(e))]
                view = None
            findings.extend(fs)
            all_profiles.append(prof)
            nonpass = [f for f in fs if f["severity"] != "pass"]
            sc = profile_score(nonpass)
            counts = {s: sum(1 for f in nonpass if f["severity"] == s) for s in SEVERITIES[:-1]}
            prof_rows.append({
                "name": prof["full_name"], "kind": prof["kind"], "file": doc["file"],
                "line": prof["line"], "attach": prof.get("attach", ""),
                "flags": prof.get("flags", []), "mode": profile_mode(prof),
                "rules": len(prof["rules"]),
                "inherited_rules": len(view.inherited) if view else 0,
                "local_rules": len(view.local) if view else 0,
                "includes": [i.get("target", "") for i in prof["includes"]],
                "children": prof["children"], "disabled": disabled, "force_complain": forced,
                "score": sc, "grade": _letter(sc), "counts": counts,
                "capabilities": sorted({c for r in prof["rules"] if r.get("kind") == "capability"
                                        and not r.get("deny") for c in (r.get("caps") or ["ALL"])}),
                "network": [("deny " if r.get("deny") else "") + (" ".join(r.get("net", [])) or "ALL")
                            for r in prof["rules"] if r.get("kind") == "network"],
                "exec": [r.get("exec", "") + " " + r.get("path", "") for r in prof["rules"]
                         if r.get("kind") == "file" and r.get("exec") and not r.get("deny")],
            })
    if progress and sys.stdout.isatty() and not state._NO_COLOR:
        sys.stdout.write("\r" + " " * 70 + "\r")
    for lf in leftovers or []:
        findings.append(finding("AA012", "<file>", str(lf), 0, "leftover file " + lf.name))
    cov_rows: List[Dict[str, Any]] = []
    if coverage:
        cov_rows, cov_f = coverage_check(ctx, all_profiles,
                                         bool(CONFIG.get("coverage_installed_only", True)))
        findings.extend(cov_f)
    # de-duplicate
    uniq: List[Dict[str, Any]] = []
    keys: Set[Tuple[Any, ...]] = set()
    for f in findings:
        k = (f["id"], f["profile"], f["file"], f["line"], f["detail"])
        if k not in keys:
            keys.add(k)
            uniq.append(f)
    uniq.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["file"], f["line"], f["id"]))
    real = [f for f in uniq if f["severity"] != "pass"]
    counts = {s: sum(1 for f in uniq if f["severity"] == s) for s in SEVERITIES}
    modes: Dict[str, int] = {}
    for r in prof_rows:
        if r["kind"] in ("profile",):
            modes[r["mode"]] = modes.get(r["mode"], 0) + 1
    scores = [r["score"] for r in prof_rows if r["kind"] == "profile"] or [r["score"] for r in prof_rows]
    overall = round(sum(scores) / len(scores), 1) if scores else 100.0
    if counts["critical"]:
        overall = min(overall, 59.0)
    elif counts["high"] >= 3:
        overall = min(overall, 69.0)
    for w in ctx.warnings:
        errors.append({"text": w})
    return {
        "tool": "OAppArmor", "version": __version__, "generated": stamp(),
        "root": str(ctx.root), "policy_dir": str(ctx.aa_dir),
        "tunables": ctx.tunables_loaded, "files_scanned": len(docs),
        "profiles": prof_rows, "findings": uniq, "coverage": cov_rows, "errors": errors,
        "summary": {"counts": counts, "modes": modes, "profiles": len(prof_rows),
                    "issues": len(real), "score": overall, "grade": _letter(overall),
                    "elapsed": round(time.time() - t0, 3)},
    }
