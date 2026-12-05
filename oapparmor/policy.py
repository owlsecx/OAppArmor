from .common import *  # noqa: F401,F403
from .config import CONFIG



def lex_policy(text: str) -> List[Tuple[str, str, int]]:
    """Return a list of (kind, text, line) events: stmt / open / close / bad."""
    events: List[Tuple[str, str, int]] = []
    buf: List[str] = []
    line = 1
    start = 1
    in_q = False
    glob = 0
    paren = 0
    n = len(text)
    i = 0

    def cur() -> str:
        return "".join(buf).strip()

    def emit(kind: str) -> None:
        nonlocal buf, glob, paren
        s = cur()
        if s or kind in ("close",):
            events.append((kind, s, start))
        buf = []
        glob = 0
        paren = 0

    while i < n:
        ch = text[i]
        if not buf or not cur():
            if not ch.isspace():
                start = line
        if in_q:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                if text[i + 1] == "\n":
                    line += 1
                i += 2
                continue
            if ch == '"':
                in_q = False
            elif ch == "\n":
                line += 1
            i += 1
            continue
        if ch == '"':
            in_q = True
            buf.append(ch)
            i += 1
            continue
        if ch == "#":
            prev = buf[-1] if buf else "\n"
            if prev.isspace() or not buf:
                eol = text.find("\n", i)
                if eol < 0:
                    eol = n
                chunk = text[i:eol]
                if chunk.startswith("#include") and not cur():
                    buf = [chunk]
                    start = line
                    emit("stmt")
                i = eol
                continue
        if ch == "\n":
            s = cur()
            if s and glob == 0 and paren == 0 and _NL_TERMINATED.match(s):
                emit("stmt")
            elif buf:
                buf.append(" ")
            line += 1
            i += 1
            continue
        if ch == "{":
            prev = buf[-1] if buf else " "
            nxt = text[i + 1] if i + 1 < n else "\n"
            if glob == 0 and (prev.isspace() or prev == ")") and nxt.isspace() and cur():
                emit("open")
                i += 1
                continue
            if glob == 0 and not cur() and nxt.isspace():
                # orphan '{' — header on a previous statement; treat as anonymous block
                events.append(("open", "", line))
                i += 1
                continue
            glob += 1
            buf.append(ch)
            i += 1
            continue
        if ch == "}":
            if glob > 0:
                glob -= 1
                buf.append(ch)
                i += 1
                continue
            if cur():
                events.append(("bad", cur() + "  (missing ',' before '}')", start))
            buf = []
            paren = 0
            events.append(("close", "", line))
            i += 1
            continue
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "," and glob == 0 and paren == 0:
            emit("stmt")
            i += 1
            continue
        buf.append(ch)
        i += 1
    if cur():
        s = cur()
        if _NL_TERMINATED.match(s):
            events.append(("stmt", s, start))
        else:
            events.append(("bad", s + "  (unterminated statement)", start))
    return events



def split_tokens(s: str) -> List[str]:
    """Whitespace split that keeps "quoted strings" and (paren groups) intact."""
    out: List[str] = []
    buf: List[str] = []
    in_q = False
    depth = 0
    for ch in s:
        if in_q:
            buf.append(ch)
            if ch == '"':
                in_q = False
            continue
        if ch == '"':
            in_q = True
            buf.append(ch)
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch.isspace() and depth == 0:
            if buf:
                out.append("".join(buf))
                buf = []
            continue
        buf.append(ch)
    if buf:
        out.append("".join(buf))
    return out



def unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] == '"':
        return s[1:-1]
    return s



def _is_pathlike(tok: str) -> bool:
    t = unquote(tok)
    return bool(t) and t[0] in "/@{" or t.startswith("**")



def split_perms(perms: str) -> Tuple[Set[str], str]:
    """Split an AppArmor permission string into (access set, exec mode)."""
    ex = ""
    m = re.search(r"([iuUpPcC]{0,3})x", perms)
    rest = perms
    if m:
        ex = m.group(1) + "x"
        rest = perms[:m.start()] + perms[m.end():]
    acc = {c for c in rest if c in "rwaklm"}
    if ex:
        acc.add("x")
    return acc, ex



def classify(text: str, line: int) -> Dict[str, Any]:
    """Turn a raw statement into a structured rule dict (never raises)."""
    raw = text.strip()
    rule: Dict[str, Any] = {"raw": raw, "line": line, "kind": "unknown",
                            "deny": False, "audit": False, "owner": False,
                            "args": "", "bare": False}
    try:
        inc = _INCLUDE_RE.match(raw)
        if inc:
            tgt = inc.group(2) or inc.group(3) or inc.group(4) or ""
            rule.update(kind="include", target=tgt.strip(), magic=bool(inc.group(2)),
                        conditional=bool(inc.group(1)))
            return rule
        vm = _VAR_RE.match(raw)
        if vm:
            vals = [unquote(v) for v in split_tokens(vm.group(3))]
            rule.update(kind="variable", name=vm.group(1), op=vm.group(2), values=vals)
            return rule
        toks = split_tokens(raw)
        while toks:
            t = toks[0]
            if t in _QUALIFIERS:
                if t == "deny":
                    rule["deny"] = True
                elif t == "audit":
                    rule["audit"] = True
                elif t == "owner":
                    rule["owner"] = True
                toks.pop(0)
            elif t.startswith("priority="):
                toks.pop(0)
            else:
                break
        if not toks:
            rule["kind"] = "unknown"
            return rule
        kw = toks[0]
        args = " ".join(toks[1:]).strip()
        rule["args"] = args
        rule["bare"] = not args
        if kw == "abi":
            rule["kind"] = "abi"
            return rule
        if kw == "alias":
            rule["kind"] = "alias"
            return rule
        if kw == "capability":
            rule["kind"] = "capability"
            rule["caps"] = [c.lower() for c in toks[1:]]
            return rule
        if kw == "network":
            rule["kind"] = "network"
            rule["net"] = [c.lower() for c in toks[1:]]
            return rule
        if kw in ("set", "rlimit"):
            rule["kind"] = "rlimit"
            return rule
        if kw in ("mount", "remount", "umount", "unmount", "pivot_root", "ptrace", "signal",
                  "dbus", "unix", "change_profile", "change_hat", "userns", "io_uring",
                  "mqueue", "all"):
            rule["kind"] = "umount" if kw == "unmount" else kw
            pm = _PAREN_RE.search(args)
            perms: List[str] = []
            if pm and not args.startswith("peer"):
                perms = [p.strip() for p in re.split(r"[,\s]+", pm.group(1)) if p.strip()]
            else:
                for tk in toks[1:]:
                    if tk in ("send", "receive", "bind", "eavesdrop", "read", "readby",
                              "trace", "tracedby", "connect", "create", "listen", "accept",
                              "r", "w", "rw"):
                        perms.append(tk)
            rule["perms"] = perms
            pe = _PEER_RE.search(args)
            rule["peer"] = pe.group(1) if pe else ""
            if kw == "change_profile":
                tm = re.search(r"->\s*(\S+)", args)
                rule["target"] = unquote(tm.group(1)) if tm else ""
            return rule
        if kw == "file" or kw == "link":
            rest = toks[1:]
            if kw == "file" and not rest:
                rule["kind"] = "file_all"
                return rule
            if kw == "link":
                rest = [r for r in rest if r != "subset"]
                if len(rest) >= 3 and rest[1] == "->":
                    rule.update(kind="file", path=unquote(rest[0]), access={"l"},
                                exec="", perm_str="l", target=unquote(rest[2]))
                    return rule
                rule["kind"] = "unknown"
                return rule
            toks = rest
        # path-first:  PATH PERMS [-> TARGET]
        if len(toks) >= 2 and _is_pathlike(toks[0]) and _PERM_RE.match(toks[1]):
            acc, ex = split_perms(toks[1])
            tgt = ""
            if len(toks) >= 4 and toks[2] == "->":
                tgt = unquote(toks[3])
            rule.update(kind="file", path=unquote(toks[0]), access=acc, exec=ex,
                        perm_str=toks[1], target=tgt)
            return rule
        # perm-first:  PERMS PATH [-> TARGET]
        if len(toks) >= 2 and _PERM_RE.match(toks[0]) and _is_pathlike(toks[1]):
            acc, ex = split_perms(toks[0])
            tgt = ""
            if len(toks) >= 4 and toks[2] == "->":
                tgt = unquote(toks[3])
            rule.update(kind="file", path=unquote(toks[1]), access=acc, exec=ex,
                        perm_str=toks[0], target=tgt)
            return rule
        if len(toks) == 1 and _is_pathlike(toks[0]):
            rule["kind"] = "unknown"
            rule["why"] = "path without permissions"
            return rule
    except Exception as e:  # tolerant: never crash on odd input
        rule["kind"] = "unknown"
        rule["why"] = "classifier error: " + str(e)
    return rule



def parse_header(h: str) -> Dict[str, Any]:
    hd: Dict[str, Any] = {"kind": "profile", "name": "", "attach": "", "flags": [],
                          "header": h, "quals": []}
    s = h.strip()
    s = _XATTR_RE.sub("", s)
    m = _FLAGS_TAIL_RE.search(s)
    if m and not s.startswith("if "):
        hd["flags"] = [f.strip().lower() for f in re.split(r"[,\s]+", m.group(1)) if f.strip()]
        s = s[:m.start()].strip()
    else:
        m2 = _FLAGS_BARE_RE.search(s)
        if m2:
            hd["flags"] = [f.strip().lower() for f in m2.group(1).split(",") if f.strip()]
            s = s[:m2.start()].strip()
    if s.startswith("if ") or s == "else" or s.startswith("else "):
        hd["kind"] = "cond"
        return hd
    toks = split_tokens(s)
    quals = []
    while toks and toks[0] in _QUALIFIERS:
        quals.append(toks.pop(0))
    hd["quals"] = quals
    if not toks:
        hd["kind"] = "ruleblock" if quals else "anon"
        return hd
    first = toks[0]
    if first.startswith("^"):
        hd["kind"] = "hat"
        hd["name"] = unquote(first[1:] or (toks[1] if len(toks) > 1 else ""))
        return hd
    if first == "hat":
        hd["kind"] = "hat"
        hd["name"] = unquote(toks[1]) if len(toks) > 1 else ""
        return hd
    if first == "profile":
        hd["name"] = unquote(toks[1]) if len(toks) > 1 else ""
        hd["attach"] = unquote(toks[2]) if len(toks) > 2 else ""
        if not hd["attach"] and hd["name"].startswith("/"):
            hd["attach"] = hd["name"]
        return hd
    if first.startswith(":"):
        # namespaced profile  :ns:name
        hd["name"] = first
        hd["attach"] = unquote(toks[1]) if len(toks) > 1 else ""
        return hd
    hd["name"] = unquote(first)
    if hd["name"].startswith(("/", "@", "{")):
        hd["attach"] = hd["name"]
    return hd



# ═══════════════════════════════════════════════════════════════
# DOCUMENT BUILDER
# ═══════════════════════════════════════════════════════════════

def new_profile(hd: Dict[str, Any], file: str, line: int,
                parent: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    kind = hd["kind"]
    if parent is not None and kind == "profile":
        kind = "child"
    name = hd.get("name") or ("<anonymous@" + str(line) + ">")
    full = (parent["full_name"] + "//" + name) if parent is not None else name
    return {
        "name": name, "full_name": full, "attach": hd.get("attach", ""),
        "flags": list(hd.get("flags", [])), "kind": kind, "file": file, "line": line,
        "end_line": line, "rules": [], "includes": [], "children": [],
        "parent": parent["full_name"] if parent is not None else "",
        "inherited": [], "missing_includes": [], "errors": [],
        "disabled": False, "force_complain": False,
    }



def parse_document(text: str, file: str = "<memory>") -> Dict[str, Any]:
    """Parse a policy file into {preamble, profiles (flat, incl. children), errors}."""
    doc: Dict[str, Any] = {"file": file, "preamble": [], "profiles": [], "errors": [],
                           "variables": {}, "abi": "", "lines": text.count("\n") + 1}
    try:
        events = lex_policy(text)
    except Exception as e:
        doc["errors"].append({"line": 0, "text": "lexer failure: " + str(e)})
        return doc
    # stack items: ("profile", prof) | ("block", quals)
    stack: List[Tuple[str, Any]] = []

    def cur_profile() -> Optional[Dict[str, Any]]:
        for kind, obj in reversed(stack):
            if kind == "profile":
                return obj
        return None

    def cur_quals() -> List[str]:
        q: List[str] = []
        for kind, obj in stack:
            if kind == "block":
                q.extend(obj)
        return q

    for kind, txt, line in events:
        if kind == "open":
            hd = parse_header(txt)
            if hd["kind"] in ("profile", "hat"):
                parent = cur_profile()
                prof = new_profile(hd, file, line, parent)
                if parent is not None:
                    parent["children"].append(prof["full_name"])
                doc["profiles"].append(prof)
                stack.append(("profile", prof))
            elif hd["kind"] == "cond":
                stack.append(("block", ["conditional"]))
            else:
                stack.append(("block", list(hd.get("quals", []))))
            continue
        if kind == "close":
            if not stack:
                doc["errors"].append({"line": line, "text": "unbalanced '}'"})
                continue
            k, obj = stack.pop()
            if k == "profile":
                obj["end_line"] = line
            continue
        prof = cur_profile()
        if kind == "bad":
            e = {"line": line, "text": txt}
            if prof is not None:
                prof["errors"].append(e)
            else:
                doc["errors"].append(e)
            continue
        rule = classify(txt, line)
        quals = cur_quals()
        if "deny" in quals:
            rule["deny"] = True
        if "owner" in quals:
            rule["owner"] = True
        if "audit" in quals:
            rule["audit"] = True
        if "conditional" in quals:
            rule["conditional"] = True
        rule["source"] = file
        if prof is None:
            if rule["kind"] == "variable":
                doc["preamble"].append(rule)
            elif rule["kind"] == "abi":
                doc["abi"] = rule["raw"]
                doc["preamble"].append(rule)
            elif rule["kind"] in ("include", "alias"):
                doc["preamble"].append(rule)
            elif rule["kind"] == "unknown":
                doc["errors"].append({"line": line, "text": txt})
            else:
                # top-level rule (abstraction fragment style)
                doc["preamble"].append(rule)
            continue
        if rule["kind"] == "include":
            prof["includes"].append(rule)
        elif rule["kind"] == "unknown":
            prof["errors"].append({"line": line, "text": txt + (
                "  (" + rule["why"] + ")" if rule.get("why") else "")})
        elif rule["kind"] == "variable":
            doc["preamble"].append(rule)
        else:
            prof["rules"].append(rule)
    while stack:
        k, obj = stack.pop()
        if k == "profile":
            obj["errors"].append({"line": obj["line"], "text": "block never closed (missing '}')"})
    return doc



def merge_variables(base: Dict[str, List[str]], rules: Iterable[Dict[str, Any]]) -> Dict[str, List[str]]:
    out = {k: list(v) for k, v in base.items()}
    for r in rules:
        if r.get("kind") != "variable":
            continue
        name = r.get("name", "")
        vals = [v for v in r.get("values", []) if v]
        if r.get("op") == "+=":
            out.setdefault(name, [])
            for v in vals:
                if v not in out[name]:
                    out[name].append(v)
        else:
            out[name] = vals
    return out



def expand_vars(s: str, variables: Dict[str, List[str]], depth: int = 0) -> List[str]:
    """Expand @{VAR} references; unknown variables become a '*' segment."""
    if depth > 8 or "@{" not in s:
        return [s]
    m = _VAR_TOKEN_RE.search(s)
    if not m:
        return [s]
    key = "@{" + m.group(1) + "}"
    vals = variables.get(key)
    if not vals:
        vals = ["*"]
    out: List[str] = []
    for v in vals:
        cand = s[:m.start()] + v + s[m.end():]
        for e in expand_vars(cand, variables, depth + 1):
            if e not in out:
                out.append(e)
            if len(out) >= _MAX_EXPANSIONS:
                return out
    return out



def _collapse_slashes(s: str) -> str:
    return re.sub(r"/{2,}", "/", s)



def aa_glob_to_regex(g: str) -> str:
    """Convert an AppArmor glob into a Python regular expression body."""
    out: List[str] = []
    depth = 0
    i = 0
    n = len(g)
    while i < n:
        c = g[i]
        if c == "*":
            if g[i:i + 2] == "**":
                out.append(".*")
                i += 2
                while i < n and g[i] == "*":
                    i += 1
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "{":
            out.append("(?:")
            depth += 1
        elif c == "}" and depth:
            out.append(")")
            depth -= 1
        elif c == "," and depth:
            out.append("|")
        elif c == "[":
            j = g.find("]", i + 1)
            if j > i + 1:
                cls = g[i + 1:j]
                neg = cls.startswith("^")
                if neg:
                    cls = cls[1:]
                cls = cls.replace("\\", "\\\\").replace("[", "\\[")
                out.append("[" + ("^" if neg else "") + cls + "]")
                i = j + 1
                continue
            out.append(re.escape(c))
        elif c == "\\" and i + 1 < n:
            out.append(re.escape(g[i + 1]))
            i += 2
            continue
        else:
            out.append(re.escape(c))
        i += 1
    out.append(")" * depth)
    return "".join(out)



def compile_glob(g: str) -> Optional["re.Pattern[str]"]:
    if g in _REGEX_CACHE:
        return _REGEX_CACHE[g]
    try:
        rx: Optional["re.Pattern[str]"] = re.compile(aa_glob_to_regex(_collapse_slashes(g)) + r"\Z")
    except re.error:
        rx = None
    if len(_REGEX_CACHE) > 20000:
        _REGEX_CACHE.clear()
    _REGEX_CACHE[g] = rx
    return rx



def rule_regexes(rule: Dict[str, Any], variables: Dict[str, List[str]]) -> List["re.Pattern[str]"]:
    key = "_rx"
    if key in rule:
        return rule[key]
    pats: List["re.Pattern[str]"] = []
    path = rule.get("path", "")
    if path:
        for e in expand_vars(path, variables):
            rx = compile_glob(e)
            if rx is not None:
                pats.append(rx)
    rule[key] = pats
    return pats



def glob_matches(path_glob: str, target: str, variables: Dict[str, List[str]]) -> bool:
    for e in expand_vars(path_glob, variables):
        rx = compile_glob(e)
        if rx is not None and rx.match(target):
            return True
    return False



def make_sample(g: str) -> str:
    """Produce a concrete path that a glob matches (first alternative wins)."""
    out: List[str] = []
    i = 0
    n = len(g)
    while i < n:
        c = g[i]
        if c == "*":
            if g[i:i + 2] == "**":
                out.append("oaa_s/oaa_t")
                i += 2
                while i < n and g[i] == "*":
                    i += 1
                continue
            out.append("oaa_x")
        elif c == "?":
            out.append("q")
        elif c == "{":
            depth = 1
            j = i + 1
            alt_end = None
            while j < n and depth:
                if g[j] == "{":
                    depth += 1
                elif g[j] == "}":
                    depth -= 1
                elif g[j] == "," and depth == 1 and alt_end is None:
                    alt_end = j
                j += 1
            inner_end = (alt_end if alt_end is not None else j - 1)
            out.append(make_sample(g[i + 1:inner_end]))
            i = j
            continue
        elif c == "[":
            k = g.find("]", i + 1)
            if k > i + 1:
                cls = g[i + 1:k].lstrip("^")
                out.append(cls[0] if cls and cls[0] not in "-\\" else "1")
                i = k + 1
                continue
            out.append("[")
        else:
            out.append(c)
        i += 1
    return _collapse_slashes("".join(out))



class PolicyContext:
    """Holds the scan root and resolves includes/tunables relative to it."""

    def __init__(self, root: str = "/", aa_dir: Optional[str] = None) -> None:
        self.root = Path(root).expanduser()
        if aa_dir:
            self.aa_dir = Path(aa_dir).expanduser()
        else:
            self.aa_dir = self.root / "etc" / "apparmor.d"
        self.extra_dirs = [self.root / "usr" / "share" / "apparmor.d",
                           self.root / "usr" / "share" / "apparmor"]
        self._file_cache: Dict[str, Optional[Dict[str, Any]]] = {}
        self.variables: Dict[str, List[str]] = dict(_DEFAULT_VARS)
        self.tunables_loaded: List[str] = []
        self.warnings: List[str] = []

    # ── file helpers ──
    def under_root(self, abs_path: str) -> Path:
        p = abs_path.lstrip("/")
        return self.root / p

    def read_text(self, p: Path) -> Optional[str]:
        try:
            limit = int(CONFIG.get("max_file_kb", 2048)) * 1024
            if p.stat().st_size > limit:
                self.warnings.append("skipped (too large): " + str(p))
                return None
            return p.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError) as e:
            self.warnings.append("unreadable: " + str(p) + " (" + str(e) + ")")
            return None

    def parse_file(self, p: Path) -> Optional[Dict[str, Any]]:
        key = str(p)
        if key in self._file_cache:
            return self._file_cache[key]
        txt = self.read_text(p)
        doc = parse_document(txt, str(p)) if txt is not None else None
        self._file_cache[key] = doc
        return doc

    # ── include resolution ──
    def resolve_include(self, target: str, magic: bool, from_file: str) -> List[Path]:
        cands: List[Path] = []
        if magic:
            for base in [self.aa_dir] + self.extra_dirs:
                cands.append(base / target)
        elif target.startswith("/"):
            cands.append(self.under_root(target))
            if str(self.root) != "/":
                cands.append(Path(target))
        else:
            cands.append(self.aa_dir / target)
            cands.append(Path(from_file).parent / target)
        for c in cands:
            try:
                if c.is_dir():
                    files = sorted(x for x in c.iterdir()
                                   if x.is_file() and not x.name.startswith(".")
                                   and not _BACKUP_RE.search(x.name))
                    return files if files else [c]
                if c.is_file():
                    return [c]
            except OSError:
                continue
        return []

    def collect_include(self, target: str, magic: bool, from_file: str,
                        seen: Optional[Set[str]] = None, depth: int = 0) -> Dict[str, Any]:
        """Recursively gather rules/variables from an include target."""
        res: Dict[str, Any] = {"rules": [], "variables": [], "files": [], "missing": []}
        seen = seen if seen is not None else set()
        if depth > int(CONFIG.get("include_depth", 12)):
            return res
        paths = self.resolve_include(target, magic, from_file)
        if not paths:
            res["missing"].append(target)
            return res
        for p in paths:
            if p.is_dir():
                continue
            key = str(p)
            if key in seen:
                continue
            seen.add(key)
            doc = self.parse_file(p)
            if doc is None:
                continue
            res["files"].append(key)
            for r in doc["preamble"]:
                if r["kind"] == "include":
                    sub = self.collect_include(r["target"], r["magic"], key, seen, depth + 1)
                    for k in ("rules", "variables", "files"):
                        res[k].extend(sub[k])
                    if not r.get("conditional"):
                        res["missing"].extend(sub["missing"])
                elif r["kind"] == "variable":
                    res["variables"].append(r)
                elif r["kind"] not in ("abi", "alias"):
                    res["rules"].append(r)
            for prof in doc["profiles"]:
                # rules nested inside an abstraction's own profile blocks are rare;
                # fold them in (they apply wherever the abstraction is included)
                res["rules"].extend(prof["rules"])
                for inc in prof["includes"]:
                    sub = self.collect_include(inc["target"], inc["magic"], key, seen, depth + 1)
                    res["rules"].extend(sub["rules"])
                    res["files"].extend(sub["files"])
        return res

    def load_tunables(self) -> None:
        base = self.aa_dir / "tunables" / "global"
        if not base.is_file():
            return
        res = self.collect_include("tunables/global", True, str(base))
        self.variables = merge_variables(self.variables, res["variables"])
        self.tunables_loaded = res["files"]

    # ── discovery ──
    def is_disabled(self, profile_file: Path) -> bool:
        d = self.aa_dir / "disable" / profile_file.name
        return os.path.lexists(str(d))

    def is_force_complain(self, profile_file: Path) -> bool:
        d = self.aa_dir / "force-complain" / profile_file.name
        return os.path.lexists(str(d))

    def discover(self) -> Tuple[List[Path], List[Path]]:
        """Return (profile files, leftover/backup files) in the policy dir."""
        files: List[Path] = []
        leftovers: List[Path] = []
        if not self.aa_dir.is_dir():
            return files, leftovers
        limit = int(CONFIG.get("max_files", 5000))
        try:
            entries = sorted(self.aa_dir.iterdir())
        except OSError as e:
            self.warnings.append("cannot list " + str(self.aa_dir) + ": " + str(e))
            return files, leftovers
        for e in entries:
            if len(files) >= limit:
                self.warnings.append("max_files limit reached (" + str(limit) + ")")
                break
            try:
                if e.is_dir():
                    if e.name in _SKIP_DIRS:
                        continue
                    # vendor sub-directories of profiles (e.g. apparmor.d/groups/*)
                    for sub in sorted(e.rglob("*")):
                        if sub.is_file() and not _BACKUP_RE.search(sub.name):
                            if not any(part in _SKIP_DIRS for part in sub.relative_to(self.aa_dir).parts[:-1]):
                                files.append(sub)
                    continue
                if not e.is_file():
                    continue
            except OSError:
                continue
            if e.name in _NON_PROFILE_NAMES:
                continue
            if _BACKUP_RE.search(e.name):
                leftovers.append(e)
                continue
            files.append(e)
        return files, leftovers



# ═══════════════════════════════════════════════════════════════
# RULE ENGINE
# ═══════════════════════════════════════════════════════════════

class ProfileView:
    """Effective rule view for one profile: own rules + includes."""

    def __init__(self, prof: Dict[str, Any], ctx: PolicyContext,
                 doc_vars: Dict[str, List[str]]) -> None:
        self.p = prof
        self.ctx = ctx
        self.vars = doc_vars
        self.own: List[Dict[str, Any]] = list(prof["rules"])
        self.local: List[Dict[str, Any]] = []      # from local/ includes (site edits)
        self.inherited: List[Dict[str, Any]] = []  # from abstractions etc.
        self.included_files: List[str] = []
        self.missing: List[Dict[str, Any]] = []
        self.only_base = False

    def load_includes(self, follow: bool) -> None:
        names = []
        for inc in self.p["includes"]:
            tgt = inc.get("target", "")
            names.append(tgt)
            if not follow:
                continue
            res = self.ctx.collect_include(tgt, inc.get("magic", True), self.p["file"])
            if res["missing"] and not inc.get("conditional"):
                self.missing.append(inc)
            self.included_files.extend(res["files"])
            local = tgt.startswith("local/") or "/local/" in tgt
            for r in res["rules"]:
                r = dict(r)
                r["via"] = tgt
                (self.local if local else self.inherited).append(r)
            self.vars = merge_variables(self.vars, res["variables"])
        sig = [n for n in names if not (n.startswith("local/") or "/local/" in n)]
        self.only_base = (sig == ["abstractions/base"] or sig == []) and bool(names)

    # ── accessors ──
    def candidates(self) -> List[Dict[str, Any]]:
        """Rules attributed to the profile itself (own + local)."""
        return self.own + self.local

    def all_rules(self) -> List[Dict[str, Any]]:
        return self.own + self.local + self.inherited

    def deny_rules(self) -> List[Dict[str, Any]]:
        return [r for r in self.all_rules() if r.get("deny")]

    def covers(self, rule: Dict[str, Any], target: str) -> bool:
        for rx in rule_regexes(rule, self.vars):
            if rx.match(target):
                return True
        return False

    def denied(self, target: str, need: Set[str]) -> bool:
        for r in self.deny_rules():
            if r.get("kind") == "file_all":
                return True
            if r.get("kind") != "file":
                continue
            if r.get("access", set()) & need and self.covers(r, target):
                return True
        return False

    def allowed_by(self, target: str, need: Set[str],
                   pool: Optional[List[Dict[str, Any]]] = None) -> Optional[Dict[str, Any]]:
        """First allow rule granting any of `need` on `target` (deny-aware)."""
        rules = pool if pool is not None else self.candidates()
        hit = None
        for r in rules:
            if r.get("deny"):
                continue
            if r.get("kind") == "file_all" or (r.get("kind") == "all"):
                hit = r
                break
            if r.get("kind") != "file":
                continue
            if r.get("access", set()) & need and self.covers(r, target):
                hit = r
                break
        if hit is None:
            return None
        if self.denied(target, need):
            return None
        return hit

    def is_global(self, rule: Dict[str, Any]) -> bool:
        return all(self.covers(rule, t) for t in _GLOBAL_PROBE)

    def file_rules(self) -> List[Dict[str, Any]]:
        return [r for r in self.candidates() if r.get("kind") == "file" and not r.get("deny")]



def profile_mode(prof: Dict[str, Any]) -> str:
    fl = set(prof.get("flags", []))
    if prof.get("disabled"):
        return "disabled"
    if "unconfined" in fl:
        return "unconfined"
    if "default_allow" in fl:
        return "default_allow"
    if "kill" in fl:
        return "kill"
    if "prompt" in fl:
        return "prompt"
    if "complain" in fl or prof.get("force_complain"):
        return "complain"
    return "enforce"
