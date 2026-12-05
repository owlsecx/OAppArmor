from .common import *  # noqa: F401,F403
from .checks import audit_documents
from .config import CONFIG
from .findings import sev_at_least
from .policy import PolicyContext, parse_document



def scan_root(root: str = "/", coverage: Optional[bool] = None, progress: bool = False,
              aa_dir: Optional[str] = None) -> Dict[str, Any]:
    ctx = PolicyContext(root, aa_dir)
    if not ctx.aa_dir.is_dir():
        rep = audit_documents(ctx, [], [], False)
        rep["error"] = "policy directory not found: " + str(ctx.aa_dir)
        return rep
    ctx.load_tunables()
    files, leftovers = ctx.discover()
    docs: List[Dict[str, Any]] = []
    for f in files:
        d = ctx.parse_file(f)
        if d is None:
            continue
        if not d["profiles"] and not d["errors"]:
            continue    # pure variable / include fragment
        docs.append(d)
    cov = bool(CONFIG.get("coverage_check", True)) if coverage is None else coverage
    return audit_documents(ctx, docs, leftovers, cov, progress)



def _guess_root(file_path: Path) -> Tuple[str, Optional[str]]:
    parts = file_path.resolve().parts
    for i in range(len(parts) - 1, 0, -1):
        if parts[i] == "apparmor.d":
            aa = Path(*parts[:i + 1])
            if i >= 2 and parts[i - 1] == "etc":
                return str(Path(*parts[:i - 1]) if i - 1 > 0 else Path("/")), str(aa)
            return "/", str(aa)
    return "/", None



def scan_files(paths: List[str], root: Optional[str] = None) -> Dict[str, Any]:
    first = Path(paths[0]).expanduser() if paths else Path(".")
    groot, gaa = _guess_root(first)
    ctx = PolicyContext(root or groot, None if root else gaa)
    ctx.load_tunables()
    docs: List[Dict[str, Any]] = []
    for p in paths:
        fp = Path(p).expanduser()
        if not fp.is_file():
            ctx.warnings.append("not a file: " + str(fp))
            continue
        d = ctx.parse_file(fp)
        if d is None:
            continue
        try:
            d["in_policy_dir"] = fp.resolve().parent == ctx.aa_dir.resolve()
        except OSError:
            d["in_policy_dir"] = False
        docs.append(d)
    rep = audit_documents(ctx, docs, [], False)
    if not docs:
        rep["error"] = "no readable profile files"
    return rep



def scan_text(text: str, name: str = "<pasted>", root: str = "/") -> Dict[str, Any]:
    ctx = PolicyContext(root)
    ctx.load_tunables()
    d = parse_document(text, name)
    d["in_policy_dir"] = False
    return audit_documents(ctx, [d], [], False)



def filter_report(rep: Dict[str, Any], min_sev: str = "info", show_pass: bool = False,
                  exclude: Optional[List[str]] = None, only: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    ex = {e.upper() for e in (exclude or [])}
    on = {o.upper() for o in (only or [])}
    out = []
    for f in rep.get("findings", []):
        if f["severity"] == "pass":
            if show_pass and not on:
                out.append(f)
            continue
        if not sev_at_least(f["severity"], min_sev):
            continue
        if f["id"] in ex or (on and f["id"] not in on):
            continue
        out.append(f)
    return out
