from .common import *  # noqa: F401,F403
from .checks import audit_documents
from .config import CONFIG
from .policy import PolicyContext, parse_document
from .report import _FORMATS, format_report, render_summary
from .rules import RULES
from .scan import filter_report, scan_root
from .ui import C, Spinner, color, err, info, ok, print_header, section, table, warn



def build_demo_tree(base: Path) -> Path:
    root = base / "rootfs"
    aa = root / "etc" / "apparmor.d"
    for d in ("tunables", "abstractions", "disable", "local"):
        (aa / d).mkdir(parents=True, exist_ok=True)
    (aa / "tunables" / "global").write_text(_DEMO_TUNABLES, encoding="utf-8")
    (aa / "abstractions" / "base").write_text(_DEMO_BASE, encoding="utf-8")
    (aa / "usr.bin.weakapp").write_text(_DEMO_WEAK, encoding="utf-8")
    (aa / "usr.bin.legacy").write_text(_DEMO_LEGACY, encoding="utf-8")
    (aa / "usr.bin.stub").write_text(_DEMO_STUB, encoding="utf-8")
    (aa / "usr.bin.broken").write_text(_DEMO_MALFORMED, encoding="utf-8")
    (aa / "usr.bin.hardened").write_text(_DEMO_HARDENED, encoding="utf-8")
    (aa / "usr.bin.weakapp.dpkg-old").write_text("# stale copy\n", encoding="utf-8")
    try:
        os.symlink("../usr.bin.legacy", str(aa / "disable" / "usr.bin.legacy"))
    except (OSError, NotImplementedError):
        (aa / "disable" / "usr.bin.legacy").write_text("", encoding="utf-8")
    (root / "usr" / "sbin").mkdir(parents=True, exist_ok=True)
    (root / "usr" / "sbin" / "nginx").write_text("#!/bin/sh\n", encoding="utf-8")
    return root



def run_demo(verbose: bool = True) -> int:
    print_header("OAppArmor Self-Test (--demo)")
    tmp = Path(tempfile.mkdtemp(prefix="oapparmor-demo-"))
    rc = 0
    saved = dict(CONFIG)
    try:
        CONFIG["follow_includes"] = True
        CONFIG["coverage_check"] = True
        CONFIG["coverage_installed_only"] = True
        root = build_demo_tree(tmp)
        info("Synthetic policy tree: " + str(root / "etc" / "apparmor.d"))
        with Spinner("auditing demo tree"):
            rep = scan_root(str(root), coverage=True)
        got = {(f["profile"].split("//")[0], f["id"]) for f in rep["findings"]}
        section("Expected detections — weak profiles")
        missed = 0
        rows = []
        for prof, rid in _DEMO_EXPECT_WEAK:
            hit = (prof, rid) in got
            if not hit:
                missed += 1
            rows.append([prof, rid, RULES[rid]["title"][:44],
                         color("detected", C.GREEN) if hit else color("MISSED", C.RED + C.BOLD)])
        table(["PROFILE", "RULE", "TITLE", "RESULT"], rows)
        section("Hardened profile — must be clean")
        hard = [f for f in rep["findings"] if f["profile"].startswith("hardened")]
        bad = [f for f in hard if f["severity"] in ("critical", "high", "medium")]
        for f in bad:
            err("unexpected " + f["id"] + " " + f["title"] + " — " + f["detail"])
        passes = {f["id"] for f in hard if f["severity"] == "pass"}
        rows = []
        for rid in _DEMO_EXPECT_HARD_PASS:
            hit = rid in passes
            if not hit:
                missed += 1
            rows.append(["hardened", rid, RULES[rid]["title"],
                         color("pass", C.GREEN) if hit else color("MISSING", C.RED + C.BOLD)])
        table(["PROFILE", "CHECK", "TITLE", "RESULT"], rows)
        hp = [p for p in rep["profiles"] if p["name"] == "hardened"]
        if hp:
            info("hardened score " + str(hp[0]["score"]) + "/100 grade " + hp[0]["grade"])
        if bad:
            missed += len(bad)
        # format round-trip sanity
        section("Exporter sanity")
        for fmt in _FORMATS:
            try:
                out = format_report(rep, fmt, filter_report(rep))
                if fmt in ("json", "sarif"):
                    json.loads(out)
                ok(fmt.upper().ljust(6) + " " + str(len(out)) + " bytes")
            except Exception as e:
                err(fmt + " exporter failed: " + str(e))
                missed += 1
        # tolerant parser fuzz
        section("Parser robustness")
        junk = ["{{{{", "}}}}", "profile {", "/a/{b,c r,", '"unterminated', "capability",
                "#include", "@{X}+=", "\x00\x01binary", "profile x flags=(complain {\n/** r,",
                "^ {", "dbus (send", "network inet stream", ",,,,", "deny,", "owner {\n}\n}"]
        crashes = 0
        for j in junk:
            try:
                d = parse_document(j, "<fuzz>")
                ctxf = PolicyContext(str(root))
                audit_documents(ctxf, [d], [], False)
            except Exception as e:
                crashes += 1
                err("parser crashed on " + repr(j) + ": " + str(e))
        if crashes:
            missed += crashes
        else:
            ok(str(len(junk)) + " malformed inputs handled without exceptions")
        if verbose:
            render_summary(rep)
        print()
        if missed:
            err("Self-test FAILED — " + str(missed) + " expectation(s) not met.")
            rc = 3
        else:
            ok("Self-test PASSED — all " + str(len(_DEMO_EXPECT_WEAK) + len(_DEMO_EXPECT_HARD_PASS))
               + " expectations met.")
    finally:
        CONFIG.clear()
        CONFIG.update(saved)
        shutil.rmtree(str(tmp), ignore_errors=True)
        if tmp.exists():
            warn("Could not remove temp tree " + str(tmp))
        else:
            info("Temporary tree removed.")
    return rc
