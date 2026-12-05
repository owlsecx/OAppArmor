<h1 align="center">🦉 OAppArmor</h1>

<p align="center"><b>Offline, read-only AppArmor profile auditor</b><br/>
written in plain Python, no dependencies, nothing phones home.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OHarden-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAppArmor/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only systems you administer. OAppArmor is read-only and changes nothing. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAppArmor is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAppArmor reads AppArmor profiles the way a reviewer would, and tells you where they leak. It never loads a profile, never touches the kernel, never changes a thing on disk — it parses the policy text, resolves includes and tunables with its own lexer, and runs a set of checks over what it finds.

It catches the usual suspects: profiles stuck in `complain` or left `unconfined`, over-broad file globs like `/** rwklmix`, risky `Ux`/`ix` exec transitions, dangerous capabilities, unrestricted `network`/`mount`/`ptrace`/`dbus`, and gaps in high-risk-binary coverage. Everything comes out with a severity, a CWE and ATT&CK reference, an A+…F grade, and your choice of `txt`, `md`, `json`, `csv` or `sarif`.

---

## ✨ Features

AppArmor tooling usually wants to run *on* the box, as root, against the live policy. That's no good when you're reviewing a golden image, a container rootfs, or a config pulled from a pipeline. OAppArmor works on a filesystem tree (`--root`), a single profile (`--profile`), or stdin — so it drops straight into CI and image builds.

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAppArmor` from the
[v1.0 release](https://github.com/owlsecx/OAppArmor/releases/tag/v1.0):

```bash
chmod +x OAppArmor
./OAppArmor
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAppArmor.git
cd OAppArmor
python3 OAppArmor --help
```

---

## 🚀 Usage

```bash
python3 OAppArmor                       # interactive menu
python3 OAppArmor --scan                # audit every profile under /etc/apparmor.d
python3 OAppArmor --root ./rootfs --scan --format sarif -o aa.sarif
python3 OAppArmor --profile ./usr.bin.foo
cat profile | python3 OAppArmor --stdin
python3 OAppArmor --list-rules          # show the detection rules
python3 OAppArmor --demo                # built-in self-test on a synthetic tree
```

`--fail-on high` makes it exit non-zero when something at or above that severity turns up — handy as a gate.

Run `./OAppArmor` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
OAppArmor
oapparmor/
oapparmor/__init__.py
oapparmor/__main__.py
oapparmor/caps.py
oapparmor/checks.py
oapparmor/cli.py
oapparmor/common.py
oapparmor/config.py
oapparmor/demo.py
oapparmor/findings.py
oapparmor/policy.py
oapparmor/report.py
oapparmor/rules.py
oapparmor/scan.py
oapparmor/state.py
oapparmor/ui.py
```

---

## 🔍 Transparency

OAppArmor is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OAppArmor/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OAppArmor is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
