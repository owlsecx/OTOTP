<h1 align="center">🦉 OTOTP</h1>

<p align="center"><b>TOTP / HOTP 2FA Code Generator &amp; Validator</b><br/>
RFC 6238 / 4226 · otpauth URIs · SHA1/256/512 · scriptable</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OPass-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OPass"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OTOTP/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Generate and validate OTP codes only for accounts and secrets you are authorised to handle. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OTOTP is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

The authenticator app, as a command. OTOTP generates and validates TOTP (RFC 6238) and HOTP (RFC 4226) codes, mints a fresh secret with its `otpauth://` URI, and decodes a URI you already have — all offline, all from the base32 secret, with the SHA-1/256/512 and digit/period knobs the spec allows. Handy for a server's own 2FA, for testing an OTP integration, or just for pulling a code without reaching for your phone.

---

## 💭 Why I built this

I needed a local TOTP/HOTP tool for lab accounts without phoning home. I wanted generate, validate, otpauth URI round-trip and a self-test — fully offline. That is OTOTP.

— Khaled.s.Haddad

---

## ✨ Features

- **TOTP and HOTP** generate and validate
- **otpauth URI** build and parse round-trip
- **Live watch** — continuous TOTP with a countdown (`--watch`)
- **Multi-account** — current codes for every entry in a file, optionally live (`--accounts FILE [--watch]`)
- Scriptable quiet mode for lab workflows
- Interactive menu and built-in self-test
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OTOTP` from the
[v2.0.0 release](https://github.com/owlsecx/OTOTP/releases/tag/v2.0.0):

```bash
chmod +x OTOTP
./OTOTP
```

**From source:**

```bash
git clone https://github.com/owlsecx/OTOTP.git
cd OTOTP
go build -o OTOTP .
./OTOTP
# or install it into your Go bin directory:
go install github.com/owlsecx/OTOTP@latest
```

---

## 🚀 Usage

```bash
# the current TOTP code for a secret
OTOTP --totp --secret JBSWY3DPEHPK3PXP

# a HOTP code at a counter
OTOTP --hotp --secret JBSWY3DPEHPK3PXP --counter 42

# validate a code someone gave you (± window steps)
OTOTP --validate 123456 --secret JBSWY3DPEHPK3PXP --window 1

# mint a new secret and its otpauth URI
OTOTP --gen --issuer OWL --account alice

# decode an otpauth:// URI and print a live code
OTOTP --parse 'otpauth://totp/OWL:alice?secret=JBSWY3DPEHPK3PXP&issuer=OWL'

# live code with a countdown (Ctrl-C to stop)
OTOTP --watch --secret JBSWY3DPEHPK3PXP

# codes for every account in a file (add --watch for live)
OTOTP --accounts accounts.txt --watch
```

Run `OTOTP` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go      flags, entry point and the demo
ui.go        colours, banner, prompts and tables
otp.go       HOTP / TOTP, secret decoding, otpauth URIs and validation
ops.go       the per-mode handlers (CLI + interactive)
tui.go       interactive menu
help.go      in-app help pages
selftest.go  known-answer tests (RFC 6238 / 4226 vectors)
```

---

## 🔍 Transparency

OTOTP is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OTOTP/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
