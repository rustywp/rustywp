# Security policy 🦀

RustyWP is early software (0.x). We take security reports seriously and
label known limits honestly in
[docs/security-model.md](docs/security-model.md) — read that first; some
limits (for example, TOTP secrets and SMTP passwords not yet encrypted
at rest) are already documented there and on the
[roadmap](ROADMAP.md).

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Report privately through GitHub: go to the repository's **Security**
tab and choose **Report a vulnerability** (private vulnerability
reporting). That keeps the report visible only to the maintainers
until a fix is ready.

<!-- Maintainer note: private vulnerability reporting must be enabled in
     GitHub repo Settings -> Code security. If a dedicated security
     email is set up later, add it here and remove this comment. -->

Please include:

- RustyWP version (`rustywp version`) and how it was installed
  (install script, source build, or Docker).
- The affected area (admin, REST API, MCP, themes, WASM plugins,
  imports, uploads, registry, scanner) and the role needed to exploit
  it (anonymous, author, editor, admin, API key scope).
- Steps to reproduce, ideally against a throwaway local install.
- Impact: what an attacker can read, change, or execute.
- Any suggested fix, if you have one.

Never send real credentials, API keys, password hashes, a production
database, or a backup zip (backups contain password hashes). Redact
secrets from logs and screenshots.

## What to expect

- We will confirm receipt, assess severity, and work on a fix before
  any public disclosure. Please give us a reasonable window to ship a
  fix before publishing details.
- Fixes land in a new release; the changelog entry will describe the
  issue once it is safe to do so.
- Credit is given to reporters who want it.

## Supported versions

Only the latest release is supported. Versions are 0.x and move fast:
if you run RustyWP, keep backups and update promptly. There are no
backported security fixes for older 0.x releases.

## Hardening reminders for operators

- First run creates `admin` with a random one-time password printed
  to the console once (or your `RUSTYWP_ADMIN_USER/PASS` if set
  before first run). There is no default password; change the
  one-time password after first login.
- Serve behind HTTPS and set `RUSTYWP_SECURE_COOKIE=1`.
- Treat backup zips as secrets; store them somewhere private.
- Install themes/plugins only from sources you trust. Registry
  downloads are SHA-256 verified, but packages are not yet signed.
- MCP API keys: least scope, revoke when unused; read keys see
  published content only by design.

---

Not affiliated with WordPress or Automattic.
