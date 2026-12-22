# Account security, mail, updates, languages 🦀

Account safety, email, updates and languages. Honest limits included.

## Password reset

`/admin/forgot-password` → email with a one-time link (valid 1 hour,
stored hashed, single-use, rate-limited 3/hour per email, same response
whether the email exists or not). Resetting signs out all sessions.
Set this up before you need it, especially on a first install:

1. Put your email on your account in **Admin → Profile**. A reset only
   matches an account that has that email saved.
2. Set **Site URL** in **Admin → Settings** (for example
   `https://example.com`). Without it, the link in the email is only a
   path (`/admin/reset-password?...`), not a full web address.
3. Set up SMTP below and send a test email.

Without SMTP the link sits in the outbox — an admin can see the queued
count in Settings and drain manually, but that does not help if you are
the admin who is locked out.

## Two-factor authentication (TOTP)

Admin → Profile → Set up 2FA: add the secret/`otpauth://` URL to any
authenticator app, confirm with a code, save the 8 recovery codes
(shown once, hashed, single-use). Login then asks for the code after
the password. Turning 2FA off needs your password.

Honest limit: the TOTP secret is stored in the database, **not encrypted
at rest** — whoever can read your DB/backups can mint codes. Protect
them like passwords.

## Email (SMTP)

The normal way is **Admin → Settings → Email (SMTP)**: fill in host,
port, username, password, From address and TLS mode, save, then use
**Send a test email**. It takes effect straight away, no restart. The
saved password is never shown back in the form.

Environment variables also work and override the matching Settings
field, one field at a time. Use them if you would rather keep the
password out of the database:

```
RUSTYWP_SMTP_HOST=smtp.example.com
RUSTYWP_SMTP_PORT=587            # 587 STARTTLS, 465 implicit TLS
RUSTYWP_SMTP_USER=...
RUSTYWP_SMTP_PASS=...
RUSTYWP_SMTP_FROM=site@example.com
RUSTYWP_SMTP_TLS=starttls        # starttls | implicit | off
```

Host and From are required (From falls back to the username if that is
an email address). Username and password go together: set both or
neither. If you leave the port blank it follows the TLS mode: 587 for
STARTTLS, 465 for implicit TLS, 25 for off. If you leave TLS blank,
port 465 means implicit TLS and anything else means STARTTLS.

Queued mail (plugin `send_email`, form notifications to the admin email
in Settings, password resets) drains every 60 seconds and on demand
(Settings → Send queued mail now). Without SMTP, mail stays queued and
Settings shows the pending count — nothing pretends to be sent.

Plain limits:

- Plain text only. No HTML mail, attachments, Cc/Bcc, or more than one
  recipient per message.
- A message that fails to send is marked failed and is **not retried**.
  Fix the settings, then send it again yourself.
- A password saved in Settings is stored as plain text in the database,
  so it is also in every backup zip. Protect both, or use
  `RUSTYWP_SMTP_PASS` from the environment instead.
- No DKIM/SPF management: use a real mail provider for deliverability.

## Media thumbnails + gallery

Raster uploads (png/jpg/gif/webp) get dimensions recorded and a
max-400px JPEG thumbnail; the media library shows sizes and uses the
thumbnail. The block editor has a **gallery block** (2–4 columns,
image URLs from the media library or https). No image editing/cropping
UI yet.

## Updates

Admin → Updates shows your version vs the latest GitHub release and
checks the registry for newer plugin/theme versions. When a newer
release publishes a binary for your platform, **Update to latest**
(admin only) downloads it from the official `rustywp/rustywp` GitHub
release, verifies its published SHA-256 checksum (mandatory — a
missing or mismatching checksum installs nothing), swaps it in
atomically, and keeps the old binary as `rustywp.bak-<version>` for
rollback. RustyWP does **not** restart itself: the old process keeps
serving until you restart it, which is also your rollback point.
One-click is refused for dev (`cargo run`) builds and read-only
install folders, with manual instructions instead; in Docker it warns
that the swap lasts only until the container is recreated. Nothing
updates automatically or in the background.

Plugins and themes are different: the Updates page only tells you a
newer registry version exists. There is no update button for something
already installed, and the registry installer refuses to overwrite an
existing plugin/theme folder. To update one, remove or rename its old
folder first (in the plugins/themes directory), then install the new
version from **Admin → Registry**. It is checksum-verified, starts
inactive like a fresh install, and needs activating again. Keep a copy
of the old folder until you know the new version works.

## Languages (i18n)

Settings → site languages + default language. Each post/page has a
language and an optional **translation group**: give the English and
Finnish versions the same group code and RustyWP links them with
`hreflang` tags and a language switcher in the built-in theme. Draft
translations never leak. No machine translation, no per-language menus
or admin UI translation yet.

## Multisite — honest answer

Not built. One RustyWP binary + one SQLite file = one site; run several
binaries (different `PORT`/`RUSTYWP_DB`) for several sites. Backup
export/import moves a site between installs. A WordPress-style network
(shared users, super-admin) is future work, and PostgreSQL remains the
scaling roadmap (docs/scaling.md).
