# Account security, mail, updates, languages 🦀

Chunk 11 closed the "medium" WordPress gaps. Honest limits included.

## Password reset

`/admin/forgot-password` → email with a one-time link (valid 1 hour,
stored hashed, single-use, rate-limited 3/hour per email, same response
whether the email exists or not). Resetting signs out all sessions.
Needs SMTP (below) or the link sits in the outbox — an admin can see the
queued count in Settings and drain manually.

## Two-factor authentication (TOTP)

Admin → Profile → Set up 2FA: add the secret/`otpauth://` URL to any
authenticator app, confirm with a code, save the 8 recovery codes
(shown once, hashed, single-use). Login then asks for the code after
the password. Turning 2FA off needs your password.

Honest limit: the TOTP secret is stored in the database, **not encrypted
at rest** — whoever can read your DB/backups can mint codes. Protect
them like passwords.

## Email (SMTP)

Set env vars, restart:

```
RUSTYWP_SMTP_HOST=smtp.example.com
RUSTYWP_SMTP_PORT=587            # 587 STARTTLS, 465 implicit TLS
RUSTYWP_SMTP_USER=...
RUSTYWP_SMTP_PASS=...
RUSTYWP_SMTP_FROM=site@example.com
RUSTYWP_SMTP_TLS=starttls        # starttls | implicit | off
```

Queued mail (plugin `send_email`, form notifications to the admin email
in Settings, password resets) drains every 60 seconds and on demand
(Settings → Send queued mail now). Without SMTP, mail stays queued and
Settings shows the pending count — nothing pretends to be sent.
No DKIM/SPF management: use a real mail provider for deliverability.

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
updates automatically or in the background. Plugin/theme updates
install through Admin → Registry (checksum-verified).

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
