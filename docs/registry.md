# Registry 🦀

WordPress has wordpress.org/plugins. RustyWP has a registry: a JSON
index of plugin/theme zips that core can install in one click —
**Admin → Registry**, or `rustywp registry install <slug>`.

Installed plugins start **inactive** and themes are not auto-activated.
Review permissions first, then activate — same as zip upload.

## Index format (`registry.json`)

```json
{
  "version": 1,
  "entries": [
    {
      "name": "Hello Rusty",
      "slug": "hello-rusty",
      "type": "plugin",
      "version": "0.1.0",
      "description": "Example plugin…",
      "author": "RustyWP",
      "download_url": "https://…/hello-rusty.zip",
      "sha256": "<64 lowercase hex of the zip>",
      "permissions": ["settings"],
      "example": true
    }
  ]
}
```

- `type` is `plugin` or `theme`. Themes take no `permissions`.
- `permissions` (plugins) must be real sandbox permissions
  (`read_posts`, `write_posts`, `read_media`, `send_email`,
  `http_fetch`, `settings`) and are shown before install. The plugin
  manifest is still the enforcement point at runtime.
- `sha256` is required and verified before install. A mismatch refuses.
- `signature` is reserved for future package signing and is **not
  verified yet** — HTTPS + sha256 is the current gate, honestly.
- `example: true` marks seed/example entries.

The seed index lives at `registry.json` in the repo, with zips in
`registry/dist/` (hello-rusty plugin + rusty-starter child theme).

## Source configuration

Default: `https://rustywp.com/registry.json`. Override with the
`RUSTYWP_REGISTRY_URL` env var, the **Registry source** form in
Admin → Registry, or `--registry <url|file>` on the CLI. A local file
path / `file://` URL is accepted for self-hosted or air-gapped
registries (only an admin / CLI operator can set the source).

## Security

- Index and downloads are **HTTPS only** (port 443), no userinfo, no
  fragments. Localhost / `.local` / `.internal` / private, loopback,
  link-local, CGNAT and documentation IPs are refused.
- DNS is resolved first and **every** answer must be a public IP; core
  connects to a checked IP (TLS SNI/certificate still use the
  hostname), so DNS rebinding has no gap. Redirects (max 3) are
  re-validated hop by hop.
- Size caps: index 1 MB / 500 entries, zip 10 MB. The zip then goes
  through the same installers as uploads (traversal, symlink,
  manifest, wasm and template checks). If the zip installs under a
  different slug than the index promised, it is rolled back.
- Dev/test exception: `RUSTYWP_REGISTRY_ALLOW_INSECURE_LOCAL=1` also
  allows `http://` to loopback only (local fixture servers). Never set
  it in production.

## CLI

```sh
rustywp registry list [--type plugin|theme] [--search q] [--json]
rustywp registry install <slug> [--type plugin|theme] [--json]
rustywp registry list --registry ./registry.json   # local/self-hosted
```

## Publishing an entry

Build the zip (`plugin.toml` + `plugin.wasm`, or `theme.toml` +
templates — see [plugins](plugins.md) / [themes](themes.md)), host it
on HTTPS, compute `sha256sum your.zip`, and add the entry to an index
you control. There is no central submission/review process yet.
