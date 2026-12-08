# pqvolt docs site

This directory holds the landing page and the documentation of pqvolt (an unofficial fork of
[nvolt](https://github.com/iluxav/nvolt) by iluxav). The site design comes from upstream nvolt; the logo is pqvolt's own icon.

## Files

- `index.html` - landing page
- `docs.html` - documentation
- `styles.css` - main stylesheet
- `docs.css` - documentation styles
- `script.js` - copy buttons, tabs
- `assets/pqvolt-icon.svg` - pqvolt icon (copy of `mobile/design/pqvolt-icon.svg`); `assets/logo.png` (256 px), favicons, `apple-touch-icon.png`, `og-image.png` rendered from it with rsvg-convert
- `assets/lucide-1.77.0.min.js` - vendored Lucide icons (ISC, `assets/lucide.LICENSE`)
- `pkcs11-yubikey-runbook.md` - YubiKey / PKCS#11 runbook

Icons: [Lucide](https://lucide.dev), vendored (pinned version, see the ledger section "rc2 item 28 docs assets").

## Preview locally

```bash
cd docs
python3 -m http.server 8000
```

Then open <http://localhost:8000>.

## Publishing

GitHub Pages is not enabled for this fork, and there is no custom domain (the upstream `CNAME`
for nvolt.io was removed). Whether and where the fork's docs are published is still open.

## Editing

The text is derived from the CLI's `--help` output and the rulings in
`docs/superpowers/notes/2026-12-rulings-and-ledger.md`; keep both in step with the README.
