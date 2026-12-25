# Bookmarks

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

A single-user bookmark / navigation site that runs entirely on Cloudflare
(Workers + D1). No build step, no third-party dependencies: one `worker.js`
serves the page and the API from the same origin.

Content is **public to read, login to edit**. Bookmarks are organized into
pages (top tabs); each page is either **Public** (visible to anyone with the
URL) or **Private** (only visible after signing in, filtered server-side).

## Features

- Pages (tabs) with per-page Public / Private visibility, managed in Settings:
  rename, toggle visibility, add, delete (the last page cannot be deleted)
- Categories in a left sidebar; add one from the input at the sidebar bottom
- Bookmark cards with first-letter color tiles and site favicon fallback
- Add / edit / delete / move bookmarks; up to 3 tags per bookmark
  (chip-style "+ Add a tag" editor) plus a description note
- Drag-and-drop reordering for categories and bookmarks
- Per-page view mode (Category or Waterfall, set in Settings → Navigation
  pages); light / dark theme
- In-site search across title, URL, description and tags
- Import / export: full JSON backup (with page structure) and Netscape
  browser-bookmark HTML; import accepts both, plus legacy flat JSON
- WebDAV backup (Settings): manual "Back up now" plus optional daily/weekly
  automatic backup via a Cron Trigger (daily 03:00 Beijing check), writing
  timestamped `marks-backup-YYYYMMDD-HHMMSS.json` files that Import can restore
- Single-password auth: PBKDF2-HMAC-SHA256 (100k iterations) + random salt,
  only the hash is stored; session cookie is HttpOnly / Secure / SameSite=Lax,
  valid 30 days; changing the password signs out other devices
- English UI, line-style SVG icons, mobile-friendly layout

## Architecture

- `worker.js` — the whole app: embedded HTML/CSS/JS frontend + JSON API.
  `GET /api/bootstrap` is public and returns only public pages and their
  categories/bookmarks when signed out; every write endpoint, import, export,
  settings update and password change requires a session.
- Cloudflare D1 database (binding name `DB`) with tables `pages`,
  `categories` (with `page_id`), `bookmarks`, `settings`, `sessions`, `auth`.
  See `schema.sql`.
- `deploy.py` — the owner's idempotent deployment script (creates/reuses the
  D1 database, applies schema and migrations, seeds the default public page
  "Navigation", generates the initial password only if none exists, uploads
  the Worker, enables the workers.dev subdomain). It talks to the Cloudflare
  API through a locally registered credential helper, so it is specific to
  the owner's setup; use the Wrangler route below for a fresh deployment.

## Deploy (Wrangler)

Prerequisites: a Cloudflare account and
[Wrangler](https://developers.cloudflare.com/workers/wrangler/) installed and
logged in (`wrangler login`).

1. Create the D1 database:

   ```bash
   wrangler d1 create marks-db
   ```

2. Copy `wrangler.toml.example` to `wrangler.toml` and fill in the
   `database_id` printed by the previous step.

3. Create the tables and seed the default page, one category, and the login
   password hash (replace `YOUR_PASSWORD`):

   ```bash
   wrangler d1 execute marks-db --remote --file schema.sql

   python3 - <<'EOF'
   import hashlib, secrets
   password = "YOUR_PASSWORD"
   salt = secrets.token_bytes(16)
   digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)
   print(f"INSERT INTO auth (id, password_hash, salt) VALUES (1, '{digest.hex()}', '{salt.hex()}');")
   EOF
   ```

   Run the printed `INSERT` plus the seed rows:

   ```bash
   wrangler d1 execute marks-db --remote --command \
     "INSERT INTO pages (name, visibility, sort_order, created_at) VALUES ('Navigation', 'public', 1, 0);"
   wrangler d1 execute marks-db --remote --command \
     "INSERT INTO categories (name, page_id, sort_order, created_at) VALUES ('Common', 1, 1, 0);"
   wrangler d1 execute marks-db --remote --command "<the INSERT INTO auth ... printed above>"
   ```

4. Deploy the Worker:

   ```bash
   wrangler deploy
   ```

   The site is then live at `https://marks.<your-subdomain>.workers.dev`.
   To use your own domain, add a custom domain / route for the Worker in the
   Cloudflare dashboard (Workers → marks → Settings → Domains & Routes).

5. Open the site, sign in with the password from step 3 (top-right icon),
   and change it under Settings → Change password.

## Updating

Edit `worker.js`, then redeploy (`wrangler deploy`, or
`CLOUDFLARE_ACCOUNT_ID=<account-id> python3 deploy.py` in the owner's
setup). Redeploying never resets the password or data.
Schema changes are additive; `deploy.py` applies migrations idempotently.

## Backup / removal

Export a full JSON backup from Settings → Export before deleting anything.
To remove the site entirely, delete the Worker and the D1 database in the
Cloudflare dashboard.

## License

Licensed under the [MIT + No Capture License (MITNC-1.1)](LICENSE)
(`LicenseRef-MITNC-1.1`), a source-available license: MIT-style rights for
everyone except Excluded Parties as defined in the license text.
