#!/usr/bin/env python3
"""Deploy the `marks` bookmark site to a Cloudflare account.

Idempotent: creates/reuses D1 `marks-db`, creates tables if missing, migrates
categories onto pages (default public page "Navigation"), seeds the
empty 「常用」 category on a fresh database, generates the initial password only if no auth row
exists (hash stored in D1; the plaintext goes to /tmp/marks-initial-password.txt
with mode 600 for one-time delivery — delete after),
uploads worker.js with the D1 binding, and enables the workers.dev subdomain.

Set CLOUDFLARE_ACCOUNT_ID in the environment. Auth uses a locally registered
credential helper; the token value never appears here. Redirects refused.
"""
import hashlib
import json
import os
import secrets
import string
import sys
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

PROVIDER = "custom.cloudflare-deploy"
BASE = "https://api.cloudflare.com/client/v4"
ACCOUNT_ID = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
WORKER_NAME = "marks"
DB_NAME = "marks-db"
PASSWORD_FILE = "/tmp/marks-initial-password.txt"
PBKDF2_ITERATIONS = 100000

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        visibility TEXT NOT NULL DEFAULT 'public',
        view_mode TEXT NOT NULL DEFAULT 'category',
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS categories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        page_id INTEGER,
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS bookmarks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        category_id INTEGER NOT NULL REFERENCES categories(id),
        title TEXT NOT NULL,
        url TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        tags TEXT NOT NULL DEFAULT '[]',
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    )""",
    "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS auth (id INTEGER PRIMARY KEY CHECK (id = 1), password_hash TEXT NOT NULL, salt TEXT NOT NULL)",
]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused, verify the endpoint")


def call(method, path, data=None):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(BASE + path, data=body, method=method)
    req.add_header("Content-Type", "application/json")
    add_surrogate_to_request(req, PROVIDER, allowed_hosts=["api.cloudflare.com"])
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(req, timeout=60) as resp:
            return resp.status, read_json_response(resp)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"raw": raw}


def must(status, body, what):
    if status >= 400 or not body.get("success", True):
        raise SystemExit(f"{what} failed: HTTP {status} {json.dumps(body, ensure_ascii=False)[:500]}")
    return body.get("result")


def d1_query(db_id, sql, params=None):
    status, body = call(
        "POST",
        f"/accounts/{ACCOUNT_ID}/d1/database/{db_id}/query",
        {"sql": sql, "params": params or []},
    )
    result = must(status, body, f"D1 query: {sql[:60]}")
    return result[0]["results"] if result else []


def main():
    if not ACCOUNT_ID:
        raise SystemExit("Set CLOUDFLARE_ACCOUNT_ID in the environment first.")
    status, body = call("GET", "/user/tokens/verify")
    must(status, body, "token verify")
    print("token: active")

    status, body = call("GET", f"/accounts/{ACCOUNT_ID}/d1/database?per_page=100")
    databases = must(status, body, "list D1")
    db = next((d for d in databases if d["name"] == DB_NAME), None)
    if db:
        print(f"D1 {DB_NAME}: reuse {db['uuid']}")
    else:
        status, body = call("POST", f"/accounts/{ACCOUNT_ID}/d1/database", {"name": DB_NAME})
        db = must(status, body, "create D1")
        print(f"D1 {DB_NAME}: created {db['uuid']}")
    db_id = db["uuid"]

    for stmt in SCHEMA:
        d1_query(db_id, stmt)
    print("schema: ok")

    import time

    # Migration: categories.page_id + default public page "Navigation".
    cols = [r["name"] for r in d1_query(db_id, "PRAGMA table_info(categories)")]
    if "page_id" not in cols:
        d1_query(db_id, "ALTER TABLE categories ADD COLUMN page_id INTEGER")
        print("migration: categories.page_id added")
    page_cols = [r["name"] for r in d1_query(db_id, "PRAGMA table_info(pages)")]
    if "view_mode" not in page_cols:
        d1_query(db_id, "ALTER TABLE pages ADD COLUMN view_mode TEXT NOT NULL DEFAULT 'category'")
        rows = d1_query(db_id, "SELECT value FROM settings WHERE key = 'view_mode'")
        if rows and "waterfall" in rows[0]["value"]:
            d1_query(db_id, "UPDATE pages SET view_mode = 'waterfall'")
        print("migration: pages.view_mode added (per-page view mode)")
    pages = d1_query(db_id, "SELECT id, name, visibility FROM pages ORDER BY sort_order, id")
    if not pages:
        d1_query(
            db_id,
            "INSERT INTO pages (name, visibility, sort_order, created_at) VALUES (?, ?, ?, ?)",
            ["Navigation", "public", 1, int(time.time() * 1000)],
        )
        pages = d1_query(db_id, "SELECT id, name, visibility FROM pages ORDER BY sort_order, id")
        print("migration: default page Navigation (public) created")
    default_page_id = pages[0]["id"]
    orphan = d1_query(db_id, "SELECT COUNT(*) AS n FROM categories WHERE page_id IS NULL")
    if orphan[0]["n"]:
        d1_query(db_id, "UPDATE categories SET page_id = ? WHERE page_id IS NULL", [default_page_id])
        print(f"migration: {orphan[0]['n']} categories assigned to page {default_page_id}")

    cats = d1_query(db_id, "SELECT COUNT(*) AS n FROM categories")
    if cats[0]["n"] == 0:
        d1_query(
            db_id,
            "INSERT INTO categories (name, page_id, sort_order, created_at) VALUES (?, ?, ?, ?)",
            ["常用", default_page_id, 1, int(time.time() * 1000)],
        )
        print("seed: empty category 「常用」")
    else:
        print(f"seed: skipped ({cats[0]['n']} categories exist)")

    auth = d1_query(db_id, "SELECT COUNT(*) AS n FROM auth WHERE id = 1")
    if auth[0]["n"] == 0:
        alphabet = string.ascii_letters + string.digits
        password = "".join(secrets.choice(alphabet) for _ in range(20))
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
        d1_query(
            db_id,
            "INSERT INTO auth (id, password_hash, salt) VALUES (1, ?, ?)",
            [digest.hex(), salt.hex()],
        )
        fd = os.open(PASSWORD_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(password)
        print(f"auth: initial password generated, plaintext in {PASSWORD_FILE} (delete after delivery)")
    else:
        print("auth: existing password kept")

    script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "worker.js")
    with open(script_path, "rb") as f:
        script = f.read()
    boundary = "----marks-" + uuid.uuid4().hex
    metadata = json.dumps(
        {
            "main_module": "worker.js",
            "compatibility_date": "2026-09-01",
            "bindings": [{"type": "d1", "name": "DB", "id": db_id}],
        }
    )
    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n{metadata}\r\n".encode(),
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"worker.js\"; filename=\"worker.js\"\r\nContent-Type: application/javascript+module\r\n\r\n".encode()
        + script
        + b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    req = urllib.request.Request(
        f"{BASE}/accounts/{ACCOUNT_ID}/workers/scripts/{WORKER_NAME}",
        data=b"".join(parts),
        method="PUT",
    )
    req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    add_surrogate_to_request(req, PROVIDER, allowed_hosts=["api.cloudflare.com"])
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(req, timeout=120) as resp:
            status, body = resp.status, read_json_response(resp)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            status, body = e.code, json.loads(raw)
        except json.JSONDecodeError:
            status, body = e.code, {"raw": raw}
    must(status, body, "upload worker")
    print(f"worker {WORKER_NAME}: uploaded ({len(script)} bytes)")

    status, body = call(
        "POST",
        f"/accounts/{ACCOUNT_ID}/workers/scripts/{WORKER_NAME}/subdomain",
        {"enabled": True},
    )
    must(status, body, "enable workers.dev subdomain")
    print("workers.dev subdomain: enabled")

    # Daily cron trigger (19:00 UTC = 03:00 Beijing) for WebDAV auto-backup.
    status, body = call(
        "PUT",
        f"/accounts/{ACCOUNT_ID}/workers/scripts/{WORKER_NAME}/schedules",
        [{"cron": "0 19 * * *"}],
    )
    must(status, body, "set cron trigger")
    print("cron trigger: 0 19 * * * (daily 03:00 Beijing)")
    print(f"URL: https://{WORKER_NAME}.iliy.workers.dev")


if __name__ == "__main__":
    main()
