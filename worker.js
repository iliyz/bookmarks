// marks — single-user bookmark / navigation site on Cloudflare Workers + D1.
// Imitates the logged-in layout of geek-assistant.com (即刻-助手), core features only.
// No registration, no multi-user: one password. Public pages are readable
// without login; private pages and all editing require login.

const PBKDF2_ITERATIONS = 100000; // Cloudflare WebCrypto cap
const SESSION_DAYS = 30;
const COOKIE_NAME = "marks_session";

const DEFAULT_SETTINGS = {
  theme: "light",
  view_mode: "category", // category | waterfall
  hide_right_icons: false,
};

// ---------- small helpers ----------
function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extraHeaders },
  });
}
function err(message, status = 400) {
  return json({ error: message }, status);
}
function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}
async function sha256Hex(text) {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}
async function pbkdf2Hex(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: unhex(saltHex), iterations: PBKDF2_ITERATIONS },
    key,
    256
  );
  return hex(bits);
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function randomHex(bytes) {
  return hex(crypto.getRandomValues(new Uint8Array(bytes)).buffer);
}
function parseCookies(request) {
  const out = {};
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function sessionCookie(token, maxAgeSeconds) {
  return `${COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function normalizeUrl(raw) {
  if (typeof raw !== "string") return null;
  let u = raw.trim();
  if (!u) return null;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(u)) u = "https://" + u;
  let parsed;
  try {
    parsed = new URL(u);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  if (!parsed.hostname.includes(".") && parsed.hostname !== "localhost") return null;
  return parsed.toString();
}
function cleanTags(tags) {
  if (!Array.isArray(tags)) return null;
  const out = [];
  for (const t of tags) {
    if (typeof t !== "string") return null;
    const v = t.trim().slice(0, 30);
    if (v && !out.includes(v)) out.push(v);
  }
  if (out.length > 3) return null;
  return out;
}
function cleanName(name, max = 100) {
  if (typeof name !== "string") return null;
  const v = name.trim().slice(0, max);
  return v ? v : null;
}

// ---------- auth ----------
async function currentSession(env, request) {
  const token = parseCookies(request)[COOKIE_NAME];
  if (!token) return null;
  const hash = await sha256Hex(token);
  const row = await env.DB.prepare("SELECT token_hash, expires_at FROM sessions WHERE token_hash = ?")
    .bind(hash)
    .first();
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(hash).run();
    return null;
  }
  return { token, hash };
}
async function verifyPassword(env, password) {
  const row = await env.DB.prepare("SELECT password_hash, salt FROM auth WHERE id = 1").first();
  if (!row || typeof password !== "string" || !password) return false;
  const candidate = await pbkdf2Hex(password, row.salt);
  return timingSafeEqual(candidate, row.password_hash);
}

// ---------- data ----------
async function loadAll(env, authenticated) {
  const pagesRows = await env.DB.prepare(
    "SELECT id, name, visibility, view_mode, sort_order FROM pages ORDER BY sort_order, id"
  ).all();
  const pages = authenticated
    ? pagesRows.results
    : pagesRows.results.filter((pg) => pg.visibility === "public");
  const pageIds = new Set(pages.map((pg) => pg.id));
  const cats = await env.DB.prepare(
    "SELECT id, name, page_id, sort_order FROM categories ORDER BY sort_order, id"
  ).all();
  const categories = cats.results.filter((c) => pageIds.has(c.page_id));
  const catIds = new Set(categories.map((c) => c.id));
  const marks = await env.DB.prepare(
    "SELECT id, category_id, title, url, description, tags, sort_order FROM bookmarks ORDER BY sort_order, id"
  ).all();
  const settingsRows = await env.DB.prepare("SELECT key, value FROM settings").all();
  const settings = { ...DEFAULT_SETTINGS };
  for (const r of settingsRows.results) {
    if (!(r.key in DEFAULT_SETTINGS)) continue;
    try {
      settings[r.key] = JSON.parse(r.value);
    } catch {
      settings[r.key] = r.value;
    }
  }
  return {
    authenticated: !!authenticated,
    needs_setup: await needsSetup(env),
    pages,
    categories,
    bookmarks: marks.results
      .filter((b) => catIds.has(b.category_id))
      .map((b) => ({ ...b, tags: safeParseTags(b.tags) })),
    settings,
  };
}
function safeParseTags(s) {
  try {
    const v = JSON.parse(s || "[]");
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}
async function nextSort(env, table, where = "", binds = []) {
  const row = await env.DB.prepare(`SELECT COALESCE(MAX(sort_order), 0) + 1 AS n FROM ${table} ${where}`)
    .bind(...binds)
    .first();
  return row.n;
}

// ---------- settings & WebDAV backup ----------
async function getRawSettings(env) {
  const rows = await env.DB.prepare("SELECT key, value FROM settings").all();
  const out = {};
  for (const r of rows.results) {
    try {
      out[r.key] = JSON.parse(r.value);
    } catch {
      out[r.key] = r.value;
    }
  }
  return out;
}
async function setRawSetting(env, key, value) {
  await env.DB.prepare(
    "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
  )
    .bind(key, JSON.stringify(value))
    .run();
}
function groupedPagesOf(data) {
  return data.pages.map((pg) => ({
    name: pg.name,
    visibility: pg.visibility,
    view_mode: pg.view_mode === "waterfall" ? "waterfall" : "category",
    categories: data.categories
      .filter((c) => c.page_id === pg.id)
      .map((c) => ({
        name: c.name,
        bookmarks: data.bookmarks
          .filter((b) => b.category_id === c.id)
          .map((b) => ({ title: b.title, url: b.url, description: b.description, tags: b.tags })),
      })),
  }));
}
async function exportJsonString(env) {
  const data = await loadAll(env, true);
  return JSON.stringify({ exported_at: new Date().toISOString(), pages: groupedPagesOf(data) }, null, 2);
}
function backupStamp() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Shanghai",
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  }).formatToParts(new Date());
  const p = {};
  for (const x of parts) p[x.type] = x.value;
  return `${p.year}${p.month}${p.day}-${p.hour}${p.minute}${p.second}`;
}
async function webdavBackup(env) {
  const cfg = await getRawSettings(env);
  const base = typeof cfg.webdav_url === "string" ? cfg.webdav_url.trim() : "";
  if (!base) throw new Error("WebDAV URL is not configured");
  let parsed;
  try {
    parsed = new URL(base);
  } catch {
    throw new Error("Invalid WebDAV URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("WebDAV URL must start with http:// or https://");
  }
  const folder = base.endsWith("/") ? base : base + "/";
  const filename = `marks-backup-${backupStamp()}.json`;
  const target = folder + filename;
  const content = await exportJsonString(env);
  const headers = { "Content-Type": "application/json; charset=utf-8" };
  const username = typeof cfg.webdav_username === "string" ? cfg.webdav_username : "";
  const password = typeof cfg.webdav_password === "string" ? cfg.webdav_password : "";
  if (username || password) {
    headers["Authorization"] = "Basic " + btoa(unescape(encodeURIComponent(username + ":" + password)));
  }
  let res = await fetch(target, { method: "PUT", headers, body: content });
  if (res.status === 409 || res.status === 404) {
    // parent folder may not exist yet; create it and retry once
    await fetch(folder, { method: "MKCOL", headers }).catch(() => null);
    res = await fetch(target, { method: "PUT", headers, body: content });
  }
  if (!res.ok) throw new Error(`WebDAV server returned HTTP ${res.status}`);
  const now = new Date().toISOString();
  await setRawSetting(env, "webdav_last_backup", now);
  await setRawSetting(env, "webdav_last_result", `OK: ${filename}`);
  return { file: filename, last_backup: now };
}
async function webdavBackupRecorded(env) {
  try {
    return await webdavBackup(env);
  } catch (e) {
    const msg = e && e.message ? e.message : "unknown error";
    await setRawSetting(env, "webdav_last_result", `Failed: ${msg}`).catch(() => {});
    throw e;
  }
}

// ---------- first-run setup (one-click deploy) ----------
let dbReady = false;
async function ensureDb(env) {
  if (dbReady) return;
  await env.DB.batch([
    env.DB.prepare("CREATE TABLE IF NOT EXISTS pages (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, visibility TEXT NOT NULL DEFAULT 'public', view_mode TEXT NOT NULL DEFAULT 'category', sort_order INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS categories (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, page_id INTEGER, sort_order INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS bookmarks (id INTEGER PRIMARY KEY AUTOINCREMENT, category_id INTEGER NOT NULL REFERENCES categories(id), title TEXT NOT NULL, url TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]', sort_order INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS auth (id INTEGER PRIMARY KEY CHECK (id = 1), password_hash TEXT NOT NULL, salt TEXT NOT NULL)"),
  ]);
  dbReady = true;
}
async function needsSetup(env) {
  const row = await env.DB.prepare("SELECT id FROM auth WHERE id = 1").first();
  return !row;
}

// ---------- API ----------
async function handleApi(env, request, url) {
  await ensureDb(env);
  const path = url.pathname;
  const method = request.method;
  const body = method === "GET" || method === "DELETE" ? {} : await request.json().catch(() => ({}));

  if (path === "/api/login" && method === "POST") {
    if (await needsSetup(env)) {
      const pw = body.password;
      if (typeof pw !== "string" || pw.length < 8) return err("Set a password of at least 8 characters", 400);
      const salt = randomHex(16);
      const hash = await pbkdf2Hex(pw, salt);
      await env.DB.prepare("INSERT INTO auth (id, password_hash, salt) VALUES (1, ?, ?)").bind(hash, salt).run();
      const pageCount = await env.DB.prepare("SELECT COUNT(*) AS n FROM pages").first();
      if (!pageCount.n) {
        const pg = await env.DB.prepare(
          "INSERT INTO pages (name, visibility, view_mode, sort_order, created_at) VALUES ('Navigation', 'public', 'category', 1, ?)"
        ).bind(Date.now()).run();
        await env.DB.prepare(
          "INSERT INTO categories (name, page_id, sort_order, created_at) VALUES ('Common', ?, 1, ?)"
        ).bind(pg.meta.last_row_id, Date.now()).run();
      }
    }
    const ok = await verifyPassword(env, body.password);
    if (!ok) {
      await sleep(1000);
      return err("Incorrect password", 401);
    }
    const token = randomHex(32);
    const hash = await sha256Hex(token);
    const expires = Date.now() + SESSION_DAYS * 24 * 3600 * 1000;
    await env.DB.prepare("INSERT INTO sessions (token_hash, expires_at) VALUES (?, ?)").bind(hash, expires).run();
    await env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(Date.now()).run();
    return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(token, SESSION_DAYS * 24 * 3600) });
  }

  const session = await currentSession(env, request);

  if (path === "/api/bootstrap" && method === "GET") {
    return json(await loadAll(env, !!session));
  }

  if (!session) return err("Not signed in", 401);

  if (path === "/api/logout" && method === "POST") {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(session.hash).run();
    return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
  }

  if (path === "/api/change-password" && method === "POST") {
    if (!(await verifyPassword(env, body.old_password))) {
      await sleep(1000);
      return err("Current password is incorrect", 401);
    }
    const next = body.new_password;
    if (typeof next !== "string" || next.length < 8) return err("New password must be at least 8 characters");
    const salt = randomHex(16);
    const hash = await pbkdf2Hex(next, salt);
    await env.DB.prepare("UPDATE auth SET password_hash = ?, salt = ? WHERE id = 1").bind(hash, salt).run();
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash != ?").bind(session.hash).run();
    return json({ ok: true });
  }

  // pages
  if (path === "/api/pages" && method === "POST") {
    const name = cleanName(body.name, 50);
    if (!name) return err("Page name is required");
    const visibility = body.visibility === undefined ? "public" : body.visibility;
    if (visibility !== "public" && visibility !== "private") return err("Invalid visibility");
    const viewMode = body.view_mode === undefined ? "category" : body.view_mode;
    if (viewMode !== "category" && viewMode !== "waterfall") return err("Invalid view mode");
    const sort = await nextSort(env, "pages");
    const r = await env.DB.prepare(
      "INSERT INTO pages (name, visibility, view_mode, sort_order, created_at) VALUES (?, ?, ?, ?, ?)"
    )
      .bind(name, visibility, viewMode, sort, Date.now())
      .run();
    return json({ id: r.meta.last_row_id, name, visibility, view_mode: viewMode, sort_order: sort }, 201);
  }
  const pageMatch = path.match(/^\/api\/pages\/(\d+)$/);
  if (pageMatch && method === "PUT") {
    const id = +pageMatch[1];
    const existing = await env.DB.prepare("SELECT id, name, visibility, view_mode FROM pages WHERE id = ?").bind(id).first();
    if (!existing) return err("Page not found", 404);
    let name = existing.name;
    let visibility = existing.visibility;
    let viewMode = existing.view_mode === "waterfall" ? "waterfall" : "category";
    if ("name" in body) {
      name = cleanName(body.name, 50);
      if (!name) return err("Page name is required");
    }
    if ("visibility" in body) {
      if (body.visibility !== "public" && body.visibility !== "private") return err("Invalid visibility");
      visibility = body.visibility;
    }
    if ("view_mode" in body) {
      if (body.view_mode !== "category" && body.view_mode !== "waterfall") return err("Invalid view mode");
      viewMode = body.view_mode;
    }
    await env.DB.prepare("UPDATE pages SET name = ?, visibility = ?, view_mode = ? WHERE id = ?")
      .bind(name, visibility, viewMode, id)
      .run();
    return json({ ok: true, id, name, visibility, view_mode: viewMode });
  }
  if (pageMatch && method === "DELETE") {
    const id = +pageMatch[1];
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM pages").first();
    if (count.n <= 1) return err("Cannot delete the last page");
    const existing = await env.DB.prepare("SELECT id FROM pages WHERE id = ?").bind(id).first();
    if (!existing) return err("Page not found", 404);
    await env.DB.batch([
      env.DB.prepare(
        "DELETE FROM bookmarks WHERE category_id IN (SELECT id FROM categories WHERE page_id = ?)"
      ).bind(id),
      env.DB.prepare("DELETE FROM categories WHERE page_id = ?").bind(id),
      env.DB.prepare("DELETE FROM pages WHERE id = ?").bind(id),
    ]);
    return json({ ok: true });
  }

  // categories
  if (path === "/api/categories" && method === "POST") {
    const name = cleanName(body.name, 50);
    if (!name) return err("Category name is required");
    let pageId = Number(body.page_id);
    if (!Number.isInteger(pageId) || pageId <= 0) {
      const first = await env.DB.prepare("SELECT id FROM pages ORDER BY sort_order, id LIMIT 1").first();
      if (!first) return err("No page exists");
      pageId = first.id;
    } else {
      const page = await env.DB.prepare("SELECT id FROM pages WHERE id = ?").bind(pageId).first();
      if (!page) return err("Page not found");
    }
    const sort = await nextSort(env, "categories", "WHERE page_id = ?", [pageId]);
    const r = await env.DB.prepare(
      "INSERT INTO categories (name, page_id, sort_order, created_at) VALUES (?, ?, ?, ?)"
    )
      .bind(name, pageId, sort, Date.now())
      .run();
    return json({ id: r.meta.last_row_id, name, page_id: pageId, sort_order: sort }, 201);
  }
  const catMatch = path.match(/^\/api\/categories\/(\d+)$/);
  if (catMatch && method === "PUT") {
    const name = cleanName(body.name, 50);
    if (!name) return err("Category name is required");
    await env.DB.prepare("UPDATE categories SET name = ? WHERE id = ?").bind(name, +catMatch[1]).run();
    return json({ ok: true });
  }
  if (catMatch && method === "DELETE") {
    const id = +catMatch[1];
    await env.DB.batch([
      env.DB.prepare("DELETE FROM bookmarks WHERE category_id = ?").bind(id),
      env.DB.prepare("DELETE FROM categories WHERE id = ?").bind(id),
    ]);
    return json({ ok: true });
  }

  // bookmarks
  function validateBookmark(b) {
    const title = cleanName(b.title, 200);
    const urlNorm = normalizeUrl(b.url);
    const tags = cleanTags(b.tags ?? []);
    const description = typeof b.description === "string" ? b.description.trim().slice(0, 1000) : "";
    const categoryId = Number(b.category_id);
    if (!title) return { error: "Title is required" };
    if (!urlNorm) return { error: "Invalid URL" };
    if (tags === null) return { error: "At most 3 tags" };
    if (!Number.isInteger(categoryId) || categoryId <= 0) return { error: "Invalid category" };
    return { title, url: urlNorm, tags, description, categoryId };
  }
  if (path === "/api/bookmarks" && method === "POST") {
    const v = validateBookmark(body);
    if (v.error) return err(v.error);
    const cat = await env.DB.prepare("SELECT id FROM categories WHERE id = ?").bind(v.categoryId).first();
    if (!cat) return err("Category not found");
    const sort = await nextSort(env, "bookmarks", "WHERE category_id = ?", [v.categoryId]);
    const now = Date.now();
    const r = await env.DB.prepare(
      "INSERT INTO bookmarks (category_id, title, url, description, tags, sort_order, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(v.categoryId, v.title, v.url, v.description, JSON.stringify(v.tags), sort, now, now)
      .run();
    return json(
      { id: r.meta.last_row_id, category_id: v.categoryId, title: v.title, url: v.url, description: v.description, tags: v.tags, sort_order: sort },
      201
    );
  }
  const bmMatch = path.match(/^\/api\/bookmarks\/(\d+)$/);
  if (bmMatch && method === "PUT") {
    const v = validateBookmark(body);
    if (v.error) return err(v.error);
    const existing = await env.DB.prepare("SELECT category_id FROM bookmarks WHERE id = ?").bind(+bmMatch[1]).first();
    if (!existing) return err("Bookmark not found", 404);
    let sort = null;
    if (existing.category_id !== v.categoryId) {
      sort = await nextSort(env, "bookmarks", "WHERE category_id = ?", [v.categoryId]);
    }
    if (sort === null) {
      await env.DB.prepare(
        "UPDATE bookmarks SET category_id = ?, title = ?, url = ?, description = ?, tags = ?, updated_at = ? WHERE id = ?"
      )
        .bind(v.categoryId, v.title, v.url, v.description, JSON.stringify(v.tags), Date.now(), +bmMatch[1])
        .run();
    } else {
      await env.DB.prepare(
        "UPDATE bookmarks SET category_id = ?, title = ?, url = ?, description = ?, tags = ?, sort_order = ?, updated_at = ? WHERE id = ?"
      )
        .bind(v.categoryId, v.title, v.url, v.description, JSON.stringify(v.tags), sort, Date.now(), +bmMatch[1])
        .run();
    }
    return json({ ok: true });
  }
  if (bmMatch && method === "DELETE") {
    await env.DB.prepare("DELETE FROM bookmarks WHERE id = ?").bind(+bmMatch[1]).run();
    return json({ ok: true });
  }

  if (path === "/api/reorder" && method === "POST") {
    const table =
      body.type === "categories" ? "categories" : body.type === "bookmarks" ? "bookmarks" : body.type === "pages" ? "pages" : null;
    if (!table || !Array.isArray(body.ids)) return err("Invalid parameters");
    const ids = body.ids.map(Number).filter((n) => Number.isInteger(n) && n > 0);
    const stmts = ids.map((id, i) =>
      env.DB.prepare(`UPDATE ${table} SET sort_order = ? WHERE id = ?`).bind(i + 1, id)
    );
    if (stmts.length) await env.DB.batch(stmts);
    return json({ ok: true });
  }

  if (path === "/api/settings" && method === "GET") {
    const { settings } = await loadAll(env, true);
    return json(settings);
  }
  if (path === "/api/settings" && method === "PUT") {
    const allowed = {
      theme: (v) => v === "light" || v === "dark",
      view_mode: (v) => v === "category" || v === "waterfall",
      hide_right_icons: (v) => v === true || v === false,
    };
    const stmts = [];
    for (const [key, check] of Object.entries(allowed)) {
      if (key in body) {
        if (!check(body[key])) return err(`Invalid setting: ${key}`);
        stmts.push(
          env.DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(
            key,
            JSON.stringify(body[key])
          )
        );
      }
    }
    if (stmts.length) await env.DB.batch(stmts);
    return json({ ok: true });
  }

  if (path === "/api/import" && method === "POST") {
    let catCount = 0;
    let bmCount = 0;
    let pageCount = 0;

    async function importGroups(pageId, groups) {
      const existing = await env.DB.prepare("SELECT id, name FROM categories WHERE page_id = ?")
        .bind(pageId)
        .all();
      const byName = new Map(existing.results.map((c) => [c.name, c.id]));
      for (const group of groups.slice(0, 500)) {
        const name = cleanName(group && group.name, 50) || "Uncategorized";
        let catId = byName.get(name);
        if (!catId) {
          const sort = await nextSort(env, "categories", "WHERE page_id = ?", [pageId]);
          const r = await env.DB.prepare(
            "INSERT INTO categories (name, page_id, sort_order, created_at) VALUES (?, ?, ?, ?)"
          )
            .bind(name, pageId, sort, Date.now())
            .run();
          catId = r.meta.last_row_id;
          byName.set(name, catId);
          catCount++;
        }
        const items = Array.isArray(group.bookmarks) ? group.bookmarks.slice(0, 5000) : [];
        let sort = await nextSort(env, "bookmarks", "WHERE category_id = ?", [catId]);
        const stmts = [];
        const now = Date.now();
        for (const item of items) {
          const title = cleanName(item && item.title, 200);
          const urlNorm = normalizeUrl(item && item.url);
          if (!title || !urlNorm) continue;
          const tags = cleanTags((item && item.tags) || []) || [];
          const description =
            item && typeof item.description === "string" ? item.description.trim().slice(0, 1000) : "";
          stmts.push(
            env.DB.prepare(
              "INSERT INTO bookmarks (category_id, title, url, description, tags, sort_order, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            ).bind(catId, title, urlNorm, description, JSON.stringify(tags), sort++, now, now)
          );
          bmCount++;
        }
        if (stmts.length) await env.DB.batch(stmts);
      }
    }

    if (Array.isArray(body.pages)) {
      const existingPages = await env.DB.prepare("SELECT id, name FROM pages ORDER BY sort_order, id").all();
      const pageByName = new Map(existingPages.results.map((pg) => [pg.name, pg.id]));
      for (const pg of body.pages.slice(0, 100)) {
        const name = cleanName(pg && pg.name, 50) || "Untitled";
        let pageId = pageByName.get(name);
        if (!pageId) {
          const visibility = pg && pg.visibility === "private" ? "private" : "public";
          const viewMode = pg && pg.view_mode === "waterfall" ? "waterfall" : "category";
          const sort = await nextSort(env, "pages");
          const r = await env.DB.prepare(
            "INSERT INTO pages (name, visibility, view_mode, sort_order, created_at) VALUES (?, ?, ?, ?, ?)"
          )
            .bind(name, visibility, viewMode, sort, Date.now())
            .run();
          pageId = r.meta.last_row_id;
          pageByName.set(name, pageId);
          pageCount++;
        }
        await importGroups(pageId, Array.isArray(pg.categories) ? pg.categories : []);
      }
    } else if (Array.isArray(body.categories)) {
      let pageId = Number(body.page_id);
      if (!Number.isInteger(pageId) || pageId <= 0) {
        const first = await env.DB.prepare("SELECT id FROM pages ORDER BY sort_order, id LIMIT 1").first();
        if (!first) return err("No page exists");
        pageId = first.id;
      } else {
        const page = await env.DB.prepare("SELECT id FROM pages WHERE id = ?").bind(pageId).first();
        if (!page) return err("Page not found");
      }
      await importGroups(pageId, body.categories);
    } else {
      return err("Invalid import format");
    }
    return json({ ok: true, pages_added: pageCount, categories_added: catCount, bookmarks_added: bmCount });
  }

  if (path === "/api/webdav" && method === "GET") {
    const cfg = await getRawSettings(env);
    return json({
      url: typeof cfg.webdav_url === "string" ? cfg.webdav_url : "",
      username: typeof cfg.webdav_username === "string" ? cfg.webdav_username : "",
      has_password: !!(typeof cfg.webdav_password === "string" && cfg.webdav_password),
      auto: ["daily", "weekly"].includes(cfg.webdav_auto) ? cfg.webdav_auto : "off",
      last_backup: cfg.webdav_last_backup || null,
      last_result: cfg.webdav_last_result || null,
    });
  }
  if (path === "/api/webdav" && method === "PUT") {
    const urlValue = typeof body.url === "string" ? body.url.trim() : "";
    if (urlValue) {
      let parsed;
      try {
        parsed = new URL(urlValue);
      } catch {
        return err("Invalid WebDAV URL");
      }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return err("WebDAV URL must start with http:// or https://");
      }
    }
    const auto = ["off", "daily", "weekly"].includes(body.auto) ? body.auto : "off";
    await setRawSetting(env, "webdav_url", urlValue);
    await setRawSetting(env, "webdav_username", typeof body.username === "string" ? body.username.trim() : "");
    if (typeof body.password === "string" && body.password) {
      await setRawSetting(env, "webdav_password", body.password);
    }
    await setRawSetting(env, "webdav_auto", auto);
    return json({ ok: true });
  }
  if (path === "/api/webdav" && method === "DELETE") {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM settings WHERE key = 'webdav_url'"),
      env.DB.prepare("DELETE FROM settings WHERE key = 'webdav_username'"),
      env.DB.prepare("DELETE FROM settings WHERE key = 'webdav_password'"),
      env.DB.prepare("DELETE FROM settings WHERE key = 'webdav_auto'"),
    ]);
    return json({ ok: true });
  }
  if (path === "/api/webdav/backup" && method === "POST") {
    try {
      const r = await webdavBackupRecorded(env);
      return json({ ok: true, file: r.file, last_backup: r.last_backup });
    } catch (e) {
      return err("Backup failed: " + (e && e.message ? e.message : "unknown error"), 502);
    }
  }

  if (path === "/api/export" && method === "GET") {
    const data = await loadAll(env, true);
    const format = url.searchParams.get("format") || "json";
    const groupedPages = groupedPagesOf(data);
    // HTML export is flat: same-name categories across pages are merged.
    const groupedMap = new Map();
    for (const pg of groupedPages) {
      for (const c of pg.categories) {
        if (!groupedMap.has(c.name)) groupedMap.set(c.name, { name: c.name, bookmarks: [] });
        groupedMap.get(c.name).bookmarks.push(...c.bookmarks);
      }
    }
    const grouped = [...groupedMap.values()];
    const stamp = new Date().toISOString().slice(0, 10);
    if (format === "html") {
      const esc = (s) =>
        String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
      let out =
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n";
      for (const g of grouped) {
        out += `    <DT><H3>${esc(g.name)}</H3>\n    <DL><p>\n`;
        for (const b of g.bookmarks) {
          out += `        <DT><A HREF="${esc(b.url)}">${esc(b.title)}</A>\n`;
          if (b.description) out += `        <DD>${esc(b.description)}\n`;
        }
        out += "    </DL><p>\n";
      }
      out += "</DL><p>\n";
      return new Response(out, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Disposition": `attachment; filename="marks-${stamp}.html"`,
          "Cache-Control": "no-store",
        },
      });
    }
    return new Response(JSON.stringify({ exported_at: new Date().toISOString(), pages: groupedPages }, null, 2), {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="marks-${stamp}.json"`,
        "Cache-Control": "no-store",
      },
    });
  }

  return err("Not found", 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(env, request, url);
      } catch (e) {
        return err("Server error: " + (e && e.message ? e.message : "unknown"), 500);
      }
    }
    return new Response(PAGE_HTML, {
      headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
    });
  },
  // Cron trigger (daily 03:00 Beijing): back up to WebDAV when due.
  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      (async () => {
        const cfg = await getRawSettings(env);
        const auto = cfg.webdav_auto;
        if (auto !== "daily" && auto !== "weekly") return;
        if (!cfg.webdav_url) return;
        const last = cfg.webdav_last_backup ? Date.parse(cfg.webdav_last_backup) : 0;
        const interval = auto === "daily" ? 20 * 3600 * 1000 : 6.5 * 24 * 3600 * 1000;
        if (Date.now() - last < interval) return;
        await webdavBackupRecorded(env).catch(() => {});
      })()
    );
  },
};

// ---------- page ----------
const PAGE_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>​</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%20100%20100%22%3E%3Ccircle%20cx%3D%2250%22%20cy%3D%2227%22%20r%3D%2225%22%20fill%3D%22%23d81e06%22%2F%3E%3Ccircle%20cx%3D%2227%22%20cy%3D%2270%22%20r%3D%2225%22%20fill%3D%22%23f4ea2a%22%2F%3E%3Ccircle%20cx%3D%2273%22%20cy%3D%2270%22%20r%3D%2225%22%20fill%3D%22%231677ff%22%2F%3E%3C%2Fsvg%3E">
<script>try{var t=localStorage.getItem('marks_theme');if(t)document.documentElement.dataset.theme=t;}catch(e){}</script>
<style>
:root{
  --bg:#f5f6f8;--card:#ffffff;--text:#262626;--muted:#8c8c8c;--border:#e8e8e8;
  --hover:#f0f0f0;--selected:#f0f2f5;--primary:#1677ff;--primary-hover:#4096ff;
  --danger:#ff4d4f;--shadow:0 6px 16px rgba(0,0,0,.08);--input-bg:#ffffff;
}
html[data-theme="dark"]{
  --bg:#141414;--card:#1f1f1f;--text:#e8e8e8;--muted:#8c8c8c;--border:#303030;
  --hover:#2a2a2a;--selected:#262f3d;--primary:#1668dc;--primary-hover:#3c89e8;
  --shadow:0 6px 16px rgba(0,0,0,.45);--input-bg:#262626;
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",Roboto,sans-serif;background:var(--bg);color:var(--text);font-size:14px}
a{color:inherit;text-decoration:none}
button{font-family:inherit;cursor:pointer}
input[type="search"]::-webkit-search-cancel-button{display:none}
input,select,textarea{font-family:inherit;font-size:14px;color:var(--text);background:var(--input-bg);border:1px solid var(--border);border-radius:6px;padding:7px 11px;outline:none}
input:focus,select:focus,textarea:focus{border-color:var(--primary);box-shadow:0 0 0 2px rgba(22,119,255,.15)}
.hidden{display:none!important}

.login-err{color:var(--danger);font-size:13px;min-height:18px;margin-bottom:8px}
.btn-danger{color:var(--danger)}
.btn-danger:hover{border-color:var(--danger);color:var(--danger)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.page-row{display:flex;align-items:center;gap:12px;padding:10px 0;border-bottom:1px solid var(--border);flex-wrap:wrap}
.page-row:last-of-type{border-bottom:none}
.page-row .page-name{flex:1;min-width:160px}
.page-row .page-meta{color:var(--muted);font-size:12px;white-space:nowrap}
.vis-toggle{display:inline-flex;align-items:center;gap:8px;cursor:pointer;user-select:none}
.vis-toggle .vis-label{font-size:13px;color:var(--muted);min-width:44px}
.switch{position:relative;width:40px;height:22px;flex:none}
.switch input{opacity:0;width:0;height:0;position:absolute}
.switch .slider{position:absolute;inset:0;background:#bfbfbf;border-radius:22px;transition:background .2s}
.switch .slider:before{content:"";position:absolute;width:16px;height:16px;left:3px;top:3px;background:#fff;border-radius:50%;transition:transform .2s}
.switch input:checked + .slider{background:var(--primary)}
.switch input:checked + .slider:before{transform:translateX(18px)}
html[data-theme="dark"] .switch .slider{background:#434343}
html[data-theme="dark"] .switch input:checked + .slider{background:var(--primary)}
.page-add{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap}
.page-add input{flex:1;min-width:160px}
.btn{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--border);background:var(--card);color:var(--text);border-radius:6px;padding:7px 16px;font-size:14px}
.btn:hover{border-color:var(--primary);color:var(--primary)}
.btn-primary{background:var(--primary);border-color:var(--primary);color:#fff}
.btn-primary:hover{background:var(--primary-hover);color:#fff}
.btn-primary:disabled{background:#bfbfbf;border-color:#bfbfbf;cursor:not-allowed}
.btn-block{width:100%;justify-content:center;padding:10px}

/* top bar */
.topbar{height:50px;background:var(--card);border-bottom:1px solid var(--border);display:flex;align-items:center;padding:0 16px;gap:20px;position:sticky;top:0;z-index:50}
.topbar .logo{font-size:16px;font-weight:600;white-space:nowrap}
.topbar .tabs{display:flex;gap:4px;height:100%;overflow-x:auto;scrollbar-width:none}
.topbar .tabs::-webkit-scrollbar{display:none}
.topbar .tab{white-space:nowrap}
.topbar .tab .lock{width:12px;height:12px;color:var(--muted)}
.topbar .tab{display:flex;align-items:center;padding:0 12px;border-bottom:2px solid transparent;color:var(--muted)}
.topbar .tab.active{color:var(--primary);border-bottom-color:var(--primary)}
.topbar .spacer{flex:1}
.icon-btn{width:34px;height:34px;border:none;background:transparent;border-radius:6px;font-size:17px;color:var(--text);display:inline-flex;align-items:center;justify-content:center}
.icon-btn:hover{background:var(--hover)}
.icon-btn svg{width:19px;height:19px}
.dot-btn{width:25px;height:50px;border:none;background:transparent;display:inline-flex;align-items:center;justify-content:center;padding:0}
.dot-btn .dot{width:17px;height:17px;border-radius:50%;display:block;transition:transform .15s}
.dot-btn:hover .dot{transform:scale(1.15)}
.dot-red{background:#d81e06}.dot-yellow{background:#f4ea2a}.dot-blue{background:#1677ff}
html[data-theme="dark"] .dot-red{background:#06b6d8}
html[data-theme="dark"] .dot-yellow{background:#2a34f4}
html[data-theme="dark"] .dot-blue{background:#e98800}
.dot-btn:hover .dot-red{background:#06b6d8}
.dot-btn:hover .dot-yellow{background:#2a34f4}
.dot-btn:hover .dot-blue{background:#e98800}
html[data-theme="dark"] .dot-btn:hover .dot-red{background:#d81e06}
html[data-theme="dark"] .dot-btn:hover .dot-yellow{background:#f4ea2a}
html[data-theme="dark"] .dot-btn:hover .dot-blue{background:#1677ff}
body.settings-open .dot-red{background:#06b6d8}
html[data-theme="dark"] body.settings-open .dot-red{background:#d81e06}
.logo{margin-left:14px}
.logo{gap:2px}
.logo{display:flex;align-items:center;gap:7px}
.logo svg{width:20px;height:20px;color:var(--primary)}
.topbar .tab{gap:6px}
.topbar .tab svg{width:16px;height:16px}
.dots svg{width:16px;height:16px;display:block}
.cat-add{display:flex;gap:6px;margin-top:8px;position:sticky;bottom:0;background:var(--card)}
.cat-add input{flex:1;min-width:0;padding:6px 9px}
.cat-add button{flex:none;width:34px;border:none;border-radius:6px;background:transparent;color:#bfbfbf;display:flex;align-items:center;justify-content:center}
.cat-add button:hover{background:var(--hover);color:var(--primary)}
.cat-add button svg{width:16px;height:16px}
.tag-editor{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.tag-chip{display:inline-flex;align-items:center;gap:3px;background:var(--hover);border-radius:4px;padding:2px 3px 2px 8px;font-size:13px;line-height:20px}
.tag-chip button{border:none;background:none;color:var(--muted);cursor:pointer;padding:0 3px;display:inline-flex;align-items:center}
.tag-chip button:hover{color:var(--danger)}
.tag-chip button svg{width:12px;height:12px}
.tag-add{border:1px dashed var(--border);background:transparent;color:var(--muted);border-radius:4px;padding:2px 9px;font-size:13px;line-height:20px;display:inline-flex;align-items:center;gap:3px}
.tag-add:hover{color:var(--primary);border-color:var(--primary)}
.tag-add svg{width:12px;height:12px}
.tag-input{width:110px;padding:2px 8px;line-height:20px}

.topbar .tab{cursor:pointer}

/* layout */
.layout{display:flex;gap:14px;padding:16px 16px 24px;align-items:flex-start;max-width:1600px;margin:0 auto}
.sidebar{width:220px;flex:none;background:var(--card);border:1px solid var(--border);border-radius:10px;padding:8px;position:sticky;top:66px;max-height:calc(100vh - 82px);overflow-y:auto}
.cat-item{display:flex;align-items:center;gap:9px;padding:8px 10px;border-radius:6px;cursor:pointer;border-left:3px solid transparent;position:relative;user-select:none}
.cat-item:hover{background:var(--hover)}
.cat-item.selected{background:var(--selected);border-left-color:var(--primary)}
.cat-item.dragging{opacity:.4}
.cat-avatar{width:22px;height:22px;flex:none;border-radius:5px;background:#d9d9d9;color:#595959;display:flex;align-items:center;justify-content:center;font-size:12px}
html[data-theme="dark"] .cat-avatar{background:#434343;color:#d9d9d9}
.cat-name{flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cat-count{color:var(--muted);font-size:12px}
.dots{border:none;background:transparent;color:var(--muted);font-size:16px;padding:2px 6px;border-radius:4px;opacity:0}
.cat-item:hover .dots,.bm-card:hover .dots{opacity:1}
.dots:hover{background:var(--hover);color:var(--text)}
.main{flex:1;min-width:0}
.panel{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:14px;position:relative;min-height:96px}
.panel .add-round{position:absolute;top:12px;right:12px}
.panel.editable .grid{padding-right:38px}
.add-round{width:28px;height:28px;border-radius:50%;border:1px solid var(--border);background:var(--hover);color:var(--muted);display:inline-flex;align-items:center;justify-content:center;padding:0}
.add-round svg{width:15px;height:15px}
.add-round:hover{color:var(--primary);border-color:var(--primary)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:12px}
.bm-card{display:flex;align-items:center;gap:10px;height:64px;padding:0 8px 0 12px;border:1px solid var(--border);border-radius:8px;background:var(--card);cursor:pointer;position:relative}
.bm-card:hover{border-color:#c9d8f5;box-shadow:0 2px 8px rgba(0,0,0,.06)}
html[data-theme="dark"] .bm-card:hover{border-color:#2f4a73}
.bm-card.dragging{opacity:.4}
@keyframes card-in{from{transform:scale(.85);opacity:0}to{transform:scale(1);opacity:1}}
.bm-card.card-in{animation:card-in .16s ease-out both}
.grid.leaving .bm-card{transition:transform .12s ease-in,opacity .12s ease-in;transform:scale(.85);opacity:0}
.bm-icon{width:26px;height:26px;flex:none;border-radius:6px;display:flex;align-items:center;justify-content:center;color:#fff;font-size:13px;overflow:hidden;position:relative;transition:background .15s}
.bm-icon img{width:20px;height:20px;object-fit:contain;position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);opacity:0;transition:opacity .15s}
.bm-icon span{transition:opacity .15s}
.bm-icon.has-favicon{background:transparent!important}
.bm-icon.has-favicon img{opacity:1}
.bm-icon.has-favicon span{opacity:0}
.bm-body{flex:1;min-width:0}
.bm-title{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.bm-tags{display:flex;gap:4px;margin-top:3px;flex-wrap:wrap}
.tag{font-size:11px;color:var(--muted);background:var(--hover);border-radius:3px;padding:0 5px;line-height:16px}
.empty{color:var(--muted);text-align:center;padding:36px 0;font-size:13px}

/* dropdown menu */
.menu{position:absolute;background:var(--card);border:1px solid var(--border);border-radius:8px;box-shadow:var(--shadow);padding:4px;z-index:200;min-width:150px;max-height:70vh;overflow-y:auto}
.menu-item{padding:7px 12px;border-radius:5px;cursor:pointer;white-space:nowrap;display:flex;justify-content:space-between;gap:14px}
.menu-item:hover{background:var(--hover)}
.menu-item.danger{color:var(--danger)}

/* modal */
.overlay{position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:flex-start;justify-content:center;z-index:300;padding:8vh 14px 14px;overflow-y:auto}
.modal{background:var(--card);border-radius:10px;width:520px;max-width:100%;padding:22px 24px;box-shadow:var(--shadow)}
.modal.wide{width:720px}
.modal h3{font-size:16px;margin-bottom:18px}
.field{margin-bottom:14px}
.field label{display:block;margin-bottom:6px;color:var(--muted);font-size:13px}
.field label .req{color:var(--danger)}
.field input,.field select,.field textarea{width:100%}
.field textarea{resize:vertical;min-height:64px}
.field .hint{font-size:12px;color:var(--muted);margin-top:4px}
.modal-foot{display:flex;justify-content:flex-end;gap:10px;margin-top:20px}
.radio-row,.check-row{display:flex;gap:16px;flex-wrap:wrap}
.radio-row label,.check-row label{display:flex;align-items:center;gap:6px;cursor:pointer;color:var(--text);font-size:14px}
.section-title{font-size:14px;font-weight:600;margin:18px 0 10px;padding-top:16px;border-top:1px solid var(--border)}
.section-title:first-of-type{border-top:none;padding-top:0;margin-top:0}
.search-big{display:flex;gap:0;margin-bottom:14px}
.search-big select{border-radius:6px 0 0 6px;border-right:none}
.search-big input{flex:1;border-radius:0 6px 6px 0;padding:10px 12px}
.result-item{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:6px;cursor:pointer}
.result-item:hover{background:var(--hover)}
.result-item .r-title{flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.result-item .r-cat{color:var(--muted);font-size:12px}
.toast{position:fixed;bottom:28px;left:50%;transform:translateX(-50%);background:rgba(0,0,0,.82);color:#fff;padding:9px 20px;border-radius:6px;z-index:500;font-size:14px}

/* settings page */
.settings-wrap{max-width:720px;margin:0 auto;padding:16px 16px 40px}
.settings-wrap h2{font-size:18px;margin:6px 0 16px}
.settings-card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:20px 22px;margin-bottom:14px}
.settings-card h3{font-size:15px;margin-bottom:6px}
.settings-card .desc{color:var(--muted);font-size:13px;margin-bottom:14px;line-height:1.6}
.settings-card .btn-row{display:flex;gap:10px;flex-wrap:wrap}
.settings-card .field{max-width:360px}

@media (max-width:760px){
  .layout{flex-direction:column;padding:0 10px 20px}
  .sidebar{width:100%;position:static;max-height:none;display:flex;overflow-x:auto;overflow-y:hidden;padding:6px}
  .cat-item{flex:none;border-left:none;border-bottom:3px solid transparent}
  .cat-item.selected{border-bottom-color:var(--primary)}
  .cat-count{display:none}
  .grid{grid-template-columns:repeat(auto-fill,minmax(150px,1fr))}
  .topbar{gap:8px;padding:0 10px}
  .dots{opacity:.55}
}
</style>
</head>
<body>

<div id="app-view">
  <div class="topbar">
    <div class="logo"><button class="dot-btn" id="dot-settings" aria-label="Settings"><span class="dot dot-red"></span></button><button class="dot-btn" id="dot-theme" aria-label="Toggle dark / light"><span class="dot dot-yellow"></span></button><button class="dot-btn" id="dot-search" aria-label="Search"><span class="dot dot-blue"></span></button></div>
    <div class="tabs" id="tabs"></div>
    <div class="spacer"></div>
    <button class="icon-btn" id="site-search-btn" title="Search your bookmarks"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg></button>
    <button class="icon-btn" id="theme-btn" title="Toggle dark / light"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg></button>
    <button class="icon-btn hidden" id="settings-btn" title="Settings"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg></button>
    <button class="icon-btn" id="auth-btn" title="Sign in"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg></button>
  </div>

  <div id="nav-view">
    <div class="layout">
      <aside class="sidebar" id="sidebar"></aside>
      <main class="main" id="main"></main>
    </div>
  </div>

  <div id="settings-view" class="hidden"></div>
</div>

<input type="file" id="import-file" accept=".json,.html,.htm" class="hidden">
<div id="modal-root"></div>
<div id="menu-root"></div>
<div id="toast-root"></div>

<script>
'use strict';
var ICONS = {
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="6.34" y2="6.34"/><line x1="17.66" y1="17.66" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="6.34" y2="17.66"/><line x1="17.66" y1="6.34" x2="19.07" y2="4.93"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
  more: '<svg viewBox="0 0 24 24" fill="currentColor" stroke="none"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>',
  login: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><polyline points="10 17 15 12 10 7"/><line x1="15" y1="12" x2="3" y2="12"/></svg>',
  logout: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>',
  lock: '<svg class="lock" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>'
};
var COLORS = ['#722ed1','#1677ff','#52c41a','#eb2f96','#faad14','#13c2c2','#fa541c','#2f54eb','#a0d911','#f5222d'];
var state = { pages: [], categories: [], bookmarks: [], settings: { theme: 'light', view_mode: 'category' },
  selectedPage: null, selectedCat: null, view: 'nav', authenticated: false };

function $(id) { return document.getElementById(id); }
function esc(s) {
  return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
    .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
function toast(msg) {
  var el = document.createElement('div');
  el.className = 'toast'; el.textContent = msg;
  $('toast-root').appendChild(el);
  setTimeout(function(){ el.remove(); }, 2400);
}
function api(path, opts) {
  opts = opts || {};
  opts.headers = { 'Content-Type': 'application/json' };
  if (opts.body && typeof opts.body !== 'string') opts.body = JSON.stringify(opts.body);
  return fetch(path, opts).then(function(res) {
    if (res.status === 401 && path !== '/api/login') {
      if (state.authenticated) {
        state.authenticated = false;
        toast('Session expired. You are viewing public content.');
        load();
      }
      throw new Error('Not signed in');
    }
    return res.json().catch(function(){ return {}; }).then(function(data) {
      if (!res.ok) throw new Error(data.error || ('Request failed (' + res.status + ')'));
      return data;
    });
  });
}
function colorFor(name) {
  var h = 0;
  for (var i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
  return COLORS[h % COLORS.length];
}
function firstChar(name) { return (name || '?').trim().charAt(0) || '?'; }
var favCache = null;
function faviconCache() {
  if (!favCache) {
    try { favCache = JSON.parse(localStorage.getItem('marks_favicons') || '{}'); } catch (e) { favCache = {}; }
  }
  return favCache;
}
function setFaviconCache(origin, ok) {
  var cache = faviconCache();
  if (cache[origin] === ok) return;
  cache[origin] = ok;
  var keys = Object.keys(cache);
  if (keys.length > 500) delete cache[keys[0]];
  try { localStorage.setItem('marks_favicons', JSON.stringify(cache)); } catch (e) {}
}
function bySort(a, b) { return (a.sort_order - b.sort_order) || (a.id - b.id); }
function catBookmarks(catId) {
  return state.bookmarks.filter(function(b){ return b.category_id === catId; }).sort(bySort);
}
function pageCategories() {
  return state.categories.filter(function(c){ return c.page_id === state.selectedPage; }).sort(bySort);
}
function pageViewMode() {
  var pg = currentPage();
  return pg && pg.view_mode === 'waterfall' ? 'waterfall' : 'category';
}
function currentPage() {
  return state.pages.filter(function(pg){ return pg.id === state.selectedPage; })[0] || null;
}

/* ---------- menus & modals ---------- */
function closeMenu() { $('menu-root').innerHTML = ''; }
document.addEventListener('click', function(e) {
  if (!$('menu-root').contains(e.target)) closeMenu();
});
function openMenu(anchor, items, isSubmenu) {
  var r = anchor.getBoundingClientRect();
  closeMenu();
  var menu = document.createElement('div');
  menu.className = 'menu';
  items.forEach(function(item) {
    var el = document.createElement('div');
    el.className = 'menu-item' + (item.danger ? ' danger' : '');
    el.innerHTML = '<span>' + esc(item.label) + '</span>' + (item.arrow ? '<span>›</span>' : '');
    el.addEventListener('click', function(ev) {
      ev.stopPropagation();
      if (item.submenu) { openMenu(el, item.submenu(), true); return; }
      closeMenu();
      item.action();
    });
    menu.appendChild(el);
  });
  $('menu-root').appendChild(menu);
  menu.style.position = 'fixed';
  var left, top;
  if (isSubmenu) {
    left = r.left - menu.offsetWidth - 4;
    if (left < 6) left = Math.min(r.right + 4, window.innerWidth - menu.offsetWidth - 6);
    top = r.top - 5;
  } else {
    left = Math.min(r.left, window.innerWidth - menu.offsetWidth - 10);
    top = r.bottom + 4;
    if (top + menu.offsetHeight > window.innerHeight - 8) top = r.top - menu.offsetHeight - 4;
  }
  menu.style.left = Math.max(6, left) + 'px';
  menu.style.top = Math.max(6, Math.min(top, window.innerHeight - menu.offsetHeight - 8)) + 'px';
}
function openModal(html, wide) {
  $('modal-root').innerHTML =
    '<div class="overlay" id="overlay"><div class="modal' + (wide ? ' wide' : '') + '">' + html + '</div></div>';
  $('overlay').addEventListener('mousedown', function(e) {
    if (e.target === $('overlay')) closeModal();
  });
  var first = $('modal-root').querySelector('input,textarea,select');
  if (first) first.focus();
}
var confirmResolve = null;
function closeModal() {
  $('modal-root').innerHTML = '';
  if (confirmResolve) { var r = confirmResolve; confirmResolve = null; r(false); }
}
function confirmDialog(message, okLabel) {
  return new Promise(function(resolve) {
    confirmResolve = resolve;
    openModal(
      '<h3>Please confirm</h3>' +
      '<div class="desc" style="color:var(--muted);line-height:1.6;white-space:pre-line">' + esc(message) + '</div>' +
      '<div class="modal-foot"><button class="btn" id="cf-cancel">Cancel</button>' +
      '<button class="btn btn-danger" id="cf-ok">' + esc(okLabel || 'OK') + '</button></div>'
    );
    $('cf-cancel').onclick = function() { closeModal(); };
    $('cf-ok').onclick = function() {
      var r = confirmResolve; confirmResolve = null;
      $('modal-root').innerHTML = '';
      if (r) r(true);
    };
    $('cf-ok').focus();
  });
}
document.addEventListener('keydown', function(e) {
  if (e.key === 'Escape') { closeModal(); closeMenu(); }
});

/* ---------- rendering ---------- */
function renderChrome() {
  var btn = $('auth-btn');
  btn.innerHTML = state.authenticated ? ICONS.logout : ICONS.login;
  btn.title = state.authenticated ? 'Sign out' : 'Sign in';
  $('settings-btn').classList.toggle('hidden', !state.authenticated || !!state.settings.hide_right_icons);
  var hideIcons = !!state.settings.hide_right_icons;
  $('site-search-btn').classList.toggle('hidden', hideIcons);
  $('theme-btn').classList.toggle('hidden', hideIcons);
  btn.classList.toggle('hidden', hideIcons);
}
function renderTabs() {
  var box = $('tabs');
  box.innerHTML = '';
  state.pages.forEach(function(pg) {
    var el = document.createElement('div');
    el.className = 'tab' + (state.view === 'nav' && pg.id === state.selectedPage ? ' active' : '');
    el.innerHTML = esc(pg.name) + (pg.visibility === 'private' ? ' ' + ICONS.lock : '');
    el.title = pg.name + (pg.visibility === 'private' ? ' (private)' : '');
    el.addEventListener('click', function(){ switchPage(pg.id); });
    box.appendChild(el);
  });
}
function switchPage(pageId) {
  var changed = state.selectedPage !== pageId;
  state.selectedPage = pageId;
  var cats = pageCategories();
  state.selectedCat = cats.length ? cats[0].id : null;
  state.view = 'nav';
  $('nav-view').classList.remove('hidden');
  $('settings-view').classList.add('hidden');
  $('settings-view').innerHTML = '';
  document.body.classList.remove('settings-open');
  renderTabs();
  renderSidebar();
  var grid = document.querySelector('#main .grid');
  if (changed && grid && grid.children.length) {
    grid.classList.add('leaving');
    clearTimeout(state.switchTimer);
    state.switchTimer = setTimeout(function(){ renderMain(true); }, 130);
  } else {
    renderMain(true);
  }
  window.scrollTo(0, 0);
}
function applyTheme() {
  var theme = state.settings.theme || 'light';
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem('marks_theme', theme); } catch (e) {}
  $('theme-btn').innerHTML = theme === 'dark' ? ICONS.sun : ICONS.moon;
}
function renderSidebar() {
  var sb = $('sidebar');
  sb.innerHTML = '';
  pageCategories().forEach(function(cat) {
    var el = document.createElement('div');
    el.className = 'cat-item' + (cat.id === state.selectedCat ? ' selected' : '');
    el.draggable = state.authenticated;
    el.dataset.id = cat.id;
    el.innerHTML =
      '<div class="cat-avatar">' + esc(firstChar(cat.name)) + '</div>' +
      '<div class="cat-name" title="' + esc(cat.name) + '">' + esc(cat.name) + '</div>' +
      '<span class="cat-count">' + catBookmarks(cat.id).length + '</span>' +
      (state.authenticated ? '<button class="dots" title="More">' + ICONS.more + '</button>' : '');
    el.addEventListener('click', function() {
      var changed = state.selectedCat !== cat.id;
      state.selectedCat = cat.id;
      renderSidebar();
      if (pageViewMode() === 'waterfall') {
        var panel = $('panel-' + cat.id);
        if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
      } else if (changed) {
        var grid = document.querySelector('#main .grid');
        if (grid && grid.children.length) {
          grid.classList.add('leaving');
          clearTimeout(state.switchTimer);
          state.switchTimer = setTimeout(function(){ renderMain(true); }, 130);
        } else {
          renderMain(true);
        }
      }
    });
    var dots = el.querySelector('.dots');
    if (dots) dots.addEventListener('mousedown', function() { el.draggable = false; document.addEventListener('mouseup', function restore(){ el.draggable = state.authenticated; document.removeEventListener('mouseup', restore); }); });
    if (dots) dots.addEventListener('click', function(ev) {
      ev.stopPropagation();
      openMenu(ev.currentTarget, [
        { label: 'Edit', action: function(){ categoryModal(cat); } },
        { label: 'Delete', danger: true, action: function(){ deleteCategory(cat); } }
      ]);
    });
    if (state.authenticated) addDrag(el, 'categories', function(){ return pageCategories(); }, function(ids) {
      reorderLocal('categories', ids); renderSidebar(); renderMain();
    });
    sb.appendChild(el);
  });
  if (!pageCategories().length) {
    var empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = 'No categories yet';
    sb.appendChild(empty);
  }
  if (!state.authenticated) return;
  var addRow = document.createElement('div');
  addRow.className = 'cat-add';
  addRow.innerHTML = '<input id="new-cat-input" type="search" autocomplete="off" autocapitalize="off" spellcheck="false" data-lpignore="true" data-1p-ignore placeholder="New category" maxlength="50">' +
    '<button id="new-cat-btn" title="Add category">' + ICONS.plus + '</button>';
  sb.appendChild(addRow);
  function createCategory() {
    var input = $('new-cat-input');
    var name = input.value.trim();
    if (!name) { input.focus(); return; }
    api('/api/categories', { method: 'POST', body: { name: name, page_id: state.selectedPage } }).then(function(created) {
      if (created && created.id) state.selectedCat = created.id;
      load();
    }).catch(function(e){ toast(e.message); });
  }
  $('new-cat-btn').addEventListener('click', createCategory);
  $('new-cat-input').addEventListener('keydown', function(e) {
    if (e.key === 'Enter') createCategory();
  });
}
function bookmarkCard(b) {
  var el = document.createElement('div');
  el.className = 'bm-card';
  el.draggable = state.authenticated;
  el.dataset.id = b.id;
  el.title = b.description || b.title;
  var origin = '';
  try { origin = new URL(b.url).origin; } catch (e) {}
  var tags = (b.tags || []).map(function(t){ return '<span class="tag">' + esc(t) + '</span>'; }).join('');
  var favKnown = origin ? faviconCache()[origin] : undefined;
  el.innerHTML =
    '<div class="bm-icon" style="background:' + colorFor(b.title) + '">' +
      (origin && favKnown !== 0 ? '<img src="' + esc(origin) + '/favicon.ico" alt="" decoding="async" referrerpolicy="no-referrer">' : '') +
      '<span>' + esc(firstChar(b.title)) + '</span></div>' +
    '<div class="bm-body"><div class="bm-title">' + esc(b.title) + '</div>' +
    (tags ? '<div class="bm-tags">' + tags + '</div>' : '') + '</div>' +
    (state.authenticated ? '<button class="dots" title="More">' + ICONS.more + '</button>' : '');
  var img = el.querySelector('img');
  if (img) {
    img.addEventListener('error', function() { setFaviconCache(origin, 0); img.remove(); });
    img.addEventListener('load', function() {
      setFaviconCache(origin, 1);
      img.parentNode.classList.add('has-favicon');
    });
  }
  el.addEventListener('click', function() { window.open(b.url, '_blank', 'noopener'); });
  var dots = el.querySelector('.dots');
  if (dots) dots.addEventListener('mousedown', function() { el.draggable = false; document.addEventListener('mouseup', function restore(){ el.draggable = state.authenticated; document.removeEventListener('mouseup', restore); }); });
  if (dots) dots.addEventListener('click', function(ev) {
    ev.stopPropagation();
    openMenu(ev.currentTarget, [
      { label: 'Edit', action: function(){ bookmarkModal(b); } },
      { label: 'Move to', arrow: true, submenu: function() {
          return pageCategories().filter(function(c){ return c.id !== b.category_id; }).map(function(c) {
            return { label: c.name, action: function(){ moveBookmark(b, c.id); } };
          });
        } },
      { label: 'Delete', danger: true, action: function(){ deleteBookmark(b); } }
    ]);
  });
  if (state.authenticated) addDrag(el, 'bookmarks', function(){ return catBookmarks(b.category_id); }, function(ids) {
    reorderLocal('bookmarks', ids); renderMain();
  });
  return el;
}
function panelFor(cat, animate) {
  var panel = document.createElement('section');
  panel.className = 'panel' + (state.authenticated ? ' editable' : '');
  panel.id = 'panel-' + cat.id;
  if (state.authenticated) {
    var add = document.createElement('button');
    add.className = 'add-round'; add.innerHTML = ICONS.plus; add.title = 'Add bookmark to ' + cat.name;
    add.addEventListener('click', function(){ bookmarkModal(null, cat.id); });
    panel.appendChild(add);
  }
  var items = catBookmarks(cat.id);
  if (!items.length) {
    // empty category: no placeholder text
  } else {
    var grid = document.createElement('div');
    grid.className = 'grid';
    items.forEach(function(b) {
      var card = bookmarkCard(b);
      if (animate) card.classList.add('card-in');
      grid.appendChild(card);
    });
    panel.appendChild(grid);
  }
  return panel;
}
function renderMain(animate) {
  var main = $('main');
  main.innerHTML = '';
  var cats = pageCategories();
  if (!cats.length) {
    main.innerHTML = '<div class="panel"><div class="empty">No categories yet.' +
      (state.authenticated ? ' Add one at the bottom of the left sidebar.' : '') + '</div></div>';
    return;
  }
  if (pageViewMode() === 'waterfall') {
    cats.forEach(function(cat){ main.appendChild(panelFor(cat, animate)); });
  } else {
    var cat = cats.filter(function(c){ return c.id === state.selectedCat; })[0] || cats[0];
    state.selectedCat = cat.id;
    main.appendChild(panelFor(cat, animate));
  }
}
function renderAll(animate) { applyTheme(); renderChrome(); renderTabs(); renderSidebar(); renderMain(animate); }

/* ---------- drag & drop reorder ---------- */
var dragId = null, dragType = null, dragCtx = null;
function persistDragOrder() {
  if (!dragCtx || !dragCtx.dirty) return;
  var ctx = dragCtx;
  ctx.dirty = false;
  if (ctx.timer) { clearTimeout(ctx.timer); ctx.timer = null; }
  var ids = ctx.getList().map(function(x){ return x.id; });
  api('/api/reorder', { method: 'POST', body: { type: ctx.type, ids: ids } })
    .catch(function(err){ toast(err.message); load(); });
}
function schedulePersistDragOrder() {
  // Save during the drag itself (debounced): after dragover re-renders the
  // list, the dragged element is replaced and drop/dragend may never fire,
  // so waiting for the end of the drag loses the new order.
  if (!dragCtx) return;
  if (dragCtx.timer) clearTimeout(dragCtx.timer);
  dragCtx.timer = setTimeout(persistDragOrder, 250);
}
// Persist on dragend/drop at document level: dragover re-renders the list,
// which replaces the dragged element, so per-element drop/dragend handlers
// can be lost and the new order would never reach the server.
document.addEventListener('drop', function(e) {
  if (dragCtx) { e.preventDefault(); persistDragOrder(); }
});
document.addEventListener('dragend', function() {
  persistDragOrder();
  dragId = null; dragType = null; dragCtx = null;
});
function addDrag(el, type, getList, onDone) {
  el.addEventListener('dragstart', function(e) {
    dragId = Number(el.dataset.id); dragType = type;
    dragCtx = { type: type, getList: getList, dirty: false };
    el.classList.add('dragging');
    e.dataTransfer.effectAllowed = 'move';
    try { e.dataTransfer.setData('text/plain', String(dragId)); } catch (err) {}
  });
  el.addEventListener('dragover', function(e) {
    if (dragType !== type || dragId === Number(el.dataset.id)) return;
    e.preventDefault();
    var list = getList();
    var ids = list.map(function(x){ return x.id; });
    var from = ids.indexOf(dragId), to = ids.indexOf(Number(el.dataset.id));
    if (from < 0 || to < 0 || from === to) return;
    ids.splice(to, 0, ids.splice(from, 1)[0]);
    if (dragCtx) { dragCtx.dirty = true; schedulePersistDragOrder(); }
    onDone(ids);
  });
}
function reorderLocal(type, ids) {
  var arr = type === 'categories' ? state.categories : state.bookmarks;
  var pos = {};
  ids.forEach(function(id, i){ pos[id] = i + 1; });
  arr.forEach(function(x){ if (pos[x.id] !== undefined) x.sort_order = pos[x.id]; });
}

/* ---------- CRUD ---------- */
function categoryModal(cat) {
  openModal(
    '<h3>' + (cat ? 'Edit category' : 'Add category') + '</h3>' +
    '<div class="field"><label>Category <span class="req">*</span></label>' +
    '<input id="f-cat-label" type="search" autocomplete="off" autocapitalize="off" spellcheck="false" data-lpignore="true" data-1p-ignore value="' + esc(cat ? cat.name : '') + '" maxlength="50"></div>' +
    '<div class="modal-foot"><button class="btn" id="m-cancel">Cancel</button>' +
    '<button class="btn btn-primary" id="m-ok">OK</button></div>'
  );
  var input = $('f-cat-label');
  function sync() { $('m-ok').disabled = !input.value.trim(); }
  input.addEventListener('input', sync); sync();
  $('m-cancel').onclick = closeModal;
  $('m-ok').onclick = function() {
    var name = input.value.trim();
    var req = cat
      ? api('/api/categories/' + cat.id, { method: 'PUT', body: { name: name } })
      : api('/api/categories', { method: 'POST', body: { name: name, page_id: state.selectedPage } });
    req.then(function(created) {
      closeModal();
      if (cat) {
        // rename in place: keep position, no full reload
        var local = state.categories.filter(function(c){ return c.id === cat.id; })[0];
        if (local) local.name = name;
        renderSidebar(); renderMain();
      } else {
        if (created && created.id) state.selectedCat = created.id;
        load();
      }
    }).catch(function(e){ toast(e.message); });
  };
  input.addEventListener('keydown', function(e){ if (e.key === 'Enter' && input.value.trim()) $('m-ok').click(); });
}
function deleteCategory(cat) {
  var n = catBookmarks(cat.id).length;
  var msg = n
    ? 'Category "' + cat.name + '" contains ' + n + ' bookmark(s). Deleting it will delete them too. Continue?'
    : 'Delete category "' + cat.name + '"?';
  confirmDialog(msg, 'Delete').then(function(ok) {
    if (!ok) return;
    api('/api/categories/' + cat.id, { method: 'DELETE' }).then(function() {
      if (state.selectedCat === cat.id) state.selectedCat = null;
      load();
    }).catch(function(e){ toast(e.message); });
  });
}
function bookmarkModal(b, presetCatId) {
  var cats = pageCategories();
  var catId = b ? b.category_id : (presetCatId || state.selectedCat || (cats[0] && cats[0].id));
  var options = cats.map(function(c) {
    return '<option value="' + c.id + '"' + (c.id === catId ? ' selected' : '') + '>' + esc(c.name) + '</option>';
  }).join('');
  openModal(
    '<h3>' + (b ? 'Edit bookmark' : 'Add bookmark') + '</h3>' +
    '<div class="field"><label>URL <span class="req">*</span></label>' +
    '<input id="f-url" placeholder="example.com" autocomplete="off" value="' + esc(b ? b.url : '') + '"></div>' +
    '<div class="field"><label>Title <span class="req">*</span></label>' +
    '<input id="f-title" type="search" autocomplete="off" autocapitalize="off" spellcheck="false" data-lpignore="true" data-1p-ignore placeholder="Title" value="' + esc(b ? b.title : '') + '" maxlength="200"></div>' +
    '<div class="field"><label>Category</label><select id="f-cat">' + options + '</select></div>' +
    '<div class="field"><label>Tags</label><div class="tag-editor" id="f-tags"></div></div>' +
    '<div class="field"><label>Description</label>' +
    '<textarea id="f-desc" placeholder="Notes">' + esc(b ? b.description : '') + '</textarea></div>' +
    '<div class="modal-foot"><button class="btn" id="m-cancel">Cancel</button>' +
    '<button class="btn btn-primary" id="m-ok">OK</button></div>'
  );
  var tags = b ? (b.tags || []).slice() : [];
  function renderTags() {
    var box = $('f-tags');
    box.innerHTML = '';
    tags.forEach(function(t, i) {
      var chip = document.createElement('span');
      chip.className = 'tag-chip';
      chip.innerHTML = esc(t) + '<button type="button" title="Remove tag">' + ICONS.x + '</button>';
      chip.querySelector('button').addEventListener('click', function() {
        tags.splice(i, 1); renderTags();
      });
      box.appendChild(chip);
    });
    if (tags.length < 3) {
      var addBtn = document.createElement('button');
      addBtn.type = 'button';
      addBtn.className = 'tag-add';
      addBtn.innerHTML = ICONS.plus + ' Add a tag';
      addBtn.addEventListener('click', function() {
        var input = document.createElement('input');
        input.className = 'tag-input';
        input.type = 'search';
        input.autocomplete = 'off';
        input.setAttribute('data-lpignore', 'true');
        input.maxLength = 30;
        box.replaceChild(input, addBtn);
        input.focus();
        var done = false;
        function commit() {
          if (done) return;
          done = true;
          var v = input.value.trim();
          if (v && tags.indexOf(v) < 0) tags.push(v);
          renderTags();
        }
        input.addEventListener('keydown', function(e) {
          if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); commit(); }
          else if (e.key === 'Escape') { done = true; renderTags(); }
        });
        input.addEventListener('blur', commit);
      });
      box.appendChild(addBtn);
    }
  }
  renderTags();
  function sync() { $('m-ok').disabled = !$('f-url').value.trim() || !$('f-title').value.trim(); }
  $('f-url').addEventListener('input', sync);
  $('f-title').addEventListener('input', sync);
  sync();
  $('m-cancel').onclick = closeModal;
  $('m-ok').onclick = function() {
    var payload = {
      url: $('f-url').value.trim(),
      title: $('f-title').value.trim(),
      category_id: Number($('f-cat').value),
      tags: tags,
      description: $('f-desc').value.trim()
    };
    var req = b
      ? api('/api/bookmarks/' + b.id, { method: 'PUT', body: payload })
      : api('/api/bookmarks', { method: 'POST', body: payload });
    req.then(function(){ closeModal(); load(); }).catch(function(e){ toast(e.message); });
  };
}
function moveBookmark(b, catId) {
  api('/api/bookmarks/' + b.id, { method: 'PUT', body: {
    url: b.url, title: b.title, category_id: catId, tags: b.tags || [], description: b.description || ''
  }}).then(load).catch(function(e){ toast(e.message); });
}
function deleteBookmark(b) {
  confirmDialog('Delete bookmark "' + b.title + '"?', 'Delete').then(function(ok) {
    if (!ok) return;
    api('/api/bookmarks/' + b.id, { method: 'DELETE' }).then(load).catch(function(e){ toast(e.message); });
  });
}

/* ---------- site search ---------- */
function searchModal() {
  openModal(
    '<h3>Search your bookmarks</h3>' +
    '<div class="search-big"><select id="s-scope">' +
    '<option value="all">All</option><option value="title">Title</option>' +
    '<option value="url">URL</option><option value="description">Description</option>' +
    '<option value="tags">Tags</option></select>' +
    '<input id="s-q" type="search" autocomplete="off" autocapitalize="off" spellcheck="false" data-lpignore="true" data-1p-ignore placeholder="Type to search"></div>' +
    '<div id="s-results"></div>', true
  );
  function run() {
    var q = $('s-q').value.trim().toLowerCase();
    var scope = $('s-scope').value;
    var box = $('s-results');
    if (!q) { box.innerHTML = '<div class="empty">Type a keyword to search</div>'; return; }
    var catName = {};
    state.categories.forEach(function(c){ catName[c.id] = c.name; });
    var hits = state.bookmarks.filter(function(b) {
      var fields = {
        title: b.title, url: b.url, description: b.description || '',
        tags: (b.tags || []).join(' ')
      };
      if (scope === 'all') {
        return Object.keys(fields).some(function(k){ return fields[k].toLowerCase().indexOf(q) >= 0; });
      }
      return fields[scope].toLowerCase().indexOf(q) >= 0;
    });
    if (!hits.length) { box.innerHTML = '<div class="empty">No matching bookmarks</div>'; return; }
    box.innerHTML = '';
    hits.slice(0, 100).forEach(function(b) {
      var el = document.createElement('div');
      el.className = 'result-item';
      el.innerHTML =
        '<div class="bm-icon" style="background:' + colorFor(b.title) + '">' + esc(firstChar(b.title)) + '</div>' +
        '<div class="r-title">' + esc(b.title) + '</div>' +
        '<span class="r-cat">' + esc(catName[b.category_id] || '') + '</span>';
      el.addEventListener('click', function(){ window.open(b.url, '_blank', 'noopener'); });
      box.appendChild(el);
    });
  }
  $('s-q').addEventListener('input', run);
  $('s-scope').addEventListener('change', run);
  run();
}

/* ---------- settings page ---------- */
function showView(view) {
  if (view === 'settings' && !state.authenticated) view = 'nav';
  state.view = view;
  $('nav-view').classList.toggle('hidden', view !== 'nav');
  $('settings-view').classList.toggle('hidden', view !== 'settings');
  document.body.classList.toggle('settings-open', view === 'settings');
  if (view !== 'settings') $('settings-view').innerHTML = '';
  renderTabs();
  if (view === 'settings') renderSettings();
  window.scrollTo(0, 0);
}
function renderSettings() {
  var s = state.settings;
  var bmTotal = state.bookmarks.length;
  var pageRows = state.pages.map(function(pg) {
    var catN = state.categories.filter(function(c){ return c.page_id === pg.id; }).length;
    var catIds = {};
    state.categories.forEach(function(c){ if (c.page_id === pg.id) catIds[c.id] = true; });
    var bmN = state.bookmarks.filter(function(b){ return catIds[b.category_id]; }).length;
    return '<div class="page-row" data-page-id="' + pg.id + '">' +
      '<input class="page-name" type="search" autocomplete="off" autocapitalize="off" spellcheck="false" data-lpignore="true" data-1p-ignore value="' + esc(pg.name) + '" maxlength="50" title="Page name">' +
      '<span class="page-meta">' + catN + ' categories, ' + bmN + ' bookmarks</span>' +
      '<select class="page-view" title="View mode for this page">' +
      '<option value="category"' + (pg.view_mode !== 'waterfall' ? ' selected' : '') + '>Category view</option>' +
      '<option value="waterfall"' + (pg.view_mode === 'waterfall' ? ' selected' : '') + '>Waterfall view</option></select>' +
      '<label class="vis-toggle"><span class="switch">' +
      '<input type="checkbox" class="page-vis"' + (pg.visibility === 'public' ? ' checked' : '') + '>' +
      '<span class="slider"></span></span>' +
      '<span class="vis-label">' + (pg.visibility === 'public' ? 'Public' : 'Private') + '</span></label>' +
      '<button class="btn btn-danger page-del"' + (state.pages.length <= 1 ? ' disabled title="The last page cannot be deleted"' : '') + '>Delete</button>' +
      '</div>';
  }).join('');
  $('settings-view').innerHTML =
    '<div class="settings-wrap"><h2>Settings</h2>' +
    '<div class="settings-card"><h3>Navigation pages</h3>' +
    '<div class="desc">Each page is a tab in the top bar. Public pages are visible without signing in; ' +
    'private pages are only visible after signing in. Rename inline; the switch toggles visibility; ' +
    'each page has its own view mode (Category: one category at a time; Waterfall: all categories stacked).</div>' +
    pageRows +
    '<div class="page-add"><input id="new-page-label" type="search" autocomplete="off" autocapitalize="off" spellcheck="false" data-lpignore="true" data-1p-ignore placeholder="New page" maxlength="50">' +
    '<select id="new-page-vis"><option value="public">Public</option><option value="private">Private</option></select>' +
    '<button class="btn btn-primary" id="new-page-btn">Add page</button></div></div>' +
    '<div class="settings-card"><h3>Top bar</h3>' +
    '<div class="page-row"><span class="page-name">Hide topbar right icons</span>' +
    '<label class="vis-toggle"><span class="switch">' +
    '<input type="checkbox" id="hide-right-icons"' + (s.hide_right_icons ? ' checked' : '') + '>' +
    '<span class="slider"></span></span>' +
    '<span class="vis-label">' + (s.hide_right_icons ? 'Hidden' : 'Shown') + '</span></label></div>' +
    '</div>' +
    '<div class="settings-card"><h3>WebDAV backup</h3>' +
    '<div class="desc">Save a full JSON backup (all pages, including private) to a WebDAV folder, ' +
    'e.g. https://dav.example.com/remote.php/dav/files/user/marks/ — the folder is created if missing. ' +
    'Files are named marks-backup-YYYYMMDD-HHMMSS.json and can be restored via Import below. ' +
    'Automatic backup runs on a daily schedule (03:00 Beijing) and uploads when due. ' +
    'The password is stored on the server and never shown again; leave it blank to keep the saved one.</div>' +
    '<div class="field"><label>WebDAV folder URL</label><input id="dav-url" placeholder="https://example.com/dav/marks/" autocomplete="off"></div>' +
    '<div class="field"><label>Username</label><input id="dav-user" autocomplete="off" data-lpignore="true"></div>' +
    '<div class="field"><label>Password</label><input type="password" id="dav-pass" autocomplete="off" data-lpignore="true" placeholder=""></div>' +
    '<div class="field"><label>Automatic backup</label><select id="dav-auto">' +
    '<option value="off">Off</option><option value="daily">Daily</option><option value="weekly">Weekly</option></select></div>' +
    '<div class="desc" id="dav-status">Loading…</div>' +
    '<div class="btn-row"><button class="btn btn-primary" id="dav-save">Save</button>' +
    '<button class="btn" id="dav-backup">Back up now</button>' +
    '<button class="btn btn-danger" id="dav-clear">Clear</button></div></div>' +
    '<div class="settings-card"><h3>Import bookmarks</h3>' +
    '<div class="desc">Accepts a browser bookmark HTML file (Chrome / Edge / Firefox export) or a JSON backup from this site. ' +
    'Browser HTML and old-format JSON import into the current page (' + esc(currentPage() ? currentPage().name : '') + '); ' +
    'a JSON backup with pages restores its pages. Folders become categories; same-name categories merge. ' +
    'You currently have ' + state.pages.length + ' pages, ' + state.categories.length + ' categories and ' + bmTotal + ' bookmarks.</div>' +
    '<div class="btn-row"><button class="btn btn-primary" id="set-import-btn">Choose file to import</button></div></div>' +
    '<div class="settings-card"><h3>Export bookmarks</h3>' +
    '<div class="desc">JSON is a full backup (tags and notes included) that can be re-imported here; browser bookmark HTML imports into Chrome / Edge / Firefox.</div>' +
    '<div class="btn-row"><button class="btn" id="set-export-json">Export JSON</button>' +
    '<button class="btn" id="set-export-html">Export browser bookmark HTML</button></div></div>' +
    '<div class="settings-card"><h3>Change password</h3>' +
    '<div class="desc">Other devices will be signed out; this device stays signed in.</div>' +
    '<div class="field"><label>Current password</label><input type="password" id="pw-old" autocomplete="current-password"></div>' +
    '<div class="field"><label>New password (at least 8 characters)</label><input type="password" id="pw-new" autocomplete="new-password"></div>' +
    '<div class="field"><label>Confirm new password</label><input type="password" id="pw-new2" autocomplete="new-password"></div>' +
    '<div class="btn-row"><button class="btn btn-primary" id="set-pw-btn">Change password</button></div></div>' +
    '</div>';
  var hideToggle = $('hide-right-icons');
  if (hideToggle) hideToggle.addEventListener('change', function() {
    state.settings.hide_right_icons = hideToggle.checked;
    renderChrome();
    var label = hideToggle.closest('.vis-toggle').querySelector('.vis-label');
    if (label) label.textContent = hideToggle.checked ? 'Hidden' : 'Shown';
    api('/api/settings', { method: 'PUT', body: { hide_right_icons: hideToggle.checked } })
      .catch(function(e){ toast(e.message); });
  });
  Array.prototype.forEach.call(document.querySelectorAll('.page-row'), function(row) {
    var pageId = Number(row.dataset.pageId);
    var pg = state.pages.filter(function(x){ return x.id === pageId; })[0];
    var nameInput = row.querySelector('.page-name');
    function saveName() {
      var name = nameInput.value.trim();
      if (!name) { nameInput.value = pg.name; return; }
      if (name === pg.name) return;
      api('/api/pages/' + pageId, { method: 'PUT', body: { name: name } }).then(function() {
        pg.name = name;
        renderTabs();
        toast('Page renamed');
      }).catch(function(e){ toast(e.message); nameInput.value = pg.name; });
    }
    nameInput.addEventListener('blur', saveName);
    nameInput.addEventListener('keydown', function(e) {
      if (e.key === 'Enter') nameInput.blur();
    });
    var vis = row.querySelector('.page-vis');
    vis.addEventListener('change', function() {
      var visibility = vis.checked ? 'public' : 'private';
      api('/api/pages/' + pageId, { method: 'PUT', body: { visibility: visibility } }).then(function() {
        pg.visibility = visibility;
        row.querySelector('.vis-label').textContent = vis.checked ? 'Public' : 'Private';
        renderTabs();
        toast('Page is now ' + visibility);
      }).catch(function(e){ toast(e.message); vis.checked = !vis.checked; });
    });
    var viewSel = row.querySelector('.page-view');
    viewSel.addEventListener('change', function() {
      api('/api/pages/' + pageId, { method: 'PUT', body: { view_mode: viewSel.value } }).then(function() {
        pg.view_mode = viewSel.value;
        if (state.selectedPage === pageId) renderMain(true);
        toast('View mode updated for "' + pg.name + '"');
      }).catch(function(e){ toast(e.message); viewSel.value = pg.view_mode || 'category'; });
    });
    row.querySelector('.page-del').addEventListener('click', function() {
      var catIds = {};
      state.categories.forEach(function(c){ if (c.page_id === pageId) catIds[c.id] = true; });
      var catN = Object.keys(catIds).length;
      var bmN = state.bookmarks.filter(function(b){ return catIds[b.category_id]; }).length;
      confirmDialog('Delete page "' + pg.name + '"? Its ' + catN + ' categories and ' + bmN +
        ' bookmarks will be deleted too.', 'Delete').then(function(ok) {
        if (!ok) return;
        api('/api/pages/' + pageId, { method: 'DELETE' }).then(function() {
          if (state.selectedPage === pageId) state.selectedPage = null;
          toast('Page deleted');
          load();
        }).catch(function(e){ toast(e.message); });
      });
    });
  });
  $('new-page-btn').addEventListener('click', function() {
    var name = $('new-page-label').value.trim();
    if (!name) { $('new-page-label').focus(); return; }
    api('/api/pages', { method: 'POST', body: { name: name, visibility: $('new-page-vis').value } })
      .then(function() { toast('Page added'); load(); })
      .catch(function(e){ toast(e.message); });
  });
  $('new-page-label').addEventListener('keydown', function(e) {
    if (e.key === 'Enter') $('new-page-btn').click();
  });
  function davStatus(cfg) {
    var el = $('dav-status');
    if (!el) return;
    if (!cfg || !cfg.url) { el.textContent = 'Not configured yet.'; return; }
    var parts = [];
    parts.push(cfg.last_backup ? 'Last backup: ' + new Date(cfg.last_backup).toLocaleString() : 'No backup yet.');
    if (cfg.last_result) parts.push(cfg.last_result);
    el.textContent = parts.join(' ');
  }
  api('/api/webdav').then(function(cfg) {
    if (!$('dav-url')) return;
    $('dav-url').value = cfg.url || '';
    $('dav-user').value = cfg.username || '';
    $('dav-pass').placeholder = cfg.has_password ? 'Saved (leave blank to keep)' : '';
    $('dav-auto').value = cfg.auto || 'off';
    davStatus(cfg);
  }).catch(function(e){ var el = $('dav-status'); if (el) el.textContent = e.message; });
  $('dav-save').addEventListener('click', function() {
    api('/api/webdav', { method: 'PUT', body: {
      url: $('dav-url').value.trim(),
      username: $('dav-user').value.trim(),
      password: $('dav-pass').value,
      auto: $('dav-auto').value
    } }).then(function() {
      $('dav-pass').value = '';
      toast('WebDAV settings saved');
      return api('/api/webdav');
    }).then(function(cfg) {
      $('dav-pass').placeholder = cfg.has_password ? 'Saved (leave blank to keep)' : '';
      davStatus(cfg);
    }).catch(function(e){ toast(e.message); });
  });
  $('dav-backup').addEventListener('click', function() {
    var btn = $('dav-backup');
    btn.disabled = true; btn.textContent = 'Backing up…';
    // save first so "Back up now" uses what is on screen
    api('/api/webdav', { method: 'PUT', body: {
      url: $('dav-url').value.trim(),
      username: $('dav-user').value.trim(),
      password: $('dav-pass').value,
      auto: $('dav-auto').value
    } }).then(function() {
      $('dav-pass').value = '';
      return api('/api/webdav/backup', { method: 'POST', body: {} });
    }).then(function(r) {
      toast('Backup saved: ' + r.file);
      return api('/api/webdav');
    }).then(davStatus).catch(function(e) {
      toast(e.message);
      api('/api/webdav').then(davStatus).catch(function(){});
    }).then(function() {
      btn.disabled = false; btn.textContent = 'Back up now';
    });
  });
  $('dav-clear').addEventListener('click', function() {
    confirmDialog('Clear WebDAV settings, including the saved password?', 'Clear').then(function(ok) {
      if (!ok) return;
      api('/api/webdav', { method: 'DELETE' }).then(function() {
      $('dav-url').value = ''; $('dav-user').value = ''; $('dav-pass').value = '';
      $('dav-pass').placeholder = ''; $('dav-auto').value = 'off';
      davStatus(null);
        toast('WebDAV settings cleared');
      }).catch(function(e){ toast(e.message); });
    });
  });
  $('set-import-btn').addEventListener('click', function(){ $('import-file').click(); });
  $('set-export-json').addEventListener('click', function(){ downloadExport('json'); });
  $('set-export-html').addEventListener('click', function(){ downloadExport('html'); });
  $('set-pw-btn').addEventListener('click', function() {
    var oldPw = $('pw-old').value, newPw = $('pw-new').value, newPw2 = $('pw-new2').value;
    if (!oldPw) { toast('Enter your current password'); return; }
    if (newPw.length < 8) { toast('New password must be at least 8 characters'); return; }
    if (newPw !== newPw2) { toast('New passwords do not match'); return; }
    api('/api/change-password', { method: 'POST', body: { old_password: oldPw, new_password: newPw } })
      .then(function() {
        $('pw-old').value = ''; $('pw-new').value = ''; $('pw-new2').value = '';
        toast('Password changed; other devices signed out');
      }).catch(function(e){ toast(e.message); });
  });
}

/* ---------- import / export ---------- */
function downloadExport(format) {
  fetch('/api/export?format=' + format).then(function(res) {
    if (!res.ok) throw new Error('Export failed');
    return res.blob();
  }).then(function(blob) {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'marks-' + new Date().toISOString().slice(0, 10) + '.' + (format === 'html' ? 'html' : 'json');
    a.click();
    setTimeout(function(){ URL.revokeObjectURL(a.href); }, 2000);
  }).catch(function(e){ toast(e.message); });
}
function parseBookmarkHtml(text) {
  var doc = new DOMParser().parseFromString(text, 'text/html');
  var groups = [];
  var byName = {};
  function groupFor(name) {
    if (!byName[name]) { byName[name] = { name: name, bookmarks: [] }; groups.push(byName[name]); }
    return byName[name];
  }
  function walk(dl, currentName) {
    if (!dl) return;
    var children = dl.children;
    for (var i = 0; i < children.length; i++) {
      var dt = children[i];
      if (dt.tagName !== 'DT') continue;
      var h3 = null, a = null, sub = null;
      for (var j = 0; j < dt.children.length; j++) {
        var c = dt.children[j];
        if (c.tagName === 'H3') h3 = c;
        else if (c.tagName === 'A') a = c;
        else if (c.tagName === 'DL') sub = c;
      }
      if (h3) {
        var name = h3.textContent.trim() || 'Uncategorized';
        groupFor(name);
        walk(sub, name);
      } else if (a && a.getAttribute('href')) {
        var dd = dt.nextElementSibling;
        var desc = dd && dd.tagName === 'DD' ? dd.textContent.trim() : '';
        groupFor(currentName || 'Uncategorized').bookmarks.push({
          title: a.textContent.trim() || a.getAttribute('href'),
          url: a.getAttribute('href'),
          description: desc,
          tags: []
        });
      }
    }
  }
  walk(doc.querySelector('dl'), null);
  return groups.filter(function(g){ return g.bookmarks.length; });
}
function handleImportFile(file) {
  file.text().then(function(text) {
    var payload = null;
    var summary = '';
    if (/\.json$/i.test(file.name)) {
      var data = JSON.parse(text);
      if (data && Array.isArray(data.pages)) {
        var catN = 0, bmN = 0;
        data.pages.forEach(function(pg) {
          (pg.categories || []).forEach(function(c) {
            catN++;
            bmN += (c.bookmarks || []).length;
          });
        });
        if (!bmN) { toast('No bookmarks found in this file'); return; }
        payload = { pages: data.pages };
        summary = 'Import ' + data.pages.length + ' pages, ' + catN + ' categories and ' + bmN +
          ' bookmarks? Same-name pages and categories will be merged.';
      } else {
        var groups = (data && data.categories) || data;
        if (!Array.isArray(groups)) throw new Error('Unrecognized JSON format');
        var bmTotal = groups.reduce(function(n, g){ return n + (g.bookmarks ? g.bookmarks.length : 0); }, 0);
        if (!bmTotal) { toast('No bookmarks found in this file'); return; }
        payload = { categories: groups, page_id: state.selectedPage };
        summary = 'Import ' + groups.length + ' categories and ' + bmTotal + ' bookmarks into page "' +
          (currentPage() ? currentPage().name : '') + '"? Same-name categories will be merged.';
      }
    } else {
      var htmlGroups = parseBookmarkHtml(text);
      var htmlTotal = htmlGroups.reduce(function(n, g){ return n + (g.bookmarks ? g.bookmarks.length : 0); }, 0);
      if (!htmlTotal) { toast('No bookmarks found in this file'); return; }
      payload = { categories: htmlGroups, page_id: state.selectedPage };
      summary = 'Import ' + htmlGroups.length + ' categories and ' + htmlTotal + ' bookmarks into page "' +
        (currentPage() ? currentPage().name : '') + '"? Same-name categories will be merged.';
    }
    return confirmDialog(summary, 'Import').then(function(ok) {
      if (!ok) return;
      return api('/api/import', { method: 'POST', body: payload }).then(function(r) {
        toast('Imported: ' + (r.pages_added ? r.pages_added + ' new pages, ' : '') +
          r.categories_added + ' new categories, ' + r.bookmarks_added + ' bookmarks');
        load();
      });
    });
  }).catch(function(e){ toast('Import failed: ' + e.message); });
}

/* ---------- wiring ---------- */
function loginModal() {
  var setup = !!state.needsSetup;
  openModal(
    '<h3>' + (setup ? 'Set password' : 'Sign in') + '</h3>' +
    (setup ? '<div class="desc">First run: choose the password for editing this site (at least 8 characters).</div>' : '') +
    '<div class="field"><label>Password</label>' +
    '<input type="password" id="login-password" placeholder="Password" autocomplete="current-password"></div>' +
    '<div class="login-err" id="login-err"></div>' +
    '<div class="modal-foot"><button class="btn" id="m-cancel">Cancel</button>' +
    '<button class="btn btn-primary" id="login-btn">' + (setup ? 'Set password' : 'Sign in') + '</button></div>'
  );
  function submit() {
    var btn = $('login-btn');
    btn.disabled = true;
    $('login-err').textContent = '';
    fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: $('login-password').value })
    }).then(function(res) {
      return res.json().catch(function(){ return {}; }).then(function(data) {
        if (!res.ok) throw new Error(data.error || 'Sign-in failed');
        closeModal();
        return load();
      });
    }).catch(function(err) {
      $('login-err').textContent = err.message;
      btn.disabled = false;
    });
  }
  $('m-cancel').onclick = closeModal;
  $('login-btn').onclick = submit;
  $('login-password').addEventListener('keydown', function(e) {
    if (e.key === 'Enter') submit();
  });
}
function load() {
  return fetch('/api/bootstrap').then(function(res) {
    if (!res.ok) throw new Error('Request failed (' + res.status + ')');
    return res.json();
  }).then(function(data) {
    state.authenticated = !!data.authenticated;
    state.needsSetup = !!data.needs_setup;
    state.pages = data.pages || [];
    state.categories = data.categories;
    state.bookmarks = data.bookmarks;
    state.settings = data.settings;
    if (!state.authenticated) {
      var localTheme = null;
      try { localTheme = localStorage.getItem('marks_theme'); } catch (e) {}
      if (localTheme === 'dark' || localTheme === 'light') state.settings.theme = localTheme;
    }
    if (!state.pages.some(function(pg){ return pg.id === state.selectedPage; })) {
      state.selectedPage = state.pages.length ? state.pages[0].id : null;
    }
    var cats = pageCategories();
    if (!cats.some(function(c){ return c.id === state.selectedCat; })) {
      state.selectedCat = cats.length ? cats[0].id : null;
    }
    if (state.view === 'settings' && !state.authenticated) state.view = 'nav';
    $('nav-view').classList.toggle('hidden', state.view !== 'nav');
    $('settings-view').classList.toggle('hidden', state.view !== 'settings');
    if (state.view !== 'settings') $('settings-view').innerHTML = '';
    renderAll(true);
    if (state.view === 'settings') renderSettings();
  }).catch(function(e){ toast(e.message); });
}
$('auth-btn').addEventListener('click', function() {
  if (!state.authenticated) { loginModal(); return; }
  api('/api/logout', { method: 'POST', body: {} }).then(function() {
    state.authenticated = false;
    state.view = 'nav';
    return load();
  }).catch(function() { load(); });
});
$('theme-btn').addEventListener('click', function() {
  state.settings.theme = state.settings.theme === 'dark' ? 'light' : 'dark';
  applyTheme();
  if (state.authenticated) {
    api('/api/settings', { method: 'PUT', body: { theme: state.settings.theme } })
      .catch(function(e){ toast(e.message); });
  }
});
$('site-search-btn').addEventListener('click', searchModal);
$('settings-btn').addEventListener('click', function(){ showView(state.view === 'settings' ? 'nav' : 'settings'); });
$('dot-settings').addEventListener('click', function(){
  if (!state.authenticated) { loginModal(); return; }
  showView(state.view === 'settings' ? 'nav' : 'settings');
});
$('dot-theme').addEventListener('click', function(){ $('theme-btn').click(); });
$('dot-search').addEventListener('click', searchModal);
$('import-file').addEventListener('change', function() {
  if (this.files[0]) handleImportFile(this.files[0]);
  this.value = '';
});
load();
</script>
</body>
</html>`;
