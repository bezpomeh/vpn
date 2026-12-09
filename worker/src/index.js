/**
 * Без помех | VPN — subscription gateway.
 *
 * Задачи:
 *   /sub                  — подписка только для VPN-клиентов (фильтр User-Agent)
 *   /stats                — статистика использования (по ключу)
 *   /stats/summary        — публичные агрегаты (без ключа)
 *   /stats/badge.svg      — SVG-бейдж для README
 *   /box/*                — служебный API (по ключу BOX_KEY)
 *   /ci/*                 — API GitHub Actions (по ключу CI_KEY)
 *
 * Конфиги в публичном репозитории не лежат: они хранятся в KV.
 */

const CLIENT_PATTERNS = [
  [/happ/i, "Happ"],
  [/incy/i, "Incy"],
  [/v2rayng/i, "v2rayNG"],
  [/v2raytun/i, "v2rayTun"],
  [/streisand/i, "Streisand"],
  [/shadowrocket/i, "Shadowrocket"],
  [/clash|mihomo/i, "Clash"],
  [/sing-box|sfa|sfi|sfm|sfw/i, "sing-box"],
  [/nekobox|nekoray/i, "NekoBox"],
  [/hiddify/i, "Hiddify"],
  [/karing/i, "Karing"],
  [/v2box/i, "V2Box"],
  [/foxray/i, "Foxray"],
  [/matsuri/i, "Matsuri"],
  [/husi/i, "Husi"],
  [/loon/i, "Loon"],
  [/quantumult/i, "Quantumult"],
  [/surge/i, "Surge"],
  [/stash/i, "Stash"],
  [/wireguard/i, "WireGuard"],
  [/shadowsocks/i, "Shadowsocks"],
  [/trojan/i, "Trojan"],
];

const BROWSER_RE =
  /mozilla|chrome|crios|safari|firefox|edg\/|edg |opr\/|opera|yandex|vivaldi|samsungbrowser|ucbrowser|msie|trident/i;

const SUB_HEADERS = {
  "content-type": "text/plain; charset=utf-8",
  "profile-title": "Без помех | VPN",
  "profile-update-interval": "2",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

function detectClient(ua) {
  if (!ua) return null;
  if (BROWSER_RE.test(ua)) return null;
  for (const [re, name] of CLIENT_PATTERNS) {
    if (re.test(ua)) return name;
  }
  return null;
}

function mskDay(ts = Date.now()) {
  return new Date(ts + 3 * 3600 * 1000).toISOString().slice(0, 10);
}

async function sha256hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)]
    .slice(0, 16)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// Группируем IP до подсети: смена адреса внутри сети (мобильный оператор,
// IPv6 privacy) не должна считаться новым устройством. Точный IP не храним.
function normalizeIp(ip) {
  if (!ip) return "";
  let s = ip.trim();
  const mapped = s.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) s = mapped[1];
  if (s.includes(".")) {
    const p = s.split(".");
    if (p.length === 4) return `${p[0]}.${p[1]}.${p[2]}.0/24`;
    return s;
  }
  if (s.includes(":")) {
    const [head, tail] = s.split("::");
    let groups = head ? head.split(":") : [];
    if (tail !== undefined) {
      const tg = tail ? tail.split(":") : [];
      const missing = Math.max(0, 8 - groups.length - tg.length);
      groups = groups.concat(Array(missing).fill("0"), tg);
    }
    return `${groups.slice(0, 4).map((g) => g || "0").join(":")}::/64`;
  }
  return s;
}

function keyOk(given, expected) {
  if (!given || !expected || given.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < given.length; i++) {
    diff |= given.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  return diff === 0;
}

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extra },
  });
}

function landing() {
  const html = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Без помех | VPN</title>
<style>
 body{font:16px/1.5 system-ui,sans-serif;max-width:640px;margin:12vh auto;padding:0 20px;color:#1d1d1f;background:#fafafa}
 h1{font-size:1.6rem;margin:0 0 .4rem} p{color:#555}
 .card{background:#fff;border:1px solid #e5e5e7;border-radius:14px;padding:22px 24px;box-shadow:0 1px 3px rgba(0,0,0,.04)}
 a{color:#0a66c2}
</style></head><body><div class="card">
<h1>Без помех | VPN</h1>
<p>Это адрес подписки. Он работает только в VPN-клиентах: <b>Happ</b>, <b>Incy</b>,
<b>v2rayNG</b>, <b>Streisand</b>, <b>Shadowrocket</b>, <b>sing-box</b>, <b>Clash</b> и подобных.</p>
<p>Откройте ссылку в приложении — раздел «Подписки» → «Добавить по ссылке».</p>
<p><a href="https://t.me/bez_pomeh_pro">Telegram</a></p>
</div></body></html>`;
  return new Response(html, {
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

function notFound() {
  const html = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>404</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:560px;margin:14vh auto;padding:0 20px;color:#333}</style>
</head><body><h1>404</h1>
<p>Здесь ничего нет. Подписка открывается только в VPN-клиентах
(Happ, Incy, v2rayNG, Streisand, Shadowrocket, sing-box, Clash).</p></body></html>`;
  return new Response(html, {
    status: 404,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

async function recordHit(request, env, client) {
  try {
    const ip = request.headers.get("cf-connecting-ip") || "";
    // client — семейство клиента (Happ/Incy/...), а не полный UA: обновление
    // версии приложения не должно добавлять «новое устройство».
    const device = await sha256hex(
      `${client}|${normalizeIp(ip)}|${env.DEVICE_SALT}`
    );
    const ts = Date.now();
    await env.DB.prepare(
      "INSERT INTO hits (ts, day, device, client, country) VALUES (?, ?, ?, ?, ?)"
    )
      .bind(ts, mskDay(ts), device, client, request.cf?.country || "")
      .run();
  } catch (err) {
    console.log("recordHit failed", err?.message || err);
  }
}

async function recordMiss(request, env, ua) {
  if (!ua || BROWSER_RE.test(ua)) return;
  try {
    await env.DB.prepare("INSERT INTO misses (ts, ua, country) VALUES (?, ?, ?)")
      .bind(Date.now(), ua.slice(0, 160), request.cf?.country || "")
      .run();
  } catch (err) {
    console.log("recordMiss failed", err?.message || err);
  }
}

async function serveSub(request, env, ctx) {
  const ua = request.headers.get("user-agent") || "";
  const client = detectClient(ua);

  if (!client) {
    ctx.waitUntil(recordMiss(request, env, ua));
    return notFound();
  }

  const body = await env.SUB.get("sub");
  if (!body) {
    return new Response("Подписка ещё не опубликована", {
      status: 503,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
    });
  }

  if (request.method !== "HEAD") {
    ctx.waitUntil(recordHit(request, env, client));
  }
  return new Response(request.method === "HEAD" ? null : body, {
    headers: { ...SUB_HEADERS, "x-sub-client": client },
  });
}

async function kvText(env, key) {
  const value = await env.SUB.get(key);
  if (value === null) {
    return new Response(`key ${key} is empty`, {
      status: 404,
      headers: { "content-type": "text/plain; charset=utf-8" },
    });
  }
  return new Response(value, {
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
  });
}

async function kvPut(request, env, key) {
  const body = await request.text();
  if (!body) return json({ ok: false, error: "empty body" }, 400);
  await env.SUB.put(key, body);
  return json({ ok: true, key, bytes: body.length });
}

async function boxApi(request, env, url) {
  if (!keyOk(url.searchParams.get("key"), env.BOX_KEY)) return notFound();
  const action = url.pathname.replace(/^\/box\//, "").replace(/\/+$/, "");

  if (request.method === "GET" || request.method === "HEAD") {
    if (["candidates", "sub", "probe_cache", "ru_cache", "probe_pulse", "status"].includes(action)) {
      return kvText(env, action);
    }
  }
  if (request.method === "POST" || request.method === "PUT") {
    if (["probe_cache", "ru_cache", "probe_pulse", "status"].includes(action)) {
      return kvPut(request, env, action);
    }
  }
  return json({ ok: false, error: "unknown action" }, 404);
}

async function ciApi(request, env, url) {
  if (!keyOk(url.searchParams.get("key"), env.CI_KEY)) return notFound();
  const action = url.pathname.replace(/^\/ci\//, "").replace(/\/+$/, "");

  if (request.method === "GET" || request.method === "HEAD") {
    if (action === "summary") {
      return json(await collectStats(env), 200, { "cache-control": "no-store" });
    }
  }
  if (request.method === "PUT" || request.method === "POST") {
    if (action === "hit") {
      return ciHit(request, env);
    }
    if (["sub", "candidates", "ru_cache", "status"].includes(action)) {
      return kvPut(request, env, action);
    }
  }
  return json({ ok: false, error: "unknown action" }, 404);
}

// Запись «устройства» из внешнего шлюза (Vercel): там считается хеш,
// здесь только сохраняем в D1. Ключ CI_KEY уже есть у шлюза.
async function ciHit(request, env) {
  let data;
  try {
    data = await request.json();
  } catch {
    return json({ ok: false, error: "bad json" }, 400);
  }
  const device = typeof data?.device === "string" ? data.device : "";
  const client = typeof data?.client === "string" ? data.client.slice(0, 40) : "";
  const country = typeof data?.country === "string" ? data.country.slice(0, 2) : "";
  if (!/^[0-9a-f]{16,64}$/.test(device) || !client) {
    return json({ ok: false, error: "bad device/client" }, 400);
  }
  const ts = Date.now();
  await env.DB.prepare(
    "INSERT INTO hits (ts, day, device, client, country) VALUES (?, ?, ?, ?, ?)"
  )
    .bind(ts, mskDay(ts), device, client, country)
    .run();
  return json({ ok: true }, 200, { "cache-control": "no-store" });
}

async function collectStats(env) {
  const today = mskDay();
  const since7 = mskDay(Date.now() - 7 * 86400e3);
  const since14 = mskDay(Date.now() - 14 * 86400e3);
  const since30 = mskDay(Date.now() - 30 * 86400e3);
  const since7ms = Date.now() - 7 * 86400e3;

  const [todayRow, weekRow, monthRow, totalRow, clients, countries, days, misses] =
    await env.DB.batch([
      env.DB.prepare("SELECT COUNT(DISTINCT device) AS u, COUNT(*) AS r FROM hits WHERE day = ?").bind(today),
      env.DB.prepare("SELECT COUNT(DISTINCT device) AS u FROM hits WHERE day >= ?").bind(since7),
      env.DB.prepare("SELECT COUNT(DISTINCT device) AS u FROM hits WHERE day >= ?").bind(since30),
      env.DB.prepare("SELECT COUNT(DISTINCT device) AS u FROM hits").bind(),
      env.DB.prepare(
        "SELECT client, COUNT(DISTINCT device) AS u, COUNT(*) AS r FROM hits WHERE day >= ? GROUP BY client ORDER BY u DESC"
      ).bind(since30),
      env.DB.prepare(
        "SELECT country, COUNT(DISTINCT device) AS u FROM hits WHERE day >= ? AND country != '' GROUP BY country ORDER BY u DESC LIMIT 15"
      ).bind(since30),
      env.DB.prepare(
        "SELECT day, COUNT(DISTINCT device) AS u, COUNT(*) AS r FROM hits WHERE day >= ? GROUP BY day ORDER BY day DESC"
      ).bind(since14),
      env.DB.prepare(
        "SELECT ua, COUNT(*) AS n FROM misses WHERE ts >= ? GROUP BY ua ORDER BY n DESC LIMIT 15"
      ).bind(since7ms),
    ]);

  return {
    updated_at: new Date().toISOString(),
    today,
    devices_today: todayRow.results?.[0]?.u ?? 0,
    requests_today: todayRow.results?.[0]?.r ?? 0,
    devices_7d: weekRow.results?.[0]?.u ?? 0,
    devices_30d: monthRow.results?.[0]?.u ?? 0,
    devices_total: totalRow.results?.[0]?.u ?? 0,
    by_client: clients.results ?? [],
    by_country: countries.results ?? [],
    by_day: days.results ?? [],
    unknown_clients: misses.results ?? [],
  };
}

async function serveStats(request, env) {
  const url = new URL(request.url);
  if (!keyOk(url.searchParams.get("key"), env.STATS_KEY)) return notFound();

  const s = await collectStats(env);
  if (url.searchParams.get("format") === "json") {
    return json(s, 200, { "cache-control": "no-store" });
  }

  const clientRows = s.by_client
    .map((r) => `<tr><td>${esc(r.client)}</td><td>${r.u}</td><td>${r.r}</td></tr>`)
    .join("");
  const countryRows = s.by_country
    .map((r) => `<tr><td>${esc(r.country)}</td><td>${r.u}</td></tr>`)
    .join("");
  const dayRows = s.by_day
    .map((r) => `<tr><td>${esc(r.day)}</td><td>${r.u}</td><td>${r.r}</td></tr>`)
    .join("");
  const missRows = s.unknown_clients
    .map((r) => `<tr><td><code>${esc(r.ua)}</code></td><td>${r.n}</td></tr>`)
    .join("");

  const html = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Статистика — Без помех | VPN</title>
<style>
 body{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:40px auto;padding:0 20px;color:#1d1d1f;background:#fafafa}
 h1{font-size:1.5rem;margin:0 0 4px} .muted{color:#777;font-size:.9rem}
 .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:24px 0}
 .card{background:#fff;border:1px solid #e5e5e7;border-radius:12px;padding:14px 16px}
 .card b{display:block;font-size:1.7rem;line-height:1.2}
 table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e5e7;border-radius:12px;overflow:hidden;margin:8px 0 28px}
 th,td{padding:8px 12px;text-align:left;border-bottom:1px solid #f0f0f2;font-size:.92rem}
 th{background:#f7f7f8;font-weight:600} tr:last-child td{border-bottom:0}
 h2{font-size:1.05rem;margin:26px 0 6px}
 code{font-size:.85rem;word-break:break-all}
</style></head><body>
<h1>Без помех | VPN — статистика</h1>
<div class="muted">Обновлено: ${esc(s.updated_at)} · день МСК: ${esc(s.today)}</div>
<div class="cards">
 <div class="card"><b>${s.devices_today}</b>устройств сегодня</div>
 <div class="card"><b>${s.requests_today}</b>запросов сегодня</div>
 <div class="card"><b>${s.devices_7d}</b>за 7 дней</div>
 <div class="card"><b>${s.devices_30d}</b>за 30 дней</div>
 <div class="card"><b>${s.devices_total}</b>всего устройств</div>
</div>
<div class="muted">Устройства считаются приблизительно: одинаковый клиент в одной подсети — одно устройство. Точные IP не хранятся.</div>
<h2>По клиентам (30 дней)</h2>
<table><tr><th>Клиент</th><th>Устройств</th><th>Запросов</th></tr>${clientRows || "<tr><td colspan=3>пока пусто</td></tr>"}</table>
<h2>По странам (30 дней)</h2>
<table><tr><th>Страна</th><th>Устройств</th></tr>${countryRows || "<tr><td colspan=2>пока пусто</td></tr>"}</table>
<h2>По дням (14 дней)</h2>
<table><tr><th>День</th><th>Устройств</th><th>Запросов</th></tr>${dayRows || "<tr><td colspan=3>пока пусто</td></tr>"}</table>
<h2>Заблокированные клиенты (7 дней)</h2>
<div class="muted">Кто стучался, но не прошёл фильтр. Если здесь есть реальный клиент — добавим его в список.</div>
<table><tr><th>User-Agent</th><th>Запросов</th></tr>${missRows || "<tr><td colspan=2>пока пусто</td></tr>"}</table>
</body></html>`;

  return new Response(html, {
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

async function serveSummary(env) {
  const today = mskDay();
  const since7 = mskDay(Date.now() - 7 * 86400e3);
  const [todayRow, weekRow, totalRow] = await env.DB.batch([
    env.DB.prepare("SELECT COUNT(DISTINCT device) AS u, COUNT(*) AS r FROM hits WHERE day = ?").bind(today),
    env.DB.prepare("SELECT COUNT(DISTINCT device) AS u FROM hits WHERE day >= ?").bind(since7),
    env.DB.prepare("SELECT COUNT(DISTINCT device) AS u FROM hits").bind(),
  ]);
  return json(
    {
      devices_today: todayRow.results?.[0]?.u ?? 0,
      requests_today: todayRow.results?.[0]?.r ?? 0,
      devices_7d: weekRow.results?.[0]?.u ?? 0,
      devices_total: totalRow.results?.[0]?.u ?? 0,
    },
    200,
    { "cache-control": "public, max-age=60" }
  );
}

async function serveBadge(env) {
  const today = mskDay();
  const row = await env.DB.prepare("SELECT COUNT(DISTINCT device) AS u FROM hits WHERE day = ?")
    .bind(today)
    .first();
  const n = row?.u ?? 0;
  const label = "пользуются сегодня";
  const value = String(n);
  const labelW = 150;
  const valueW = 46;
  const width = labelW + valueW;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="20" role="img" aria-label="${label}: ${value}">
<rect width="${width}" height="20" fill="#555"/>
<rect x="${labelW}" width="${valueW}" height="20" fill="#2ea44f"/>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="${labelW / 2}" y="14">${esc(label)}</text>
<text x="${labelW + valueW / 2}" y="14">${esc(value)}</text>
</g></svg>`;
  return new Response(svg, {
    headers: {
      "content-type": "image/svg+xml; charset=utf-8",
      "cache-control": "public, max-age=120",
    },
  });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    try {
      if (path === "/") return landing();
      if (path === "/sub" || path === "/sub.txt" || path === "/all") {
        return await serveSub(request, env, ctx);
      }
      if (path === "/stats") return await serveStats(request, env);
      if (path === "/stats/summary") return await serveSummary(env);
      if (path === "/stats/badge.svg") return await serveBadge(env);
      if (path.startsWith("/box/")) return await boxApi(request, env, url);
      if (path.startsWith("/ci/")) return await ciApi(request, env, url);
      return notFound();
    } catch (err) {
      console.log("worker error", err?.stack || err);
      return json({ ok: false, error: "internal error" }, 500);
    }
  },
};
