/**
 * Без помех | VPN — шлюз подписки на Vercel Edge.
 *
 * Зачем: Cloudflare workers.dev у российских операторов режется, а Vercel
 * открывается. Шлюз отдаёт ту же подписку и пишет статистику в уже
 * существующую базу Cloudflare D1 через воркер (/ci/hit, /ci/summary).
 *
 *   /sub              — подписка только VPN-клиентам (фильтр User-Agent)
 *   /stats            — статистика (по ключу STATS_KEY)
 *   /stats/summary    — публичные агрегаты (JSON)
 *   /stats/badge.svg  — SVG-бейдж для README
 *   /health           — проверка живости
 */

const GIST_URL =
  "https://gist.githubusercontent.com/bezpomeh/e67835449cafec219277cce90fce2943/raw/sub.txt";

const SUB_URL = process.env.SUB_URL || GIST_URL;
const WORKER_URL = (process.env.WORKER_URL || "https://vpn-sub.bezpomeh.workers.dev").replace(/\/+$/, "");
const CI_KEY = process.env.CI_KEY || "";
const STATS_KEY = process.env.STATS_KEY || "";
const DEVICE_SALT = process.env.DEVICE_SALT || "bezpomeh-vpn-gateway";

const CLIENT_PATTERNS: Array<[RegExp, string]> = [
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

const SUB_HEADERS: Record<string, string> = {
  "content-type": "text/plain; charset=utf-8",
  "profile-update-interval": "2",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

let cached = { at: 0, body: "" };

function detectClient(ua: string): string | null {
  if (!ua) return null;
  if (BROWSER_RE.test(ua)) return null;
  for (const [re, name] of CLIENT_PATTERNS) {
    if (re.test(ua)) return name;
  }
  return null;
}

function normalizeIp(ip: string): string {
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

async function sha256hex(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)]
    .slice(0, 16)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function esc(value: unknown): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function notFound(): Response {
  return new Response("Not found", { status: 404 });
}

// Человек открыл ссылку в браузере — показываем инструкцию, но не конфиги.
function browserPage(): Response {
  const html = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Без помех | VPN</title>
<style>
 body{font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:620px;margin:12vh auto;padding:0 20px;color:#1d1d1f;background:#fafafa}
 .card{background:#fff;border:1px solid #e5e5e7;border-radius:14px;padding:24px 26px;box-shadow:0 1px 3px rgba(0,0,0,.04)}
 h1{font-size:1.55rem;margin:0 0 .5rem} p{color:#555;margin:.7rem 0}
 code{background:#f2f2f4;padding:3px 7px;border-radius:6px;word-break:break-all}
 .muted{font-size:.9rem;color:#777}
 a{color:#0a66c2}
</style></head><body>
<div class="card">
<h1>Без помех | VPN</h1>
<p>Это адрес подписки. Он работает только в VPN-клиентах: <b>Happ</b>, <b>Incy</b>,
<b>v2rayNG</b>, <b>Streisand</b>, <b>Shadowrocket</b>, <b>sing-box</b>, <b>Clash</b>
и подобных.</p>
<p>Скопируйте ссылку и добавьте её в приложении — раздел «Подписки» →
«Добавить по ссылке»:</p>
<p><code>https://bezpomeh-vpn.vercel.app/sub</code></p>
<p class="muted">Если эта ссылка не открывается, попробуйте резервную:<br>
<code>https://vpn-sub.bezpomeh.workers.dev/sub</code></p>
<p><a href="https://t.me/bez_pomeh_proxy">Telegram</a></p>
</div></body></html>`;
  return new Response(html, {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

async function getSub(): Promise<string> {
  const now = Date.now();
  if (cached.body && now - cached.at < 5 * 60_000) return cached.body;
  const resp = await fetch(SUB_URL, {
    headers: { "user-agent": "bezpomeh-vercel-gateway" },
  });
  if (!resp.ok) {
    if (cached.body) return cached.body;
    throw new Error(`upstream ${resp.status}`);
  }
  const body = await resp.text();
  if (body.length > 100) cached = { at: now, body };
  return body;
}

async function record(client: string, req: Request): Promise<void> {
  const forwarded = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim();
  const ip = forwarded || req.headers.get("x-real-ip") || "";
  const device = await sha256hex(`${client}|${normalizeIp(ip)}|${DEVICE_SALT}`);
  const country = req.headers.get("x-vercel-ip-country") ?? "";
  const resp = await fetch(
    `${WORKER_URL}/ci/hit?key=${encodeURIComponent(CI_KEY)}`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device, client, country }),
      signal: AbortSignal.timeout(2500),
    },
  );
  if (!resp.ok) throw new Error(`hit ${resp.status}`);
}

async function fetchSummary(): Promise<Record<string, unknown>> {
  const resp = await fetch(
    `${WORKER_URL}/ci/summary?key=${encodeURIComponent(CI_KEY)}`,
    {
      headers: { "user-agent": "bezpomeh-vercel-gateway" },
      signal: AbortSignal.timeout(5000),
    },
  );
  if (!resp.ok) throw new Error(`summary ${resp.status}`);
  return (await resp.json()) as Record<string, unknown>;
}

export async function serveSub(req: Request): Promise<Response> {
  const ua = req.headers.get("user-agent") ?? "";
  const client = detectClient(ua);
  if (!client) {
    return BROWSER_RE.test(ua) ? browserPage() : notFound();
  }

  let body: string;
  try {
    body = await getSub();
  } catch {
    return new Response("Bad gateway", { status: 502 });
  }

  try {
    await record(client, req);
  } catch {
    // статистика не должна ломать выдачу подписки
  }

  return new Response(body, { headers: SUB_HEADERS });
}

export async function serveSummary(): Promise<Response> {
  try {
    return json(await fetchSummary());
  } catch {
    return json({ ok: false, error: "stats unavailable" }, 502);
  }
}

export async function serveBadge(): Promise<Response> {
  let n = 0;
  try {
    const s = await fetchSummary();
    n = Number(s.devices_today ?? 0);
  } catch {
    // покажем 0, если база временно недоступна
  }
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

export async function serveStats(req: Request): Promise<Response> {
  const url = new URL(req.url);
  if (STATS_KEY && url.searchParams.get("key") !== STATS_KEY) {
    return new Response("Forbidden", { status: 403 });
  }

  let s: Record<string, unknown>;
  try {
    s = await fetchSummary();
  } catch {
    return new Response("Статистика временно недоступна", { status: 503 });
  }

  const byClient = (s.by_client as Array<{ client: string; u: number; r: number }>) ?? [];
  const byCountry = (s.by_country as Array<{ country: string; u: number }>) ?? [];
  const byDay = (s.by_day as Array<{ day: string; u: number; r: number }>) ?? [];
  const misses = (s.unknown_clients as Array<{ ua: string; n: number }>) ?? [];

  const clientRows = byClient
    .map((r) => `<tr><td>${esc(r.client)}</td><td>${r.u}</td><td>${r.r}</td></tr>`)
    .join("");
  const countryRows = byCountry
    .map((r) => `<tr><td>${esc(r.country)}</td><td>${r.u}</td></tr>`)
    .join("");
  const dayRows = byDay
    .map((r) => `<tr><td>${esc(r.day)}</td><td>${r.u}</td><td>${r.r}</td></tr>`)
    .join("");
  const missRows = misses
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

export function serveHealth(): Response {
  return json({ ok: true, service: "bezpomeh-vpn-vercel", at: new Date().toISOString() });
}
