/**
 * Без помех | VPN — шлюз подписки для Deno Deploy.
 *
 * Зачем: Cloudflare workers.dev у российских операторов режется, а
 * Deno Deploy открывается. Шлюз отдаёт ту же подписку, что и Cloudflare,
 * но с быстрого для РФ хоста.
 *
 *   /sub              — подписка только VPN-клиентам (фильтр User-Agent)
 *   /stats            — статистика (по ключу STATS_KEY)
 *   /stats/summary    — публичные агрегаты (JSON)
 *   /stats/badge.svg  — SVG-бейдж для README
 *   /health           — проверка живости
 *
 * Сама подписка лежит в секретном gist: его обновляет GitHub Actions
 * каждые 2 часа. Здесь только кэш на 5 минут и статистика в Deno KV.
 */

const SUB_URL =
  Deno.env.get("SUB_URL") ??
  "https://gist.githubusercontent.com/bezpomeh/e67835449cafec219277cce90fce2943/raw/sub.txt";
const STATS_KEY = Deno.env.get("STATS_KEY") ?? "";
const DEVICE_SALT = Deno.env.get("DEVICE_SALT") ?? "bezpomeh-vpn-gateway";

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

const SUB_HEADERS = {
  "content-type": "text/plain; charset=utf-8",
  "profile-update-interval": "2",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

const kv = await Deno.openKv();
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

function mskDay(ts = Date.now()): string {
  return new Date(ts + 3 * 3600_000).toISOString().slice(0, 10);
}

function esc(s: unknown): string {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function u64(v: unknown): number {
  if (v == null) return 0;
  if (typeof v === "bigint") return Number(v);
  if (typeof v === "object" && v !== null && "value" in v) {
    return Number((v as { value: bigint }).value);
  }
  return Number(v);
}

async function record(client: string, req: Request): Promise<void> {
  const forwarded = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim();
  const ip = forwarded || req.headers.get("x-real-ip") || "";
  const device = await sha256hex(
    `${client}|${normalizeIp(ip)}|${DEVICE_SALT}`,
  );
  const ts = Date.now();
  const day = mskDay(ts);
  await kv.atomic()
    .sum(["req", day], 1n)
    .sum(["req", "all"], 1n)
    .set(["dev", device], { last: ts, client })
    .commit();
}

async function getSub(): Promise<string> {
  const now = Date.now();
  if (cached.body && now - cached.at < 5 * 60_000) return cached.body;
  const resp = await fetch(SUB_URL, {
    headers: { "user-agent": "bezpomeh-deno-gateway" },
  });
  if (!resp.ok) {
    if (cached.body) return cached.body;
    throw new Error(`upstream ${resp.status}`);
  }
  const body = await resp.text();
  if (body.length > 100) cached = { at: now, body };
  return body;
}

async function summary() {
  const now = Date.now();
  const today = mskDay(now);
  const since7 = now - 7 * 86400_000;
  const since30 = now - 30 * 86400_000;

  let devicesToday = 0;
  let devices7 = 0;
  let devices30 = 0;
  let devicesTotal = 0;
  const byClient: Record<string, number> = {};

  for await (const entry of kv.list({ prefix: ["dev"] })) {
    const v = entry.value as { last?: number; client?: string };
    if (typeof v?.last !== "number") continue;
    devicesTotal++;
    if (v.last >= since30) {
      devices30++;
      const name = v.client || "—";
      byClient[name] = (byClient[name] ?? 0) + 1;
    }
    if (v.last >= since7) devices7++;
    if (mskDay(v.last) === today) devicesToday++;
  }

  const requestsToday = u64((await kv.get(["req", today])).value);
  const requestsTotal = u64((await kv.get(["req", "all"])).value);

  return {
    devices_today: devicesToday,
    requests_today: requestsToday,
    devices_7d: devices7,
    devices_30d: devices30,
    devices_total: devicesTotal,
    requests_total: requestsTotal,
    by_client: byClient,
    today,
    updated_at: new Date(now).toISOString(),
  };
}

function badge(n: number): string {
  const label = "пользуются сегодня";
  const value = String(n);
  const labelW = 150;
  const valueW = 46;
  const width = labelW + valueW;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="20" role="img" aria-label="${label}: ${value}">
<rect width="${width}" height="20" fill="#555"/>
<rect x="${labelW}" width="${valueW}" height="20" fill="#2ea44f"/>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="${labelW / 2}" y="14">${esc(label)}</text>
<text x="${labelW + valueW / 2}" y="14">${esc(value)}</text>
</g></svg>`;
}

function statsPage(s: Awaited<ReturnType<typeof summary>>): string {
  const clientRows = Object.entries(s.by_client)
    .sort((a, b) => b[1] - a[1])
    .map(([name, n]) => `<tr><td>${esc(name)}</td><td>${n}</td></tr>`)
    .join("");
  return `<!doctype html><html lang="ru"><head><meta charset="utf-8">
<title>Статистика — Без помех | VPN</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;color:#111}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:18px 0}
.card{border:1px solid #e5e5e7;border-radius:12px;padding:14px 16px}
.card b{display:block;font-size:1.6rem}
.muted{color:#666;font-size:.9rem}
table{width:100%;border-collapse:collapse;margin:8px 0 18px}
td,th{padding:6px 8px;border-bottom:1px solid #eee;text-align:left}
th{background:#f7f7f8}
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
<table><tr><th>Клиент</th><th>Устройств</th></tr>${clientRows || "<tr><td colspan=2>пока пусто</td></tr>"}</table>
</body></html>`;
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

Deno.serve(async (req) => {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";

  try {
    if (path === "/sub" || path === "/sub.txt") {
      const ua = req.headers.get("user-agent") ?? "";
      const client = detectClient(ua);
      if (!client) {
        return new Response("Not found", { status: 404 });
      }

      let body: string;
      try {
        body = await getSub();
      } catch {
        return new Response("Bad gateway", { status: 502 });
      }

      try {
        await record(client, req);
      } catch (err) {
        console.error("stats error", err);
      }

      return new Response(body, { headers: SUB_HEADERS });
    }

    if (path === "/health") {
      return json({ ok: true, service: "bezpomeh-vpn", at: new Date().toISOString() });
    }

    if (path === "/stats/summary") {
      return json(await summary());
    }

    if (path === "/stats/badge.svg") {
      const s = await summary();
      return new Response(badge(s.devices_today), {
        headers: {
          "content-type": "image/svg+xml; charset=utf-8",
          "cache-control": "public, max-age=120",
        },
      });
    }

    if (path === "/stats") {
      if (STATS_KEY && url.searchParams.get("key") !== STATS_KEY) {
        return new Response("Forbidden", { status: 403 });
      }
      return new Response(statsPage(await summary()), {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
        },
      });
    }

    return new Response("Not found", { status: 404 });
  } catch (err) {
    console.error("gateway error", err);
    return json({ ok: false, error: "internal error" }, 500);
  }
});
