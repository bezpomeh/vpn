# Cloudflare Worker

Шлюз подписки. Хранит конфиги в KV, отдаёт их только VPN-клиентам и считает
статистику в D1. В публичном репозитории конфигов нет.

## Что делает

- `GET /sub` — подписка. Проверяет `User-Agent`: Happ, Incy, v2rayNG, Streisand,
  Shadowrocket, sing-box, Clash, Hiddify, Karing и др. Браузеру и `curl`
  возвращает 404.
- `GET /stats?key=STATS_KEY` — статистика (HTML), `?format=json` — JSON.
- `GET /stats/summary` — публичные агрегаты (без ключа).
- `GET /stats/badge.svg` — бейдж для README.
- `GET /box/ru_cache?key=BOX_KEY` — кэш проверки из РФ (читает GitHub Actions).
- `GET /box/<key>?key=BOX_KEY` — чтение `candidates`, `sub`, `local_cache`,
  `ru_cache`, `heartbeat`, `status` (оставлено для совместимости).
- `POST /box/<key>?key=BOX_KEY` — запись `local_cache`, `ru_cache`,
  `heartbeat`, `status` (оставлено для совместимости).
- `PUT /ci/<key>?key=CI_KEY` — запись `sub`, `ru_cache`, `status` из GitHub Actions.
- `GET /ci/summary?key=CI_KEY` — агрегаты статистики для внешнего шлюза (JSON).
- `POST /ci/hit?key=CI_KEY` — запись устройства из внешнего шлюза (`{device, client, country}`).

Обмен с приставкой идёт через GitHub, а не через `/box/*`: с этой приставки
`workers.dev` отдаёт ~0,3 КБ/с, а `raw.githubusercontent.com` — ~1,3 МБ/с.
Приставка пишет кэш в служебную ветку `local`, облако читает его оттуда;
пул кандидатов лежит в ветке `pool`. В обеих ветках один коммит без родителя,
который перезаписывается, поэтому история не растёт.

## Внешние шлюзы

`workers.dev` и большие ответы Vercel/Netlify из России режутся, поэтому
публичная ссылка `/sub` живёт на Netlify: `https://bezpomeh-vpn.netlify.app/sub`.
Шлюз проверяет `User-Agent`, пишет статистику и отвечает VPN-клиенту
`302` на raw-файл секретного gist. Короткий редирект проходит под DPI, а сам
файл клиент качает с GitHub (Fastly) на полной скорости.

- `netlify/`, `netlify.toml` — код шлюза на Netlify Functions (Node, `.mjs`).
  Деплой только через Netlify CLI: zip-деплой API функции не собирает.
- `api/`, `lib/gateway.ts`, `vercel.json`, `public/` — резервный шлюз на Vercel
  (`https://bezpomeh-vpn.vercel.app/sub`). Он отдаёт файл сам, с кэшем на 5 минут.
- Статистика пишется не в KV, а в эту же базу D1 через `POST /ci/hit`;
  сводка читается через `GET /ci/summary`.
- Переменные окружения шлюзов: `SUB_URL`, `WORKER_URL`, `CI_KEY`, `STATS_KEY`,
  `DEVICE_SALT`. `SUB_URL` — raw-ссылка на gist, `WORKER_URL` — адрес воркера,
  `CI_KEY` и `STATS_KEY` совпадают с секретами воркера, `DEVICE_SALT` — тот же,
  что в воркере, чтобы устройства не задваивались.

Production-деплой Vercel не удаляется по политике хранения, пока на нём висит
production-алиас, поэтому передеплой при обновлении подписки не нужен.

## Ресурсы

| Что | Имя | ID |
|---|---|---|
| KV namespace | `vpn-sub` | `32c92eac657e4e40868e995d24b8e44b` |
| D1 database | `vpn-stats` | `6f43f96c-fe86-4f41-a6e5-0deb43604983` |

Секреты `BOX_KEY`, `CI_KEY`, `STATS_KEY`, `DEVICE_SALT` задаются через API
Cloudflare и в репозитории не хранятся.

## Деплой

```bash
cd worker
wrangler deploy
```

Или через API (без Node):

```bash
curl -X PUT "https://api.cloudflare.com/client/v4/accounts/$ACCOUNT_ID/workers/scripts/vpn-sub" \
  -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
  -F "metadata=@metadata.json;type=application/json" \
  -F "index.js=@src/index.js;type=application/javascript+module"
```

`metadata.json`:

```json
{
  "main_module": "index.js",
  "compatibility_date": "2024-11-01",
  "bindings": [
    { "type": "kv_namespace", "name": "SUB", "namespace_id": "32c92eac657e4e40868e995d24b8e44b" },
    { "type": "d1", "name": "DB", "id": "6f43f96c-fe86-4f41-a6e5-0deb43604983" },
    { "type": "secret_text", "name": "BOX_KEY", "text": "..." },
    { "type": "secret_text", "name": "CI_KEY", "text": "..." },
    { "type": "secret_text", "name": "STATS_KEY", "text": "..." },
    { "type": "secret_text", "name": "DEVICE_SALT", "text": "..." }
  ]
}
```

## Схема D1

```sql
CREATE TABLE hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  day TEXT NOT NULL,
  device TEXT NOT NULL,
  client TEXT NOT NULL,
  country TEXT
);
CREATE INDEX idx_hits_day ON hits(day);
CREATE INDEX idx_hits_device ON hits(device);
CREATE INDEX idx_hits_ts ON hits(ts);

CREATE TABLE misses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  ua TEXT NOT NULL,
  country TEXT
);
CREATE INDEX idx_misses_ts ON misses(ts);
```

`device` — первые 16 байт SHA-256 от `клиент|подсеть|DEVICE_SALT`, где подсеть —
`/24` для IPv4 и `/64` для IPv6. Сырые IP и полный User-Agent не сохраняются.
Так обновление подписки и смена адреса внутри сети не создают «новое устройство».
Это приблизительный счётчик устройств, а не людей: два устройства одного
человека в разных сетях считаются двумя, общий NAT — одним.
