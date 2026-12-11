#!/usr/bin/env python3
"""
Проверка VPN-конфигов (vless / vmess / trojan / shadowsocks / hysteria2)
и публикация рабочих ссылок.

Как это работает:
  1. читаем ссылки из configs/raw/*.txt (и подписки из sources.txt);
  2. парсим ссылки в outbound-конфиг sing-box;
  3. на каждую ссылку поднимаем sing-box с SOCKS-входом на 127.0.0.1:свободный_порт
     (никакого TUN и системного прокси — остальной трафик машины не затрагивается);
  4. делаем один HTTP-запрос через этот SOCKS, замеряем задержку и страну выхода;
  5. убиваем процесс, пишем рабочие ссылки в output/.

Зависимости: только Python 3.9+ и бинарник sing-box. Скачивание тестов делает curl.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, quote, unquote, urlparse
from urllib.request import Request, urlopen

TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
FALLBACK_URL = "https://www.gstatic.com/generate_204"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://")

# ---------------------------------------------------------------- утилиты

# На Windows скрываем окна дочерних процессов. Из планировщика скрипт идёт
# через pythonw (консоли нет), и каждый curl/git/sing-box иначе открывает
# своё окно cmd — при 200 проверках это десятки мигающих окон.
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def log(msg: str) -> None:
    print(msg, flush=True)


def b64decode_pad(text: str) -> str:
    """base64 / base64url с восстановлением padding."""
    s = text.strip().replace("\n", "").replace("\r", "")
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""


def is_true(value: str | None) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def clean_fingerprint(fp: str | None) -> str:
    allowed = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
    fp = (fp or "").strip().lower()
    return fp if fp in allowed else "chrome"


def as_list(value: str | None) -> list[str] | None:
    if not value:
        return None
    items = [x.strip() for x in value.split(",") if x.strip()]
    return items or None


# ---------------------------------------------------------------- outbound-части


def tls_block(
    server_name: str,
    *,
    reality: dict[str, str] | None = None,
    insecure: bool = False,
    fingerprint: str | None = None,
    alpn: str | None = None,
) -> dict[str, Any]:
    tls: dict[str, Any] = {"enabled": True, "server_name": server_name}
    if fingerprint or reality:
        tls["utls"] = {"enabled": True, "fingerprint": clean_fingerprint(fingerprint)}
    if reality:
        tls["reality"] = {"enabled": True, **reality}
    if insecure:
        tls["insecure"] = True
    if ap := as_list(alpn):
        tls["alpn"] = ap
    return tls


def transport_block(net: str | None, path: str | None, host: str | None, service_name: str | None) -> dict[str, Any] | None:
    net = (net or "tcp").strip().lower()
    if net in ("", "tcp", "none"):
        return None
    path = path or "/"
    if net == "ws":
        t: dict[str, Any] = {"type": "ws", "path": path}
        if host:
            t["headers"] = {"Host": host}
        return t
    if net in ("grpc", "gun"):
        return {"type": "grpc", "service_name": service_name or path.strip("/") or ""}
    if net in ("h2", "http"):
        t = {"type": "http", "path": path}
        if host:
            t["host"] = [h.strip() for h in host.split(",") if h.strip()]
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": path}
        if host:
            t["host"] = host
        return t
    if net == "quic":
        return {"type": "quic"}
    return None


# ---------------------------------------------------------------- модели


@dataclass
class Config:
    protocol: str
    host: str
    port: int
    link: str
    name: str = ""
    outbound: dict[str, Any] = field(default_factory=dict)
    insecure: bool = False
    source: str = ""

    @property
    def key(self) -> str:
        payload = json.dumps(self.outbound, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @property
    def where(self) -> str:
        return f"{self.host}:{self.port}"


# ---------------------------------------------------------------- парсеры


def parse_vless(link: str) -> Config | None:
    u = urlparse(link)
    host, port = u.hostname, u.port or 443
    uuid = unquote(u.username or "")
    if not host or not uuid:
        return None
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    security = (q.get("security") or "none").lower()
    sni = q.get("sni") or q.get("host") or host
    insecure = is_true(q.get("allowInsecure")) or is_true(q.get("insecure"))

    ob: dict[str, Any] = {"type": "vless", "tag": "proxy", "server": host, "server_port": port, "uuid": uuid}
    if security in ("tls", "reality"):
        reality = None
        if security == "reality":
            pbk = q.get("pbk") or q.get("publicKey") or ""
            if not pbk:
                return None
            reality = {"public_key": pbk, "short_id": q.get("sid", "")}
        ob["tls"] = tls_block(
            sni, reality=reality, insecure=insecure,
            fingerprint=q.get("fp"), alpn=q.get("alpn"),
        )
    net = q.get("type")
    tr = transport_block(net, q.get("path"), q.get("host"), q.get("serviceName") or q.get("servicename"))
    if tr:
        ob["transport"] = tr
    # flow (xtls-rprx-vision) допустим только для tcp (+tls/reality)
    flow = q.get("flow")
    if flow and (net in (None, "", "tcp")) and security in ("tls", "reality"):
        ob["flow"] = flow

    return Config("vless", host, port, link, unquote(u.fragment or ""), ob, insecure)


def parse_vmess(link: str) -> Config | None:
    data = b64decode_pad(link[len("vmess://"):])
    if not data:
        return None
    try:
        j = json.loads(data)
    except json.JSONDecodeError:
        return None
    host = str(j.get("add") or "").strip()
    uuid = str(j.get("id") or "").strip()
    try:
        port = int(str(j.get("port") or 443))
    except ValueError:
        return None
    if not host or not uuid:
        return None

    net = str(j.get("net") or "tcp")
    tls_on = str(j.get("tls") or "").lower() in ("tls", "reality", "1", "true")
    sni = str(j.get("sni") or j.get("host") or host)
    insecure = str(j.get("allowInsecure") or j.get("verify_cert") or "").lower() in ("1", "true")

    ob: dict[str, Any] = {
        "type": "vmess", "tag": "proxy", "server": host, "server_port": port, "uuid": uuid,
    }
    scy = str(j.get("scy") or "auto").strip().lower()
    ob["security"] = scy if scy in ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305") else "auto"
    try:
        aid = int(str(j.get("aid") or 0))
    except ValueError:
        aid = 0
    if aid:
        ob["alter_id"] = aid
    if tls_on:
        ob["tls"] = tls_block(sni, insecure=insecure, fingerprint=str(j.get("fp") or "") or None,
                              alpn=str(j.get("alpn") or "") or None)
    tr = transport_block(net, str(j.get("path") or "/"), str(j.get("host") or ""),
                         str(j.get("path") or "") if net in ("grpc", "gun") else None)
    if tr:
        ob["transport"] = tr

    return Config("vmess", host, port, link, str(j.get("ps") or ""), ob, insecure)


def parse_trojan(link: str) -> Config | None:
    u = urlparse(link)
    host, port = u.hostname, u.port or 443
    password = unquote(u.username or "")
    if not host or not password:
        return None
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    sni = q.get("sni") or q.get("peer") or host
    insecure = is_true(q.get("allowInsecure")) or is_true(q.get("insecure"))
    ob: dict[str, Any] = {
        "type": "trojan", "tag": "proxy", "server": host, "server_port": port, "password": password,
        "tls": tls_block(sni, insecure=insecure, fingerprint=q.get("fp"), alpn=q.get("alpn")),
    }
    tr = transport_block(q.get("type"), q.get("path"), q.get("host"), q.get("serviceName"))
    if tr:
        ob["transport"] = tr
    return Config("trojan", host, port, link, unquote(u.fragment or ""), ob, insecure)


SS_METHODS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "rc4-md5", "none",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}


def parse_ss(link: str) -> Config | None:
    body = link[len("ss://"):]
    fragment = ""
    if "#" in body:
        body, fragment = body.split("#", 1)
        fragment = unquote(fragment)
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    q = {k: v[0] for k, v in parse_qs(query).items()}
    if q.get("plugin"):  # SIP003-плагины sing-box не поддерживает
        return None

    body = body.rstrip("/")
    if "@" in body:
        userinfo, hostpart = body.rsplit("@", 1)
        if "%3A" in userinfo.upper() or (":" in userinfo and "=" not in userinfo):
            method, _, password = userinfo.partition(":")
            method, password = unquote(method), unquote(password)
        else:
            decoded = b64decode_pad(unquote(userinfo))
            if ":" not in decoded:
                return None
            method, _, password = decoded.partition(":")
    else:
        decoded = b64decode_pad(unquote(body))
        if "@" not in decoded:
            return None
        creds, hostpart = decoded.rsplit("@", 1)
        method, _, password = creds.partition(":")
    if ":" not in hostpart:
        return None
    host, _, port_s = hostpart.rpartition(":")
    host = host.strip("[]")
    method = method.strip().lower()
    try:
        port = int(port_s)
    except ValueError:
        return None
    if not host or not method or port <= 0:
        return None
    if method not in SS_METHODS:
        # нестандартные методы пробуем как есть: sing-box сам скажет, что не так
        pass
    ob = {"type": "shadowsocks", "tag": "proxy", "server": host, "server_port": port,
          "method": method, "password": password}
    return Config("ss", host, port, link, fragment, ob, False)


def parse_hysteria2(link: str) -> Config | None:
    u = urlparse(link)
    host, port = u.hostname, u.port or 443
    password = unquote(u.username or "") or unquote(u.password or "")
    if not host or not password:
        return None
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    sni = q.get("sni") or q.get("peer") or host
    insecure = is_true(q.get("insecure"))
    ob = {
        "type": "hysteria2", "tag": "proxy", "server": host, "server_port": port, "password": password,
        "tls": tls_block(sni, insecure=insecure, alpn=q.get("alpn")),
    }
    return Config("hysteria2", host, port, link, unquote(u.fragment or ""), ob, insecure)


PARSERS = {
    "vless": parse_vless,
    "vmess": parse_vmess,
    "trojan": parse_trojan,
    "ss": parse_ss,
    "hysteria2": parse_hysteria2,
}


def parse_link(link: str) -> Config | None:
    link = link.strip()
    for scheme in SCHEMES:
        if link.startswith(scheme):
            proto = "hysteria2" if scheme.startswith("hy2") else scheme[:-3]
            try:
                return PARSERS[proto](link)
            except Exception:  # noqa: BLE001 - битая ссылка не должна ронять прогон
                return None
    return None


# ---------------------------------------------------------------- сбор ссылок


def looks_like_link(line: str) -> bool:
    return line.startswith(SCHEMES)


def fetch(url: str, timeout: int = 20) -> str:
    req = Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    return raw.decode("utf-8", "replace")


def _source_label(url: str) -> str:
    """Короткое имя источника для отчёта."""
    p = urlparse(url)
    tail = p.path.rstrip("/").rsplit("/", 1)[-1] or p.netloc
    return f"{p.netloc}/{tail}"[:60]


def collect_links(raw_dir: Path, extra_files: Iterable[str] = ()) -> tuple[list[tuple[str, str]], list[str]]:
    """Возвращает ((ссылка, источник), адреса недоступных источников)."""
    links: list[tuple[str, str]] = []
    failed_urls: list[str] = []

    def add(label: str, lines: Iterable[str]) -> None:
        # Не даём одному источнику занять весь бюджет проверки: у крупных
        # публичных «свалок» доля рабочих обычно десятые доли процента,
        # а маленькие профильные подборки дают 10–60%.
        added = 0
        for line in lines:
            if added >= MAX_LINKS_PER_SOURCE:
                break
            line = line.strip()
            if looks_like_link(line):
                links.append((line, label))
                added += 1

    for name in extra_files:
        path = Path(name)
        if not path.exists():
            log(f"  ! нет файла: {path}")
            continue
        add(path.name, path.read_text(encoding="utf-8-sig", errors="replace").splitlines())

    if not raw_dir.exists():
        return links, failed_urls

    for path in sorted(raw_dir.glob("*.txt")):
        if path.name.lower() == "sources.txt":
            continue
        add(path.name, path.read_text(encoding="utf-8-sig", errors="replace").splitlines())

    sources = raw_dir / "sources.txt"
    if sources.exists():
        urls = [ln.strip() for ln in sources.read_text(encoding="utf-8-sig", errors="replace").splitlines()
                if ln.strip().startswith(("http://", "https://"))]
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda u: _fetch_safe(u), urls))
        for url, body in results:
            if body is None:
                failed_urls.append(url)
                continue
            label = _source_label(url)
            body = body.strip()
            if "://" not in body:
                body = b64decode_pad(body)
            add(label, body.splitlines())
    return links, failed_urls


def _fetch_safe(url: str) -> tuple[str, str | None]:
    last: Exception | None = None
    for attempt in (1, 2):
        try:
            return url, fetch(url)
        except Exception as exc:  # noqa: BLE001
            last = exc
            if attempt == 1:
                time.sleep(2)
    log(f"  ! источник недоступен: {url} ({last})")
    return url, None


def dedupe(configs: Iterable[Config]) -> list[Config]:
    seen: set[str] = set()
    out: list[Config] = []
    for c in configs:
        k = c.key
        if k in seen:
            continue
        seen.add(k)
        out.append(c)
    return out


def sample_by_source(configs: list[Config], budget: int, seed: int) -> list[Config]:
    """Равные квоты по источникам: один источник на 27k ссылок не съедает весь бюджет."""
    if budget <= 0:
        return []
    if len(configs) <= budget:
        return configs
    groups: dict[str, list[Config]] = {}
    for c in configs:
        groups.setdefault(c.source or "?", []).append(c)
    rng = random.Random(seed)
    for g in groups.values():
        rng.shuffle(g)
    out: list[Config] = []
    while len(out) < budget and groups:
        for src in list(groups):
            if len(out) >= budget:
                break
            out.append(groups[src].pop())
            if not groups[src]:
                del groups[src]
    return out


def cap_per_host(configs: list[Config], limit: int = 3) -> list[Config]:
    """Не больше `limit` проверок на один хост:порт за прогон (чтобы не бить один сервер)."""
    count: dict[str, int] = {}
    out: list[Config] = []
    for c in configs:
        key = f"{c.host.lower()}:{c.port}"
        if count.get(key, 0) >= limit:
            continue
        count[key] = count.get(key, 0) + 1
        out.append(c)
    return out


# ---------------------------------------------------------------- проверка


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def curl_through(port: int, url: str, timeout: float) -> tuple[int, float, str]:
    cmd = [
        "curl", "--socks5-hostname", f"127.0.0.1:{port}", "-sS", "-L",
        "--max-time", str(timeout), "--connect-timeout", str(timeout),
        "-o", "-", "-w", "\n__STATS__%{http_code} %{time_total}",
        url,
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5,
                             errors="replace", creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        return 0, 0.0, ""
    out = res.stdout or ""
    if "__STATS__" not in out:
        return 0, 0.0, ""
    body, _, stats = out.rpartition("__STATS__")
    parts = stats.split()
    if len(parts) < 2:
        return 0, 0.0, ""
    try:
        return int(parts[0]), float(parts[1]), body
    except ValueError:
        return 0, 0.0, ""


def test_one(cfg: Config, singbox: str, workdir: Path, timeout: float, idx: int,
             quick: bool = False) -> dict[str, Any]:
    port = free_port()
    cfg_path = workdir / f"c{idx}.json"
    payload = {
        "log": {"level": "error", "disabled": True},
        "inbounds": [{
            "type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
        }],
        "outbounds": [cfg.outbound],
    }
    cfg_path.write_text(json.dumps(payload), encoding="utf-8")

    creationflags = NO_WINDOW
    popen_kwargs: dict[str, Any] = {}
    if os.name != "nt":
        # Своя сессия/группа процессов: при таймауте убиваем sing-box вместе
        # с возможными дочерними процессами, а не оставляем их сиротами.
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(
        [singbox, "run", "-c", str(cfg_path)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=creationflags, **popen_kwargs,
    )
    result: dict[str, Any] = {
        "ok": False, "latency_ms": None, "country": "", "exit_ip": "", "error": "",
    }
    try:
        if not wait_port(port, proc, timeout=2.5 if quick else 5.0):
            result["error"] = "не поднялся"
            return result

        code, elapsed, body = curl_through(port, TRACE_URL, timeout)
        if code == 200 and "ip=" in body:
            ip = ""
            loc = ""
            for line in body.splitlines():
                if line.startswith("ip="):
                    ip = line[3:].strip()
                elif line.startswith("loc="):
                    loc = line[4:].strip()
            result.update(ok=True, latency_ms=round(elapsed * 1000), country=loc, exit_ip=ip)
            return result

        # На узле таймаут первого запроса часто означает, что через
        # прокси не идёт трафик. Но бывает и так, что выходной сервер блокирует
        # именно Cloudflare: тогда короткая проверка запасного адреса спасает
        # живой конфиг, не сильно замедляя перебор.
        if code == 0 and quick:
            code_fb, elapsed_fb, _ = curl_through(port, FALLBACK_URL, min(timeout, 5.0))
            if code_fb in (200, 204):
                result.update(ok=True, latency_ms=round(elapsed_fb * 1000))
                return result
            result["error"] = "timeout"
            return result

        code2, elapsed2, _ = curl_through(port, FALLBACK_URL, timeout)
        if code2 in (200, 204):
            result.update(ok=True, latency_ms=round(elapsed2 * 1000))
            return result

        result["error"] = f"http {code or 'timeout'}"
        return result
    finally:
        if os.name != "nt":
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (OSError, ProcessLookupError):
                pass
        try:
            proc.kill()
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001
            pass
        try:
            cfg_path.unlink(missing_ok=True)
        except OSError:
            pass


# ---------------------------------------------------------------- вывод


def fmt_link_block(links: list[str]) -> str:
    return "\n".join(links)


COUNTRY_NAMES: dict[str, str] = {
    "US": "США", "CA": "Канада", "GB": "Великобритания", "DE": "Германия", "NL": "Нидерланды",
    "FR": "Франция", "IT": "Италия", "ES": "Испания", "PT": "Португалия", "IE": "Ирландия",
    "BE": "Бельгия", "LU": "Люксембург", "CH": "Швейцария", "AT": "Австрия", "CZ": "Чехия",
    "SK": "Словакия", "PL": "Польша", "HU": "Венгрия", "RO": "Румыния", "BG": "Болгария",
    "GR": "Греция", "HR": "Хорватия", "SI": "Словения", "RS": "Сербия", "BA": "Босния",
    "MK": "Македония", "AL": "Албания", "ME": "Черногория", "MD": "Молдова", "UA": "Украина",
    "BY": "Беларусь", "LT": "Литва", "LV": "Латвия", "EE": "Эстония", "FI": "Финляндия",
    "SE": "Швеция", "NO": "Норвегия", "DK": "Дания", "IS": "Исландия", "RU": "Россия",
    "KZ": "Казахстан", "UZ": "Узбекистан", "KG": "Киргизия", "TJ": "Таджикистан",
    "TM": "Туркменистан", "AZ": "Азербайджан", "AM": "Армения", "GE": "Грузия", "TR": "Турция",
    "IL": "Израиль", "AE": "ОАЭ", "SA": "Саудовская Аравия", "QA": "Катар", "KW": "Кувейт",
    "BH": "Бахрейн", "OM": "Оман", "JO": "Иордания", "LB": "Ливан", "CY": "Кипр",
    "MT": "Мальта", "EG": "Египет", "MA": "Марокко", "DZ": "Алжир", "TN": "Тунис",
    "ZA": "ЮАР", "NG": "Нигерия", "KE": "Кения", "GH": "Гана", "ET": "Эфиопия",
    "IN": "Индия", "PK": "Пакистан", "BD": "Бангладеш", "LK": "Шри-Ланка", "NP": "Непал",
    "CN": "Китай", "HK": "Гонконг", "TW": "Тайвань", "MO": "Макао", "JP": "Япония",
    "KR": "Южная Корея", "SG": "Сингапур", "MY": "Малайзия", "TH": "Таиланд", "VN": "Вьетнам",
    "ID": "Индонезия", "PH": "Филиппины", "KH": "Камбоджа", "LA": "Лаос", "MM": "Мьянма",
    "MN": "Монголия", "AU": "Австралия", "NZ": "Новая Зеландия", "BR": "Бразилия",
    "AR": "Аргентина", "CL": "Чили", "CO": "Колумбия", "PE": "Перу", "VE": "Венесуэла",
    "EC": "Эквадор", "BO": "Боливия", "PY": "Парагвай", "UY": "Уругвай", "MX": "Мексика",
    "GT": "Гватемала", "CR": "Коста-Рика", "PA": "Панама", "DO": "Доминикана",
    "PR": "Пуэрто-Рико", "CU": "Куба", "JM": "Ямайка", "TT": "Тринидад", "SV": "Сальвадор",
    "HN": "Гондурас", "NI": "Никарагуа",
}


def country_label(code: str) -> str:
    """'US' -> '🇺🇸 США'"""
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return "🌐 Неизвестно"
    flag = "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in code)
    return f"{flag} {COUNTRY_NAMES.get(code, code)}"


# Из РФ эти страны работают лучше всего: их конфиги идут в подписке первыми
# и первыми же отправляются на РФ-проверку (экономит запросы к check-host.net).
PREFERRED_COUNTRIES: frozenset[str] = frozenset({"DE", "NL", "FI"})
# США из РФ работают заметно хуже: не выбрасываем, но ставим в конец списка.
LOW_PRIORITY_COUNTRIES: frozenset[str] = frozenset({"US"})
# Доля подписки, зарезервированная под остальные страны (15% от 200 = 30).
OTHER_COUNTRIES_RESERVE = 0.15
# Дополнительная проверка: «работает» живёт дольше, чем «не работает»,
# чтобы разовый сбой внешней сети не выкидывал хорошие конфиги надолго.
PROBE_TRUE_TTL_HOURS = 24.0
PROBE_FALSE_TTL_HOURS = 6.0
# Подтверждение считаем актуальным 3 часа: бесплатные конфиги живут недолго,
# и подтверждение шестичасовой давности уже часто врёт. Свежесть важнее
# количества — узел проверки перепроверяет подтверждённые каждый час.
PROBE_PUBLISH_FRESH_HOURS = 3.0
# Дольше этого — не «работает», а «еле ползёт»: такие конфиги не занимают
# проверенные места, их заменяют проверенные облаком.
PROBE_MAX_LATENCY_MS = 2000
# Порог, после которого клиент (Incy) считает конфиг плохо работающим.
# Не влияет на отбор — только на честную статистику в README и статусе.
PROBE_GOOD_LATENCY_MS = 300
# Нижний порог: если быстрых не хватает, добираем до 50 более медленными
# (но всё равно рабочими), а проверка продолжает искать новые.
PROBE_FLOOR_MIN = 50
# Совсем медленные (дольше этого) в подписку не берём даже ради пола.
PROBE_FLOOR_LATENCY_MS = 6000
# Сколько неудач подряд нужно, чтобы опустить конфиг. Антивирус (ESET) и разовые
# сбои сети тоже дают «не открылось», и один случай не должен портить подписку.
PROBE_FAILS_TO_DEMOTE = 2
# Узел считается включённым, если дополнительная проверка была недавно (запуск раз в час).
PROBE_ONLINE_HOURS = 4.0
# Цель: подписка из рабочих во внешней сети конфигов — минимум 100.
PROBE_TARGET_MIN = 100
# Сколько живых кандидатов отдавать дополнительной проверке за прогон.
# Она идёт непрерывно (~2400 конфигов в час), поэтому лимит с запасом:
# за 2 часа облачного цикла проверяющий успевает перебрать весь список, а
# ротация сырых ссылок не даёт ему застрять на одних и тех же адресах.
CANDIDATES_LIMIT = 6000
# Сколько ссылок брать из одного источника. Гигантские «свалки» на десятки
# тысяч строк (например, q31r/nodes_full) давали ~0.2% живых, но занимали
# почти весь бюджет проверки. Ограничение оставляет место остальным источникам.
MAX_LINKS_PER_SOURCE = 2000
# Сколько когда-либо живых конфигов хранить между облачными прогонами.
# Без накопления дополнительная проверка видит только живых из текущего
# прогона, а по разным выборкам их в разы больше. Список пополняется,
# старые (мёртвые) вытесняются с конца и отсекаются по вердикту проверки.
ALIVE_EVER_LIMIT = 3000


def read_json_dict(path: Path) -> dict[str, Any]:
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                return loaded
        except (OSError, json.JSONDecodeError):
            pass
    return {}


def apply_probe_cache(live: list[dict[str, Any]], cache_path: Path) -> dict[str, Any]:
    """Проставляет каждому конфигу r["probe"]: True/False/None по кэшу дополнительной проверки."""
    stats: dict[str, Any] = {"ok": 0, "false": 0, "checked": 0, "newest_ts": 0.0}
    data = read_json_dict(cache_path)

    now = time.time()
    newest = 0.0
    for r in live:
        # Точный ключ конфига: у разных конфигов бывает один host:port,
        # но разные параметры (SNI, path, ключи). Старый кэш хранил host:port,
        # поэтому он работает как запасной вариант до истечения TTL.
        item = data.get(r["key"]) if r.get("key") else None
        if not isinstance(item, dict):
            item = data.get(f"{r['host']}:{r['port']}")
        value: bool | None = None
        if isinstance(item, dict) and isinstance(item.get("ts"), (int, float)):
            ts = float(item["ts"])
            newest = max(newest, ts)
            if item.get("ok"):
                # Время последнего настоящего успеха: ts обновляется и при
                # неудаче, поэтому по нему нельзя судить, работает ли конфиг.
                ok_ts = item.get("ok_ts")
                if not isinstance(ok_ts, (int, float)):
                    ok_ts = ts
                latency = item.get("latency_ms")
                fresh = now - float(ok_ts) < PROBE_PUBLISH_FRESH_HOURS * 3600
                usable = (not isinstance(latency, (int, float))
                          or latency <= PROBE_FLOOR_LATENCY_MS)
                # Одна неудача подряд ещё не приговор (см. PROBE_FAILS_TO_DEMOTE):
                # дополнительная проверка бывает шумной, и одиночный таймаут не должен
                # выкидывать рабочий конфиг из подписки.
                last_ok = int(item.get("fails") or 0) < PROBE_FAILS_TO_DEMOTE
                if fresh and usable and last_ok and now - ts < PROBE_TRUE_TTL_HOURS * 3600:
                    value = True
                    r["probe_latency_ms"] = latency
                    r["probe_ok_ts"] = float(ok_ts)
            elif (now - ts < PROBE_FALSE_TTL_HOURS * 3600
                  and int(item.get("fails") or 1) >= PROBE_FAILS_TO_DEMOTE):
                value = False
        r["probe"] = value

    stats["ok"] = sum(1 for r in live if r.get("probe") is True)
    stats["false"] = sum(1 for r in live if r.get("probe") is False)
    stats["checked"] = stats["ok"] + stats["false"]
    # «Пульс» дополнительной проверки: обновляется, даже если проверять было нечего,
    # поэтому по нему видно, что узел включён, а не только что был свежий конфиг.
    hb_path = cache_path.parent / "probe_pulse.json"
    if hb_path.exists():
        try:
            hb = json.loads(hb_path.read_text(encoding="utf-8-sig"))
            if isinstance(hb, dict) and isinstance(hb.get("ts"), (int, float)):
                newest = max(newest, float(hb["ts"]))
        except (OSError, json.JSONDecodeError):
            pass
    stats["newest_ts"] = newest
    stats["online"] = bool(newest) and (now - newest) < PROBE_ONLINE_HOURS * 3600
    stats["target"] = PROBE_TARGET_MIN
    return stats


def load_probe_working(cache_path: Path, now: float,
                       allow_insecure: bool = False) -> list[dict[str, Any]]:
    """Рабочие во внешней сети конфиги из кэша — как записи результата.

    Нужно, чтобы конфиг, который открывается локально, но в этот раз не попал в
    облачную выборку (или не прошёл облачный тест), не выпадал из подписки.
    """
    out: list[dict[str, Any]] = []
    for key, item in read_json_dict(cache_path).items():
        if not isinstance(item, dict) or not item.get("ok"):
            continue
        ts = item.get("ts")
        if not isinstance(ts, (int, float)) or now - float(ts) >= PROBE_TRUE_TTL_HOURS * 3600:
            continue
        ok_ts = item.get("ok_ts")
        if not isinstance(ok_ts, (int, float)):
            ok_ts = ts
        if now - float(ok_ts) >= PROBE_PUBLISH_FRESH_HOURS * 3600:
            continue
        if int(item.get("fails") or 0) >= PROBE_FAILS_TO_DEMOTE:
            continue
        latency = item.get("latency_ms")
        if isinstance(latency, (int, float)) and latency > PROBE_FLOOR_LATENCY_MS:
            continue
        link = str(item.get("link") or "").strip()
        if not link:
            continue
        cfg = parse_link(link)
        if cfg is None or (cfg.insecure and not allow_insecure):
            continue
        out.append({
            "key": key,
            "protocol": cfg.protocol,
            "host": cfg.host,
            "port": cfg.port,
            "name": cfg.name,
            "source": "probe",
            "latency_ms": item.get("latency_ms"),
            "probe_latency_ms": latency,
            "probe_ok_ts": float(ok_ts),
            "country": item.get("country") or "",
            "exit_ip": "",
            "link": link,
        })
    return out


def load_pending_candidates(path: Path, probe_data: dict[str, Any],
                             exclude_keys: set[str]) -> list[dict[str, Any]]:
    """Кандидаты без вердикта дополнительной проверки — запас для подписки.

    Известно мёртвые (probe=False, две неудачи подряд) сюда не попадают:
    именно они и создавали видимость «200 конфигов», из которых работала
    четверть. Непроверенные честнее: их ещё не отбраковали.
    """
    out: list[dict[str, Any]] = []
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line.startswith(SCHEMES):
            continue
        cfg = parse_link(line)
        if cfg is None or cfg.insecure:
            continue
        if cfg.key in exclude_keys:
            continue
        item = probe_data.get(cfg.key)
        if isinstance(item, dict):
            if item.get("ok"):
                continue
            if int(item.get("fails") or 0) >= PROBE_FAILS_TO_DEMOTE:
                continue
        out.append({
            "key": cfg.key,
            "protocol": cfg.protocol,
            "host": cfg.host,
            "port": cfg.port,
            "name": cfg.name,
            "source": "pending",
            "latency_ms": None,
            "country": "",
            "exit_ip": "",
            "link": cfg.link,
            "probe": None,
        })
    return out


def country_rank(code: str) -> int:
    """0 — приоритетные страны, 1 — остальные, 2 — низкий приоритет (США)."""
    code = (code or "").strip().upper()
    if code in PREFERRED_COUNTRIES:
        return 0
    if code in LOW_PRIORITY_COUNTRIES:
        return 2
    return 1


def rename_link(link: str, name: str) -> str:
    """Подставляет новое имя в ссылку, сохраняя совместимость с клиентами."""
    frag = "#" + quote(name, safe="")
    if link.startswith("vmess://"):
        try:
            data = json.loads(b64decode_pad(link[len("vmess://"):]))
            data["ps"] = name
            raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
            return "vmess://" + base64.b64encode(raw.encode("utf-8")).decode("ascii")
        except Exception:  # noqa: BLE001
            return link
    if link.startswith("ss://") and "@" not in link.split("#", 1)[0]:
        cfg = parse_ss(link)
        if cfg:
            method = cfg.outbound.get("method", "")
            password = cfg.outbound.get("password", "")
            cred = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
            host = f"[{cfg.host}]" if ":" in cfg.host else cfg.host
            return f"ss://{cred}@{host}:{cfg.port}{frag}"
    return link.split("#", 1)[0] + frag


CHECK_HOST_API = "https://check-host.net"
DEFAULT_RU_NODE = "ru3.node.check-host.net"


def _ch_api(url: str) -> dict[str, Any]:
    req = Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"})
    with urlopen(req, timeout=25) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def ru_tcp_check(
    targets: Iterable[str],
    node: str,
    workers: int = 3,
    wait_seconds: int = 180,
    pause: float = 0.0,
    fetch_workers: int = 6,
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """TCP-доступность host:port с российского узла check-host.net.

    True  — порт открывается из РФ,
    False — не открывается (таймаут/отказ),
    None  — результат не получен (сервис не ответил), решение за вызывающим кодом.
    """
    targets = sorted(set(targets))
    ids: dict[str, str] = {}
    errors: list[str] = []

    def submit(target: str) -> tuple[str, str | None, str]:
        try:
            url = (f"{CHECK_HOST_API}/check-tcp?host={quote(target, safe=':')}"
                   f"&max_nodes=1&node={node}")
            data = _ch_api(url)
            if not data.get("ok"):
                return target, None, f"api: {str(data)[:80]}"
            return target, data.get("request_id"), ""
        except Exception as exc:  # noqa: BLE001
            return target, None, f"{type(exc).__name__}: {str(exc)[:80]}"

    streak = 0
    for target in targets:
        _, rid, err = submit(target)
        if rid:
            ids[target] = rid
            streak = 0
        else:
            streak += 1
            if len(errors) < 5:
                errors.append(err)
            if streak >= 15:
                errors.append("подряд 15 отказов — сервис ограничивает запросы, останавливаюсь")
                break
        if pause > 0:
            time.sleep(pause)

    out: dict[str, bool | None] = {}
    if not ids:
        return out, {"targets": len(targets), "submitted": 0, "errors": errors}

    resolved: dict[str, bool] = {}
    deadline = time.time() + wait_seconds
    attempt = 0
    while time.time() < deadline and len(resolved) < len(ids):
        time.sleep(6 if attempt else 8)
        attempt += 1

        def fetch(target: str) -> tuple[str, bool | None]:
            try:
                data = _ch_api(f"{CHECK_HOST_API}/check-result/{ids[target]}")
            except Exception:  # noqa: BLE001
                return target, None
            node_data = data.get(node)
            if not node_data:
                return target, None
            first = node_data[0]
            if isinstance(first, list):
                first = first[0] if first else {}
            if isinstance(first, dict):
                if first.get("time") is not None:
                    return target, True
                if first.get("error"):
                    return target, False
            return target, None

        pending = [t for t in ids if t not in resolved]
        with ThreadPoolExecutor(max_workers=max(1, fetch_workers)) as pool:
            for target, res in pool.map(fetch, pending):
                if res is not None:
                    resolved[target] = res
    for target in ids:
        out[target] = resolved.get(target)

    stats = {
        "targets": len(targets),
        "submitted": len(ids),
        "resolved": len(resolved),
        "errors": errors,
    }
    return out, stats


def write_text_file(path: Path, text: str) -> None:
    """Пишет файл в UTF-8 с LF-переводами (одинаково на Windows и Linux)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def write_outputs(
    out_dir: Path,
    working: list[dict[str, Any]],
    tested: int,
    total_found: int,
    sources_failed: list[str],
    readme: Path | None,
    repo: str,
    headers: list[str] | None = None,
    sub_file: Path | None = None,
    ru_stats: dict[str, Any] | None = None,
    probe_stats: dict[str, Any] | None = None,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sub").mkdir(exist_ok=True)
    (out_dir / "data").mkdir(exist_ok=True)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    links = [w["link"] for w in working]
    body = "\n".join(links)

    head = ""
    if headers:
        head = "\n".join(headers) + "\n"
    content = head + body + ("\n" if body else "")

    write_text_file(out_dir / "links.txt", body + ("\n" if body else ""))
    write_text_file(out_dir / "sub" / "all.txt",
                    base64.b64encode(content.encode("utf-8")).decode("ascii"))
    write_text_file(out_dir / "sub" / "plain.txt", content)
    if sub_file:
        write_text_file(sub_file, content)

    by_country: dict[str, int] = {}
    for w in working:
        code = (w.get("country") or "?").strip().upper() or "?"
        by_country[code] = by_country.get(code, 0) + 1

    status = {
        "generated_at": now,
        "repo": repo,
        "found": total_found,
        "tested": tested,
        "alive": len(working),
        "by_country": dict(sorted(by_country.items(), key=lambda kv: -kv[1])),
        "ru_checked": (ru_stats or {}).get("checked", 0),
        "ru_ok": (ru_stats or {}).get("ok", 0),
        "ru_unknown": (ru_stats or {}).get("unknown", 0),
        "ru_submitted": (ru_stats or {}).get("submitted", 0),
        "ru_transport_errors": (ru_stats or {}).get("errors", []),
        "probe_ok": (probe_stats or {}).get("ok", 0),
        "probe_fast": (probe_stats or {}).get("fast", 0),
        "probe_good": (probe_stats or {}).get("good", 0),
        "probe_floor": (probe_stats or {}).get("floor", PROBE_FLOOR_MIN),
        "probe_checked": (probe_stats or {}).get("checked", 0),
        "probe_mode": (probe_stats or {}).get("mode", "off"),
        "probe_target": (probe_stats or {}).get("target", PROBE_TARGET_MIN),
        "probe_pending": (probe_stats or {}).get("pending", 0),
        "sources_failed": len(sources_failed),
        "sources_failed_urls": sources_failed,
        "results": working,
    }
    write_text_file(out_dir / "data" / "status.json",
                    json.dumps(status, ensure_ascii=False, indent=2))

    if readme and readme.exists():
        update_readme(readme, status)


def update_readme(readme: Path, status: dict[str, Any]) -> None:
    start, end = "<!-- STATS:START -->", "<!-- STATS:END -->"
    text = readme.read_text(encoding="utf-8-sig")
    if start not in text or end not in text:
        return

    rows = []
    for i, r in enumerate(status["results"][:25], 1):
        name = (r.get("name") or "").replace("|", "/")[:40]
        # Для подтверждённых показываем задержку контрольного подключения,
        # для остальных — облачную.
        probe_lat = r.get("probe_latency_ms")
        if isinstance(probe_lat, (int, float)):
            lat_txt = f"{probe_lat} ms"
        else:
            lat_txt = f"{r['latency_ms']} ms"
        rows.append(
            f"| {i} | {r['protocol']} | `{r['host']}:{r['port']}` | {lat_txt} | "
            f"{r.get('country') or '—'} | {name or '—'} |"
        )
    table = "\n".join(rows) if rows else "| — | *пока нет рабочих конфигов* | | | | |"

    try:
        dt = datetime.strptime(status["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        msk = (dt + timedelta(hours=3)).strftime("%d.%m.%Y в %H:%M")
    except (KeyError, ValueError, TypeError):
        msk = str(status.get("generated_at", "—"))

    msk_line = (f"**Последняя проверка:** {msk} МСК · **рабочих конфигов:** **{status['alive']}** · "
                f"проверено {status['tested']} из {status['found']}")
    ru_checked = status.get("ru_checked") or 0
    ru_unknown = status.get("ru_unknown") or 0
    ru_line = ""
    if ru_checked or ru_unknown:
        ru_line = (f"**Проверка из РФ (TCP):** подтверждено {status.get('ru_ok', 0)} из {ru_checked} "
                   "проверенных серверов")
        if ru_unknown:
            ru_line += f"; ещё {ru_unknown} ждут проверки в следующих прогонах"
        ru_line += ".\n\n"

    probe_ok = status.get("probe_ok") or 0
    probe_good = status.get("probe_good") or 0
    probe_fast = status.get("probe_fast") or 0
    probe_floor = status.get("probe_floor", PROBE_FLOOR_MIN)
    probe_line = ""
    if probe_ok:
        good_part = ""
        if probe_good:
            good_part = f", из них {probe_good} с задержкой до {PROBE_GOOD_LATENCY_MS} мс"
        elif probe_fast:
            good_part = f", из них {probe_fast} быстрых"
        probe_line = (f"**Контрольная проверка:** "
                      f"{probe_ok} конфигов подтверждены реальным подключением из России{good_part}. "
                      f"Подтверждённые идут первыми; непроверенные добавляются, только если "
                      f"подтверждённых не хватает "
                      f"(цель — не меньше {status.get('probe_target', PROBE_TARGET_MIN)}, "
                      f"минимум — {probe_floor}).\n\n")

    block = f"""{start}
{msk_line}

{ru_line}{probe_line}Проверка повторяется каждые 2 часа — в клиенте достаточно нажать «Обновить».

| # | Протокол | Сервер | Задержка | Страна | Название |
|---|---|---|---|---|---|
{table}
{end}"""
    text = text[: text.index(start)] + block + text[text.index(end) + len(end):]
    write_text_file(readme, text)


# ---------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Проверка VPN-конфигов через sing-box")
    ap.add_argument("--raw", default="configs/raw", help="папка с .txt ссылками")
    ap.add_argument("--out", default="output", help="папка для результатов")
    ap.add_argument("--singbox", default=shutil.which("sing-box") or "sing-box", help="путь к sing-box")
    ap.add_argument("--extra", action="append", default=[], metavar="FILE",
                    help="дополнительный файл со ссылками (можно несколько)")
    ap.add_argument("--max-test", type=int, default=400,
                    help="стартовый бюджет проверки (совместимость; основной лимит — --max-test-hard)")
    ap.add_argument("--sample-seed", type=int, default=0,
                    help="зерно выборки: 0 — по текущему 2-часовому окну")
    ap.add_argument("--chunk", type=int, default=3000,
                    help="размер порции: после каждой проверяем, набралась ли цель")
    ap.add_argument("--max-test-hard", type=int, default=40000,
                    help="жёсткий предел проверок за прогон (0 — весь пул)")
    ap.add_argument("--time-budget", type=float, default=3000,
                    help="секунд на проверку конфигов, дальше публикуем что есть")
    ap.add_argument("--max-results", type=int, default=200, help="сколько рабочих оставить")
    ap.add_argument("--per-host", type=int, default=3, help="макс. проверок на один хост:порт")
    ap.add_argument("--workers", type=int, default=16, help="параллельных проверок")
    ap.add_argument("--timeout", type=float, default=8.0, help="таймаут проверки, сек")
    ap.add_argument("--allow-insecure", action="store_true", help="не отбрасывать конфиги без проверки TLS")
    ap.add_argument("--dry-run", action="store_true", help="только разобрать ссылки, без сети")
    ap.add_argument("--readme", default="README.md", help="README для авто-таблицы (пустая строка — отключить)")
    ap.add_argument("--repo", default="", help="owner/repo для ссылок")
    ap.add_argument("--headers", default="configs/sub-headers.txt",
                    help="файл с шапкой подписки (#profile-title и т.п.)")
    ap.add_argument("--sub-file", default="",
                    help="куда писать подписку целиком (например, checked_wl.txt)")
    ap.add_argument("--previous", default="",
                    help="status.json прошлого прогона: рабочие конфиги сохраняются")
    ap.add_argument("--ru-check", choices=("off", "check-host"), default="off",
                    help="проверять TCP-доступность из РФ через check-host.net")
    ap.add_argument("--ru-node", default=DEFAULT_RU_NODE,
                    help="узел check-host.net в России")
    ap.add_argument("--ru-workers", type=int, default=3,
                    help="параллельных запросов к check-host.net")
    ap.add_argument("--ru-max", type=int, default=120,
                    help="сколько новых хостов проверять из РФ за прогон")
    ap.add_argument("--ru-ttl", type=float, default=6,
                    help="часов, сколько действителен результат РФ-проверки")
    ap.add_argument("--ru-pause", type=float, default=0.0,
                    help="пауза между заявками к check-host.net, сек")
    ap.add_argument("--ru-fetch-workers", type=int, default=6,
                    help="параллельных запросов результатов к check-host.net")
    args = ap.parse_args(argv)

    raw_dir = Path(args.raw)
    out_dir = Path(args.out)
    readme_path = Path(args.readme) if args.readme else None

    log("== Сбор ссылок ==")
    raw_links, failed_urls = collect_links(raw_dir, args.extra)
    log(f"  найдено строк-ссылок: {len(raw_links)} (источников с ошибкой: {len(failed_urls)})")

    configs: list[Config] = []
    bad = 0
    insecure = 0
    for link, src in raw_links:
        cfg = parse_link(link)
        if cfg is None:
            bad += 1
            continue
        if cfg.insecure and not args.allow_insecure:
            insecure += 1
            continue
        cfg.source = src
        configs.append(cfg)

    configs = dedupe(configs)
    configs = cap_per_host(configs, limit=args.per_host)
    log(f"  разобрано: {len(configs)} уникальных (битых: {bad}, отброшено небезопасных TLS: {insecure})")

    if args.dry_run:
        by_proto: dict[str, int] = {}
        for c in configs:
            by_proto[c.protocol] = by_proto.get(c.protocol, 0) + 1
        log("  по протоколам: " + ", ".join(f"{k}={v}" for k, v in sorted(by_proto.items())))
        if configs:
            log("  пример outbound:\n" + json.dumps(configs[0].outbound, ensure_ascii=False, indent=2))
        return 0

    headers: list[str] = []
    if args.headers:
        hp = Path(args.headers)
        if hp.exists():
            headers = [ln.rstrip() for ln in hp.read_text(encoding="utf-8-sig").splitlines() if ln.strip()]
        else:
            log(f"  ! нет файла заголовков: {hp}")
    sub_file = Path(args.sub_file) if args.sub_file else None
    ru_stats: dict[str, Any] | None = None

    known: list[Config] = []
    if args.previous:
        pp = Path(args.previous)
        if pp.exists():
            try:
                prev = json.loads(pp.read_text(encoding="utf-8-sig"))
                for item in prev.get("results", []):
                    c = parse_link(str(item.get("link") or ""))
                    if c and (args.allow_insecure or not c.insecure):
                        c.source = str(item.get("source") or "")
                        known.append(c)
            except (OSError, json.JSONDecodeError):
                pass
            known = dedupe(known)
            log(f"  рабочих из прошлого прогона: {len(known)}")

    if not configs and not known:
        log("Нет конфигов для проверки — выхожу.")
        write_outputs(out_dir, [], 0, len(raw_links), failed_urls, readme_path, args.repo,
                      headers, sub_file)
        return 0

    singbox = args.singbox
    if not (Path(singbox).exists() or shutil.which(singbox)):
        log(f"! sing-box не найден: {singbox}")
        return 2

    # Известные рабочие проверяем всегда. Остальной пул идём порциями: как
    # только набралось 200 публикуемых адресов и минимум 50 проверенных —
    # завершаем прогон. Если нет — продолжаем до конца пула (или лимита
    # времени), чтобы не публиковать недобор.
    known_keys = {c.key for c in known}
    pool = [c for c in configs if c.key not in known_keys]
    seed = args.sample_seed or int(time.time() // 7200)
    pool_all = sample_by_source(pool, len(pool), seed)
    hard = args.max_test_hard if args.max_test_hard > 0 else len(pool_all)
    sample = (known + pool_all)[: max(len(known), hard)]
    log(f"  доступно к проверке: {len(sample)} (известных {len(known)}, "
        f"новых {len(pool_all)} из {len(configs)})")

    limit = max(0, args.max_results)
    probe_cache_path = out_dir / "data" / "probe_cache.json"

    def unique_endpoints(items: list[dict[str, Any]]) -> int:
        return len({f"{r['host']}:{r['port']}" for r in items})

    def probe_ready() -> int:
        recs = load_probe_working(probe_cache_path, time.time(), args.allow_insecure)
        return len({f"{r['host']}:{r['port']}" for r in recs})

    started = time.time()
    alive: list[dict[str, Any]] = []
    done = 0
    chunk = max(1, args.chunk)
    log(f"== Проверка порциями по {chunk} (workers={args.workers}, "
        f"timeout={args.timeout}s, всего {len(sample)}) ==")

    with tempfile.TemporaryDirectory(prefix="vpncheck-") as tmp:
        workdir = Path(tmp)
        start = 0
        while start < len(sample):
            if time.time() - started > args.time_budget:
                log(f"! лимит времени {args.time_budget:.0f} с исчерпан на "
                    f"{done} проверках — публикую что есть")
                break
            batch = sample[start:start + chunk]
            base = start
            start += len(batch)
            with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
                futures = {
                    pool.submit(test_one, cfg, singbox, workdir, args.timeout, base + i): cfg
                    for i, cfg in enumerate(batch)
                }
                for fut in as_completed(futures):
                    cfg = futures[fut]
                    done += 1
                    try:
                        res = fut.result()
                    except Exception as exc:  # noqa: BLE001
                        res = {"ok": False, "error": str(exc)}
                    if res.get("ok"):
                        alive.append({
                            "key": cfg.key,
                            "protocol": cfg.protocol,
                            "host": cfg.host,
                            "port": cfg.port,
                            "name": cfg.name,
                            "source": cfg.source,
                            "latency_ms": res["latency_ms"],
                            "country": res.get("country", ""),
                            "exit_ip": res.get("exit_ip", ""),
                            "link": cfg.link,
                        })
                    if done % 250 == 0 or done == len(sample):
                        log(f"  {done}/{len(sample)} · рабочих: {len(alive)}")
            uniq = unique_endpoints(alive)
            ready = probe_ready()
            log(f"== После {done}: рабочих {len(alive)} ({uniq} адресов), "
                f"подтверждено {ready} (пол {PROBE_FLOOR_MIN}) ==")
            # Небольшой запас над 200: часть адресов отсеет проверка из РФ.
            if uniq >= limit + 25 and ready >= PROBE_TARGET_MIN:
                log("== Цель достигнута — завершаю прогон досрочно ==")
                break

    alive.sort(key=lambda r: (country_rank(r.get("country", "")),
                              r["latency_ms"] or 10**9))
    probe_stats = apply_probe_cache(alive, probe_cache_path)
    if probe_stats["checked"]:
        log(f"== Дополнительная проверка: работает {probe_stats['ok']}, "
            f"не работает {probe_stats['false']} из {probe_stats['checked']} ==")
    # Проверяющий включён: возвращаем в пул конфиги, которые подтвердились,
    # но облако в этот раз не перепроверило (иначе они тихо выпадают).
    if probe_stats.get("online"):
        seen = {r["key"] for r in alive}
        extra = 0
        for rec in load_probe_working(probe_cache_path, time.time(), args.allow_insecure):
            if rec["key"] in seen:
                continue
            rec["probe"] = True
            alive.append(rec)
            seen.add(rec["key"])
            extra += 1
        if extra:
            probe_stats["ok"] += extra
            probe_stats["checked"] += extra
            log(f"  + из дополнительной проверки добавлено {extra} рабочих конфигов, "
                "которые облако не перепроверило")
    # Подтверждённые конфиги идут первыми, но не вытесняют остальные:
    # цель — минимум PROBE_TARGET_MIN, остальные места занимает облако.
    probe_stats["mode"] = "mixed" if probe_stats.get("ok") else "off"
    if probe_stats.get("ok"):
        log(f"== Дополнительная проверка: {probe_stats['ok']} рабочих "
            f"(цель {PROBE_TARGET_MIN}); остальные места — облачные ==")

    if args.ru_check != "off" and alive:
        cache_path = out_dir / "data" / "ru_cache.json"
        cache: dict[str, Any] = {}
        if cache_path.exists():
            try:
                loaded = json.loads(cache_path.read_text(encoding="utf-8-sig"))
                if isinstance(loaded, dict):
                    cache = loaded
            except (OSError, json.JSONDecodeError):
                cache = {}

        now_ts = time.time()
        ttl = max(0.0, args.ru_ttl) * 3600
        pending: list[str] = []
        for r in alive:
            key = f"{r['host']}:{r['port']}"
            item = cache.get(key)
            if (isinstance(item, dict) and isinstance(item.get("ts"), (int, float))
                    and now_ts - item["ts"] < ttl):
                r["ru_tcp"] = bool(item.get("ok"))
            else:
                pending.append(key)
        pending = list(dict.fromkeys(pending))[: max(0, args.ru_max)]

        log(f"== Проверка из РФ ({args.ru_check}, {args.ru_node}): "
            f"новых {len(pending)}, остальное из кэша ==")
        results, ch_stats = ru_tcp_check(
        pending, args.ru_node, workers=args.ru_workers,
        pause=args.ru_pause, fetch_workers=args.ru_fetch_workers)
        for r in alive:
            key = f"{r['host']}:{r['port']}"
            val = results.get(key)
            if val is not None:
                r["ru_tcp"] = val
                cache[key] = {"ok": val, "ts": now_ts}
            elif "ru_tcp" not in r:
                r["ru_tcp"] = None

        verified = sum(1 for r in alive if r.get("ru_tcp") is True)
        blocked = sum(1 for r in alive if r.get("ru_tcp") is False)
        unknown = sum(1 for r in alive if r.get("ru_tcp") is None)
        ru_stats = {
            "ok": verified,
            "checked": verified + blocked,
            "unknown": unknown,
            "submitted": int(ch_stats.get("submitted", 0)),
            "resolved": int(ch_stats.get("resolved", 0)),
            "targets": int(ch_stats.get("targets", 0)),
            "errors": list(ch_stats.get("errors", []))[:5],
        }
        log(f"  РФ: подтверждено {verified}, закрыто {blocked}, без ответа {unknown} "
            f"(заявок {ch_stats.get('submitted', 0)} из {ch_stats.get('targets', 0)}, "
            f"ответов {ch_stats.get('resolved', 0)})")
        for err in (ch_stats.get("errors") or [])[:3]:
            log(f"    ! {err}")

        cache = {k: v for k, v in cache.items()
                 if isinstance(v, dict) and isinstance(v.get("ts"), (int, float))
                 and now_ts - v["ts"] < 24 * 3600}
        if len(cache) > 6000:
            cache = dict(sorted(cache.items(), key=lambda kv: kv[1]["ts"], reverse=True)[:6000])
        write_text_file(cache_path,
                        json.dumps(cache, ensure_ascii=False, indent=1, sort_keys=True))

    alive.sort(key=lambda r: (
        0 if r.get("probe") is True else 1 if r.get("probe") is None else 2,
        0 if r.get("ru_tcp") is True else 1 if r.get("ru_tcp") is None else 2,
        country_rank(r.get("country", "")),
        r["latency_ms"] or 10**9,
    ))
    # Кандидаты для дополнительной проверки: все живые конфиги, а не только
    # опубликованные 200 — иначе не набрать 100 подтверждённых.
    # Живых за один облачный прогон мало, поэтому копим их между прогонами:
    # конфиг, который был жив час назад, всё ещё может открываться.
    cand_path = out_dir / "data" / "candidates.txt"
    ever_path = out_dir / "data" / "alive_ever.txt"
    probe_data = read_json_dict(probe_cache_path)

    ever: dict[str, str] = {}
    if ever_path.exists():
        for line in ever_path.read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if not line.startswith(SCHEMES):
                continue
            cfg = parse_link(line)
            if cfg is None:
                continue
            # Заведомо мёртвые (две неудачи подряд после реального подключения)
            # не возвращаем в пул: они занимали в нём почти все места и не давали
            # проверять новые кандидаты. Если оживут, облако снова их найдёт.
            item = probe_data.get(cfg.key)
            if (isinstance(item, dict) and not item.get("ok")
                    and int(item.get("fails") or 0) >= PROBE_FAILS_TO_DEMOTE):
                continue
            ever.setdefault(cfg.key, line)
    # Текущие живые — в начало, затем накопленные ранее. Старые в конце,
    # поэтому при переполнении списка выпадают именно они.
    merged: dict[str, str] = {}
    for r in alive:
        merged.setdefault(r["key"], r["link"])
    # Рабочие, подтверждённые дополнительной проверкой, всегда возвращаем
    # в пул, даже если подтверждение старше окна публикации: иначе они
    # тихо выпадают и больше никогда не перепроверяются. Оживут — обновятся,
    # нет — понизятся после двух неудач.
    now_pool = time.time()
    for key, item in probe_data.items():
        if not isinstance(item, dict) or not item.get("ok"):
            continue
        if int(item.get("fails") or 0) >= PROBE_FAILS_TO_DEMOTE:
            continue
        its = item.get("ts")
        if not isinstance(its, (int, float)) or now_pool - float(its) >= PROBE_TRUE_TTL_HOURS * 3600:
            continue
        ilat = item.get("latency_ms")
        if isinstance(ilat, (int, float)) and ilat > PROBE_FLOOR_LATENCY_MS:
            continue
        ilink = str(item.get("link") or "").strip()
        if ilink:
            merged.setdefault(key, ilink)
    for key, line in ever.items():
        if len(merged) >= ALIVE_EVER_LIMIT:
            break
        merged.setdefault(key, line)
    write_text_file(ever_path, ("\n".join(merged.values()) + "\n") if merged else "")

    prev_cand: list[tuple[str, str]] = []
    if cand_path.exists():
        for line in cand_path.read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if not line.startswith(SCHEMES):
                continue
            cfg = parse_link(line)
            if cfg is None:
                continue
            # Дважды не открывшиеся не держим в пуле вечно: они забивали
            # почти все 6000 мест, и новые живые конфиги не попадали в
            # проверку. Такие ссылки вернутся через ротацию сырых кандидатов,
            # а если оживут — облако снова добавит их в пул.
            item = probe_data.get(cfg.key)
            if (isinstance(item, dict) and not item.get("ok")
                    and int(item.get("fails") or 0) >= PROBE_FAILS_TO_DEMOTE):
                continue
            prev_cand.append((cfg.key, line))
    prev_cand.sort(key=lambda kv: 0 if (
        isinstance(probe_data.get(kv[0]), dict)
        and probe_data[kv[0]].get("ok")) else 1)
    for key, line in prev_cand:
        if len(merged) >= CANDIDATES_LIMIT:
            break
        merged.setdefault(key, line)
    # Облачных живых конфигов конечно, и без ротации дополнительная проверка
    # упирается в одни и те же ссылки. Добираем остаток перемешанным полным
    # набором сырых кандидатов: порядок меняется раз в час, поэтому за сутки
    # узел перебирает заметно больше разных серверов.
    if len(merged) < CANDIDATES_LIMIT and configs:
        rng = random.Random(int(time.time() // 3600))
        rotation = list(configs)
        rng.shuffle(rotation)
        for cfg in rotation:
            if len(merged) >= CANDIDATES_LIMIT:
                break
            merged.setdefault(cfg.key, cfg.link)
    cand_links = list(merged.values())[:CANDIDATES_LIMIT]
    write_text_file(cand_path, ("\n".join(cand_links) + "\n") if cand_links else "")

    def endpoint(r: dict[str, Any]) -> str:
        return f"{r['host']}:{r['port']}"

    def take_unique(items: list[dict[str, Any]], count: int,
                    used: set[str]) -> list[dict[str, Any]]:
        """Берёт не больше count конфигов, по одному на каждый host:port."""
        out: list[dict[str, Any]] = []
        for r in items:
            if len(out) >= count:
                break
            ep = endpoint(r)
            if ep in used:
                continue
            used.add(ep)
            out.append(r)
        return out

    # 1) Сначала — конфиги, которые реально открылись из России. Если их
    #    больше, чем мест в подписке, лишние просто ждут в кэше: живой
    #    конфиг полезнее непроверенного, поэтому подтверждённые занимают
    #    все свободные места, а непроверенные добираются только при нехватке.
    #    Сортируем по задержке, а не по стране: пользователю важнее быстрый
    #    сервер. Один host:port — один слот.
    probe_cap = limit
    floor_cap = min(limit, PROBE_FLOOR_MIN)
    used_ep: set[str] = set()
    confirmed = [r for r in alive if r.get("probe") is True]
    confirmed.sort(key=lambda r: (
        r["probe_latency_ms"] if isinstance(r.get("probe_latency_ms"), (int, float)) else 10**9,
        r["latency_ms"] or 10**9,
    ))
    fast = [r for r in confirmed
            if isinstance(r.get("probe_latency_ms"), (int, float))
            and r["probe_latency_ms"] <= PROBE_MAX_LATENCY_MS]
    picked = take_unique(fast, probe_cap, used_ep)
    fast_count = len(picked)
    if len(picked) < floor_cap:
        # Нижний порог: если быстрых мало, добираем рабочими, но более
        # медленными — лучше 50 живых, чем 24 и 176 облачных.
        picked += take_unique(confirmed, floor_cap - len(picked), used_ep)
    if len(picked) < limit:
        # Подтверждённые, которые медленнее «быстрых», всё равно открылись
        # из России — они лучше облачного резерва.
        picked += take_unique(confirmed, limit - len(picked), used_ep)
    probe_count = len(picked)
    probe_pending_count = 0
    # 2) Остаток — непроверенные из России (probe=None). Известно мёртвые
    #    (probe=False: две неудачи подряд после реального подключения)
    #    в подписку больше не попадают — именно они давали «200 конфигов»,
    #    из которых работала четверть. Непроверенные честнее: их ещё не
    #    отбраковали, и они могут открыться.
    if len(picked) < limit:
        need = limit - len(picked)
        picked_keys = {r["key"] for r in picked}
        pending = [r for r in alive
                   if r.get("probe") is None and r.get("ru_tcp") is not False
                   and r["key"] not in picked_keys]
        pending += load_pending_candidates(cand_path, probe_data, picked_keys)
        pending.sort(key=lambda r: (
            country_rank(r.get("country", "")),
            r["latency_ms"] or 10**9,
        ))
        before = len(picked)
        picked += take_unique(pending, need, used_ep)
        probe_pending_count = len(picked) - before
    # 3) Запасной вариант, только если непроверенных не хватило: облачные,
    #    которых узел проверки ещё не забраковал. Последними, чтобы не терять 200.
    if len(picked) < limit:
        need = limit - len(picked)
        rest = [r for r in alive if r.get("probe") is not False
                and r.get("ru_tcp") is not False]
        picked += take_unique(rest, need, used_ep)
    alive = picked
    # В статусе показываем, сколько проверенных попало именно в подписку.
    probe_stats["ok"] = probe_count
    probe_stats["fast"] = fast_count
    probe_stats["pending"] = probe_pending_count
    probe_stats["good"] = sum(
        1 for r in picked
        if isinstance(r.get("probe_latency_ms"), (int, float))
        and r["probe_latency_ms"] <= PROBE_GOOD_LATENCY_MS
    )
    probe_stats["floor"] = PROBE_FLOOR_MIN
    if alive and probe_count < PROBE_FLOOR_MIN:
        log(f"  ! подтверждённых {probe_count} из пола {PROBE_FLOOR_MIN}: "
            "дополнительная проверка продолжит искать")
    elif alive and fast_count < PROBE_TARGET_MIN:
        log(f"  ! быстрых {fast_count} из цели {PROBE_TARGET_MIN}: "
            f"подтверждённых {probe_count}, остальное место доберут облачные")
    for i, r in enumerate(alive, 1):
        pretty = f"{country_label(r.get('country', ''))} | Без помех №{i}"
        r["name"] = pretty
        r["link"] = rename_link(r["link"], pretty)
    log(f"== Готово за {time.time() - started:.0f} c: рабочих {len(alive)} ==")
    by_src: dict[str, int] = {}
    for r in alive:
        by_src[r.get("source", "?")] = by_src.get(r.get("source", "?"), 0) + 1
    if by_src:
        log("  по источникам: " + ", ".join(f"{k}={v}" for k, v in
                                           sorted(by_src.items(), key=lambda kv: -kv[1])[:6]))
    by_country: dict[str, int] = {}
    for r in alive:
        code = (r.get("country") or "?").strip().upper() or "?"
        by_country[code] = by_country.get(code, 0) + 1
    if by_country:
        log("  по странам: " + ", ".join(f"{k}={v}" for k, v in
                                        sorted(by_country.items(), key=lambda kv: -kv[1])[:8]))

    write_outputs(out_dir, alive, done, len(raw_links), failed_urls, readme_path, args.repo,
                  headers, sub_file, ru_stats, probe_stats)
    log(f"  записано: {out_dir / 'links.txt'}, {out_dir / 'sub' / 'all.txt'}"
        + (f", {sub_file}" if sub_file else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
