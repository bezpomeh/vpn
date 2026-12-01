"""Локальная проверка подписки через сеть пользователя.

Запускается на домашнем ПК по расписанию (см. README), проверяет конфиги
из `checked_wl.txt` реальным подключением через локальный SOCKS-вход sing-box
(TUN и системный прокси не используются) и складывает результат в
`output/data/local_cache.json`.

Облачный прогон (`scripts/check.py`) читает этот файл как дополнительный
сигнал: конфиг, который реально открылся из домашней сети, поднимается выше;
конфиг, который не открылся, опускается в конец. Когда ПК выключен, файл
просто устаревает по TTL и подписка собирается как раньше.

Запуск:
    python scripts/local_probe.py
    python scripts/local_probe.py --max 40 --no-push      # быстрый тест
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check import NO_WINDOW, Config, parse_link, test_one, write_text_file  # noqa: E402


def log(msg: str) -> None:
    line = f"[{datetime.now().strftime('%d.%m %H:%M:%S')}] {msg}"
    if sys.stdout is not None:
        print(line, flush=True)
    if _LOG_PATH is not None:
        try:
            _LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            if _LOG_PATH.exists() and _LOG_PATH.stat().st_size > 1_000_000:
                _LOG_PATH.write_text("", encoding="utf-8")
            with open(_LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass


_LOG_PATH: Path | None = None


def git(repo: Path, *args: str) -> tuple[int, str]:
    proc = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True,
        encoding="utf-8", errors="replace", creationflags=NO_WINDOW,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def pull(repo: Path) -> None:
    code, out = git(repo, "pull", "--rebase", "--autostash", "--quiet", "origin", "main")
    if code != 0:
        log(f"git pull не удался: {out.strip()[:200]}")
        git(repo, "rebase", "--abort")


def push_cache(repo: Path, rel_path: str) -> None:
    """Коммитит и пушит только файл кэша. Ветку не трогает, если изменений нет."""
    git(repo, "add", rel_path)
    code, _ = git(repo, "diff", "--cached", "--quiet")
    if code == 0:
        log("изменений в кэше нет, коммит не нужен")
        return
    stamp = datetime.now().strftime("%d.%m %H:%M")
    git(repo, "commit", "-m", f"chore: локальная проверка {stamp} [skip ci]")
    for attempt in range(1, 4):
        pull(repo)
        code, out = git(repo, "push", "origin", "main")
        if code == 0:
            log(f"кэш отправлен в GitHub (попытка {attempt})")
            return
        log(f"push не прошёл (попытка {attempt}): {out.strip()[:200]}")
        time.sleep(10)
    log("! не удалось отправить кэш, попробуем в следующий раз")


def load_subscription(path: Path) -> list[Config]:
    if not path.exists():
        log(f"нет файла подписки: {path}")
        return []
    configs: list[Config] = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        cfg = parse_link(line)
        if cfg is not None:
            configs.append(cfg)
    return configs


def find_singbox(explicit: str | None, repo: Path) -> str | None:
    if explicit:
        return explicit if Path(explicit).exists() else None
    local = repo / "tools" / "sing-box.exe"
    if local.exists():
        return str(local)
    for name in ("sing-box.exe", "sing-box"):
        from shutil import which
        found = which(name)
        if found:
            return found
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Локальная проверка подписки через свою сеть")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent),
                    help="корень репозитория")
    ap.add_argument("--sub", default="checked_wl.txt", help="файл подписки")
    ap.add_argument("--singbox", default=None, help="путь к sing-box.exe")
    ap.add_argument("--workers", type=int, default=12, help="параллельных проверок")
    ap.add_argument("--timeout", type=float, default=6.0, help="таймаут проверки, сек")
    ap.add_argument("--max", type=int, default=0, help="проверить не больше N первых конфигов")
    ap.add_argument("--keep-hours", type=float, default=24.0,
                    help="сколько часов хранить результаты в кэше")
    ap.add_argument("--no-push", action="store_true", help="не коммитить и не пушить")
    ap.add_argument("--no-pull", action="store_true", help="не делать git pull перед проверкой")
    args = ap.parse_args(argv)

    started = time.time()
    global _LOG_PATH
    repo = Path(args.repo).resolve()
    _LOG_PATH = repo / "work" / "local_probe.log"
    out_dir = repo / "output"
    cache_path = out_dir / "data" / "local_cache.json"
    rel_cache = cache_path.relative_to(repo).as_posix()

    singbox = find_singbox(args.singbox, repo)
    if not singbox:
        log(f"не найден sing-box (положите его в {repo / 'tools' / 'sing-box.exe'})")
        return 2

    if not args.no_pull:
        pull(repo)

    cache: dict[str, dict[str, object]] = {}
    if cache_path.exists():
        try:
            loaded = json.loads(cache_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                cache = {k: v for k, v in loaded.items() if isinstance(v, dict)}
        except (OSError, json.JSONDecodeError):
            cache = {}
    prev_ok = {k for k, v in cache.items() if v.get("ok")}
    prev_newest = max(
        (v["ts"] for v in cache.values() if isinstance(v.get("ts"), (int, float))),
        default=0.0,
    )

    configs = load_subscription(repo / args.sub)
    if not configs:
        log("подписка пуста — проверять нечего")
        return 1
    if args.max > 0:
        configs = configs[: args.max]
    log(f"проверяю {len(configs)} конфигов через сеть пользователя")

    results: dict[str, dict[str, object]] = {}
    ok_count = 0
    with tempfile.TemporaryDirectory(prefix="local_probe_") as tmp, \
            ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        workdir = Path(tmp)
        futures = {
            pool.submit(test_one, cfg, singbox, workdir, args.timeout, idx): cfg
            for idx, cfg in enumerate(configs)
        }
        done = 0
        for fut in as_completed(futures):
            cfg = futures[fut]
            done += 1
            try:
                res = fut.result()
            except Exception as exc:  # noqa: BLE001
                res = {"ok": False, "error": str(exc)}
            ok = bool(res.get("ok"))
            ok_count += 1 if ok else 0
            # Считаем неудачи подряд: антивирус или разовый сбой сети не должны
            # сразу помечать рабочий конфиг мёртвым (см. LOCAL_FAILS_TO_DEMOTE).
            prev = cache.get(cfg.key) or cache.get(cfg.where)
            if ok:
                fails = 0
            elif isinstance(prev, dict) and prev.get("ok") is False:
                fails = int(prev.get("fails") or 0) + 1
            else:
                fails = 1
            # Ключ — отпечаток самого конфига, а не host:port: разные конфиги
            # на одном адресе (другие SNI/путь/ключи) должны проверяться отдельно.
            results[cfg.key] = {
                "ok": ok,
                "fails": fails,
                "ts": round(time.time(), 1),
                "latency_ms": res.get("latency_ms"),
                "country": res.get("country") or "",
            }
            if done % 50 == 0 or done == len(configs):
                log(f"  {done}/{len(configs)} · рабочих {ok_count}")

    cache.update(results)

    cutoff = time.time() - args.keep_hours * 3600
    cache = {
        k: v for k, v in cache.items()
        if isinstance(v.get("ts"), (int, float)) and v["ts"] >= cutoff
    }
    write_text_file(cache_path, json.dumps(cache, ensure_ascii=False, indent=1, sort_keys=True))

    log(f"готово за {time.time() - started:.0f} c: рабочих {ok_count} из {len(configs)}, "
        f"в кэше {len(cache)} записей")

    # Коммитим не каждый прогон: только когда изменился набор рабочих конфигов
    # или кэш давно не обновлялся (чтобы TTL в облаке не считал его протухшим).
    new_ok = {k for k, v in cache.items() if v.get("ok")}
    changed = new_ok != prev_ok
    stale = time.time() - prev_newest > 6 * 3600
    if args.no_push:
        return 0
    if changed or stale:
        push_cache(repo, rel_cache)
    else:
        log("набор рабочих конфигов не изменился — коммит пропускаю")
    return 0


if __name__ == "__main__":
    sys.exit(main())
