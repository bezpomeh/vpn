"""Дополнительная проверка подписки через внешнюю сеть.

Запускается на отдельном узле по расписанию (см. README), проверяет конфиги
из `checked_wl.txt` реальным подключением через локальный SOCKS-вход sing-box
(TUN и системный прокси не используются) и складывает результат в
`output/data/probe_cache.json`.

Облачный прогон (`scripts/check.py`) читает этот файл как дополнительный
сигнал: конфиг, который реально открылся из внешней сети, поднимается выше;
конфиг, который не открылся, опускается в конец. Когда узел выключен, файл
просто устаревает по TTL и подписка собирается как раньше.

Запуск:
    python scripts/probe.py
    python scripts/probe.py --max 40 --no-push      # быстрый тест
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

from check import (  # noqa: E402
    PROBE_FAILS_TO_DEMOTE, PROBE_FLOOR_MIN, PROBE_PUBLISH_FRESH_HOURS,
    PROBE_TARGET_MIN, NO_WINDOW, Config, parse_link, test_one, write_text_file,
)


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


def push_files(repo: Path, rel_paths: list[str]) -> None:
    """Коммитит и пушит только указанные файлы. Ветку не трогает, если изменений нет."""
    for rel in rel_paths:
        git(repo, "add", rel)
    code, _ = git(repo, "diff", "--cached", "--quiet")
    if code == 0:
        log("изменений нет, коммит не нужен")
        return
    stamp = datetime.now().strftime("%d.%m %H:%M")
    git(repo, "commit", "-m", f"chore: дополнительная проверка {stamp} [skip ci]")
    for attempt in range(1, 4):
        pull(repo)
        code, out = git(repo, "push", "origin", "main")
        if code == 0:
            log(f"кэш отправлен в GitHub (попытка {attempt})")
            return
        log(f"push не прошёл (попытка {attempt}): {out.strip()[:200]}")
        time.sleep(10)
    log("! не удалось отправить кэш, попробуем в следующий раз")


def write_pulse(path: Path, working: int, checked: int) -> None:
    """Маленький файл-«пульс»: по нему облако понимает, что узел включён."""
    write_text_file(path, json.dumps(
        {"ts": round(time.time(), 1), "working": working, "checked": checked},
        ensure_ascii=False,
    ))


def pulse_ts(path: Path) -> float:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        return float(data.get("ts") or 0.0)
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return 0.0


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


def load_extra(paths: list[str] | tuple[str, ...], repo: Path) -> list[Config]:
    """Свежие RU-списки, которые облако проверить не может.

    Это снимки источников, недоступных GitHub Actions (например, hub.mos.ru):
    их обновляет дополнительная проверка. Без них такие конфиги вообще не
    попадают в пул кандидатов — облачный тест их просто не видит, а значит
    не может передать дальше на подтверждение.
    """
    out: list[Config] = []
    seen: set[str] = set()
    for raw in paths:
        path = Path(raw)
        if not path.is_absolute():
            path = repo / path
        if path.is_dir():
            files = sorted(path.glob("*.txt"))
        elif path.exists():
            files = [path]
        else:
            log(f"нет доп. списка: {path}")
            continue
        for file in files:
            try:
                text = file.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                cfg = parse_link(line)
                if cfg is None or cfg.key in seen:
                    continue
                seen.add(cfg.key)
                out.append(cfg)
    return out


def load_candidates(repo: Path, candidates_rel: str, sub_rel: str,
                    extra_paths: list[str] | tuple[str, ...] = ()) -> tuple[list[Config], str]:
    """Текущая подписка + живые кандидаты от облака + свежие RU-списки.

    Подписку ставим первой: именно её конфиги пользователи видят в клиенте,
    и именно их нужно перепроверять в первую очередь, а не только новые
    кандидаты. Раньше проверялись только кандидаты, поэтому опубликованные
    конфиги старели и выпадали непроверенными. Свежие RU-списки идут перед
    облачными кандидатами: их облако проверить не может, и без проверки
    здесь они не попадут в подписку вовсе.
    """
    subs = load_subscription(repo / sub_rel)
    extra = load_extra(extra_paths, repo)
    cands = load_subscription(repo / candidates_rel)
    seen: set[str] = set()
    out: list[Config] = []
    for cfg in subs + extra + cands:
        if cfg.key in seen:
            continue
        seen.add(cfg.key)
        out.append(cfg)
    return out, (f"подписка {len(subs)} + свежие списки {len(extra)} "
                 f"+ кандидаты {len(cands)}")


def urgency(cfg: Config, cache: dict, now: float,
            refresh_hours: float, retry_hours: float) -> int:
    """0 — свежий рабочий на освежение, 1 — старый рабочий на перепроверку,
    2 — новый кандидат, 3 — мёртвый на повтор, 9 — пропустить."""
    item = cache.get(cfg.key)
    if not isinstance(item, dict) or not isinstance(item.get("ts"), (int, float)):
        return 2
    age = now - float(item["ts"])
    if item.get("ok"):
        ok_ts = item.get("ok_ts")
        if not isinstance(ok_ts, (int, float)):
            ok_ts = float(item["ts"])
        # Только что проверяли — второй раз в ту же очередь не ставим.
        if age < refresh_hours * 3600:
            return 9
        # Старое подтверждение в подписку уже не попадает (окно
        # PROBE_PUBLISH_FRESH_HOURS), но адрес когда-то реально открывался
        # из этой сети — шансов у него больше, чем у неизвестного новичка.
        # Проверяем такие раньше новых, но не чаще retry_hours: если не
        # подтвердился, он понизится и уступит место остальным.
        if now - float(ok_ts) >= PROBE_PUBLISH_FRESH_HOURS * 3600:
            return 1 if age >= retry_hours * 3600 else 9
        # Свежие рабочие освежаем раньше всех: иначе поток новых кандидатов
        # вытесняет рабочие, их ok_ts стареет и они выпадают из подписки.
        return 0
    return 3 if age >= retry_hours * 3600 else 9


def count_fresh(cache: dict, now: float) -> int:
    """Сколько уникальных адресов реально работает сейчас (свежий успех)."""
    eps: set[str] = set()
    for v in cache.values():
        if not isinstance(v, dict) or not v.get("ok"):
            continue
        if int(v.get("fails") or 0) >= PROBE_FAILS_TO_DEMOTE:
            continue
        ok_ts = v.get("ok_ts")
        if not isinstance(ok_ts, (int, float)) or now - ok_ts >= PROBE_PUBLISH_FRESH_HOURS * 3600:
            continue
        cfg = parse_link(str(v.get("link") or ""))
        if cfg is not None:
            eps.add(cfg.where)
    return len(eps)


def find_singbox(explicit: str | None, repo: Path) -> str | None:
    if explicit:
        return explicit if Path(explicit).exists() else None
    # Windows-сборка лежит как sing-box.exe, Linux — без расширения.
    for name in ("sing-box.exe", "sing-box"):
        local = repo / "tools" / name
        if local.exists():
            return str(local)
    from shutil import which
    for name in ("sing-box.exe", "sing-box"):
        found = which(name)
        if found:
            return found
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Дополнительная проверка подписки")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent),
                    help="корень репозитория")
    ap.add_argument("--sub", default="checked_wl.txt", help="файл подписки (запасной источник)")
    ap.add_argument("--candidates", default="output/data/candidates.txt",
                    help="все живые конфиги от облачного прогона")
    ap.add_argument("--extra", action="append", default=[],
                    help="файл или каталог со свежими RU-списками (можно несколько)")
    ap.add_argument("--singbox", default=None, help="путь к sing-box.exe")
    ap.add_argument("--workers", type=int, default=12, help="параллельных проверок")
    ap.add_argument("--timeout", type=float, default=6.0, help="таймаут проверки, сек")
    ap.add_argument("--max", type=int, default=0, help="проверить не больше N конфигов")
    ap.add_argument("--refresh-hours", type=float, default=1.0,
                    help="как часто перепроверять рабочие конфиги")
    ap.add_argument("--retry-hours", type=float, default=12.0,
                    help="через сколько часов повторять нерабочие конфиги")
    ap.add_argument("--keep-hours", type=float, default=24.0,
                    help="сколько часов хранить результаты в кэше")
    ap.add_argument("--no-push", action="store_true", help="не коммитить и не пушить")
    ap.add_argument("--no-pull", action="store_true", help="не делать git pull перед проверкой")
    ap.add_argument("--lenient", action="store_true",
                    help="не понижать конфиг из-за неудачи (для слабого железа)")
    ap.add_argument("--retry-ok", action="store_true",
                    help="вторая попытка для конфигов, которые уже работали")
    args = ap.parse_args(argv)

    started = time.time()
    global _LOG_PATH
    repo = Path(args.repo).resolve()
    _LOG_PATH = repo / "work" / "probe.log"
    out_dir = repo / "output"
    cache_path = out_dir / "data" / "probe_cache.json"
    rel_cache = cache_path.relative_to(repo).as_posix()
    hb_path = out_dir / "data" / "probe_pulse.json"
    rel_hb = hb_path.relative_to(repo).as_posix()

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

    configs, source_name = load_candidates(repo, args.candidates, args.sub, args.extra)
    if not configs:
        log("нет ни кандидатов, ни подписки — проверять нечего")
        return 1
    sub_keys = {c.key for c in load_subscription(repo / args.sub)}

    now_ts = time.time()
    prev_hb = pulse_ts(hb_path)
    fresh_working = count_fresh(cache, now_ts)
    retry_hours = args.retry_hours
    if fresh_working < PROBE_FLOOR_MIN:
        # Пол не набран — ищем активнее: чаще повторяем мёртвых кандидатов.
        retry_hours = min(retry_hours, 3.0)
        log(f"подтверждено {fresh_working}, пол {PROBE_FLOOR_MIN} — "
            f"расширяю поиск: неудачные повторяю каждые {retry_hours:g} ч")
    elif fresh_working < PROBE_TARGET_MIN:
        # Пол уже есть, но до цели далеко — продолжаем искать чаще обычного.
        retry_hours = min(retry_hours, 4.0)
        log(f"подтверждено {fresh_working}, цель {PROBE_TARGET_MIN} — "
            f"продолжаю поиск: неудачные повторяю каждые {retry_hours:g} ч")
    queue = []
    for cfg in configs:
        u = urgency(cfg, cache, now_ts, args.refresh_hours, retry_hours)
        if cfg.key in sub_keys:
            item = cache.get(cfg.key)
            # Опубликованные конфиги перепроверяем каждый час: если конфиг
            # в подписке умер, узел проверки должен сказать об этом следующему
            # облачному прогону, а не оставлять его «рабочим» до истечения TTL.
            if (not isinstance(item, dict)
                    or not isinstance(item.get("ts"), (int, float))
                    or now_ts - float(item["ts"]) >= 3600):
                u = 0
        queue.append((u, cfg))
    todo = [cfg for u, cfg in sorted(queue, key=lambda x: x[0]) if u < 9]
    cached_ok = sum(1 for v in cache.values() if isinstance(v, dict) and v.get("ok"))
    log(f"кандидатов {len(configs)} ({source_name}), к проверке {len(todo)}, "
        f"рабочих в кэше {cached_ok}, свежих {fresh_working} "
        f"(цель {PROBE_TARGET_MIN}, пол {PROBE_FLOOR_MIN})")
    if not todo:
        log("всё свежее — проверять нечего")
        # Пульс пишем всегда: по нему облако понимает, что узел включён,
        # даже когда проверять нечего. --no-push отключает только git-пуш.
        write_pulse(hb_path, cached_ok, 0)
        if args.no_push:
            return 0
        if now_ts - prev_hb >= 1.5 * 3600:
            push_files(repo, [rel_hb])
        return 0
    if args.max > 0:
        todo = todo[: args.max]
    configs = todo
    log(f"проверяю {len(configs)} конфигов")

    results: dict[str, dict[str, object]] = {}
    ok_count = 0
    # Рабочие конфиги, которые уже подтверждались раньше: им даём вторую
    # попытку, если первая не удалась. На слабом железе одиночный таймаут —
    # обычное дело, а потерять свежесть рабочего конфига дорого. Повторяем
    # только свежие: у «залипших» с давним ok_ts шансов уже нет, а двойная
    # проверка каждого съедает половину прогона.
    retry_keys = {
        k for k, v in cache.items()
        if isinstance(v, dict) and v.get("ok")
        and isinstance(v.get("ok_ts"), (int, float))
        and now_ts - float(v["ok_ts"]) < PROBE_PUBLISH_FRESH_HOURS * 3600
    }

    def probe(cfg: Config, idx: int) -> dict[str, object]:
        res = test_one(cfg, singbox, workdir, args.timeout, idx, quick=True)
        if not res.get("ok") and args.retry_ok and cfg.key in retry_keys:
            res = test_one(cfg, singbox, workdir, args.timeout, idx, quick=True)
        return res

    with tempfile.TemporaryDirectory(prefix="probe_") as tmp, \
            ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        workdir = Path(tmp)
        futures = {
            pool.submit(probe, cfg, idx): cfg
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
            # сразу помечать рабочий конфиг мёртвым (см. PROBE_FAILS_TO_DEMOTE).
            prev = cache.get(cfg.key) or cache.get(cfg.where)
            prev = prev if isinstance(prev, dict) else {}
            prev_ok = bool(prev.get("ok"))
            prev_age = now_ts - float(prev.get("ts") or 0)
            latency = res.get("latency_ms")
            if latency is None and isinstance(prev.get("latency_ms"), (int, float)):
                latency = prev["latency_ms"]
            country = res.get("country") or str(prev.get("country") or "")
            prev_ok_ts = prev.get("ok_ts")
            if not isinstance(prev_ok_ts, (int, float)):
                prev_ok_ts = float(prev.get("ts") or 0) if prev_ok else 0.0
            if ok:
                fails = 0
                # Время последнего настоящего успеха. ts обновляется и при
                # неудаче, поэтому облако смотрит именно на ok_ts: старый
                # «работает» не должен попадать в подписку как свежий.
                ok_ts = round(time.time(), 1)
            elif args.lenient:
                # Слабое железо (armv7l) даёт ложные таймауты:
                # одну неудачу прощаем, но считаем её. Иначе конфиг никогда
                # не понижается, навсегда остаётся с приоритетом 0 и занимает
                # очередь, не давая проверять новых кандидатов.
                fails = int(prev.get("fails") or 0) + 1
                ok_ts = round(float(prev_ok_ts), 1)
                # Старое подтверждение уже не попадает в подписку (окно
                # PROBE_PUBLISH_FRESH_HOURS). Если оно ещё и не открылось,
                # не держим его «рабочим» и сразу освобождаем очередь.
                if time.time() - float(prev_ok_ts) >= PROBE_PUBLISH_FRESH_HOURS * 3600:
                    fails = max(fails, PROBE_FAILS_TO_DEMOTE)
            elif not prev or prev_age > retry_hours * 3600:
                fails = 1
                ok_ts = round(float(prev_ok_ts), 1)
            else:
                fails = int(prev.get("fails") or 0) + 1
                ok_ts = round(float(prev_ok_ts), 1)
            # «Рабочий» статус держим до двух неудач подряд: одна осечка
            # (ESET, обрыв Wi-Fi) не должна выкидывать конфиг из подписки.
            sticky = ok or (prev_ok and fails < PROBE_FAILS_TO_DEMOTE)
            # Ключ — отпечаток самого конфига, а не host:port: разные конфиги
            # на одном адресе (другие SNI/путь/ключи) должны проверяться отдельно.
            results[cfg.key] = {
                "ok": sticky,
                "fails": fails,
                "ts": round(time.time(), 1),
                "ok_ts": ok_ts,
                "latency_ms": latency,
                "country": country,
                # Ссылку храним, чтобы облако могло вернуть рабочий конфиг в
                # подписку, даже если не перепроверило его в этом прогоне.
                "link": cfg.link,
            }
            if done % 50 == 0 or done == len(configs):
                log(f"  {done}/{len(configs)} · рабочих {ok_count}")
            if done % 40 == 0 and done < len(configs):
                # Linux на узле может убить процесс в любой момент
                # (phantom process killer). Сохраняем прогресс порциями,
                # иначе результаты всего прогона теряются и кэш стареет.
                cache.update(results)
                write_text_file(
                    cache_path,
                    json.dumps(cache, ensure_ascii=False, indent=1, sort_keys=True),
                )
                write_pulse(
                    hb_path,
                    sum(1 for v in cache.values()
                        if isinstance(v, dict) and v.get("ok")),
                    done,
                )

    cache.update(results)

    cutoff = time.time() - args.keep_hours * 3600
    cache = {
        k: v for k, v in cache.items()
        if isinstance(v.get("ts"), (int, float)) and v["ts"] >= cutoff
    }
    write_text_file(cache_path, json.dumps(cache, ensure_ascii=False, indent=1, sort_keys=True))

    working = sum(1 for v in cache.values() if isinstance(v, dict) and v.get("ok"))
    fresh_after = count_fresh(cache, time.time())
    log(f"готово за {time.time() - started:.0f} c: рабочих в этом прогоне "
        f"{ok_count} из {len(configs)}, всего рабочих в кэше {working}, "
        f"свежих адресов {fresh_after} (цель {PROBE_TARGET_MIN}, пол {PROBE_FLOOR_MIN})")
    if fresh_after < PROBE_FLOOR_MIN:
        log(f"  ! до пола не хватает {PROBE_FLOOR_MIN - fresh_after} — поиск продолжится")
    elif fresh_after < PROBE_TARGET_MIN:
        log(f"  ! до цели не хватает {PROBE_TARGET_MIN - fresh_after} — продолжим искать")

    # Пульс пишем и при --no-push: транспорт к GitHub делает start-checker.sh,
    # а без свежего пульса облако считает проверяющий выключенным.
    write_pulse(hb_path, working, len(configs))
    if args.no_push:
        return 0

    # Коммитим, когда изменился набор рабочих конфигов или давно не обновлялся
    # «пульс» (по нему облако понимает, что узел включён).
    new_ok = {k for k, v in cache.items() if v.get("ok")}
    changed = new_ok != prev_ok
    hb_old = time.time() - prev_hb >= 1.5 * 3600
    if changed or hb_old:
        push_files(repo, [rel_cache, rel_hb])
    else:
        log("набор рабочих конфигов не изменился — коммит пропускаю")
    return 0


if __name__ == "__main__":
    sys.exit(main())
