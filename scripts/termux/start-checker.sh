#!/data/data/com.termux/files/usr/bin/sh
# Автозапуск проверки на ТВ-приставке. Кладётся в ~/.termux/boot/start.sh
# (Termux:Boot должен быть установлен и хотя бы раз открыт).
#
# Обмен данными идёт через GitHub, а не через Cloudflare: с этой приставки
# workers.dev отдаёт ~0,3 КБ/с, а raw.githubusercontent.com — ~1,3 МБ/с.
# Данные лежат в двух служебных ветках, чтобы не засорять main и не растить
# историю: каждая ветка — один коммит без родителя, который перезаписывается.
#   pool  — живые кандидаты от облачного прогона (пишет GitHub Actions)
#   local — кэш домашней проверки и «пульс» (пишет эта приставка)
export TZ=Europe/Moscow
export PATH="$PREFIX/bin:$PATH"

termux-wake-lock 2>/dev/null || true
mkdir -p "$PREFIX/var/run/sshd"
pgrep -f "[s]shd" >/dev/null 2>&1 || sshd 2>/dev/null || true

cd "$HOME/vpn-checker" 2>/dev/null || exit 0
mkdir -p work output/data

RAW="https://raw.githubusercontent.com/bezpomeh/vpn"
LOCAL_BRANCH="local"
POOL_BRANCH="pool"
INDEX="work/.data-index"

log() {
    echo "[$(date '+%d.%m %H:%M:%S')] $*"
}

sync_from_github() {
    # Кандидаты от последнего облачного прогона.
    curl -fsS "$RAW/$POOL_BRANCH/output/data/candidates.txt" \
        -o output/data/candidates.txt.tmp \
        && mv output/data/candidates.txt.tmp output/data/candidates.txt \
        || rm -f output/data/candidates.txt.tmp

    # После перехода на ветки файлов может не быть — забираем прошлый кэш,
    # чтобы не потерять уже подтверждённые домашние конфиги.
    if [ ! -s output/data/local_cache.json ]; then
        curl -fsS "$RAW/$LOCAL_BRANCH/output/data/local_cache.json" \
            -o output/data/local_cache.json.tmp \
            && mv output/data/local_cache.json.tmp output/data/local_cache.json \
            || rm -f output/data/local_cache.json.tmp
    fi
    if [ ! -s output/data/local_heartbeat.json ]; then
        curl -fsS "$RAW/$LOCAL_BRANCH/output/data/local_heartbeat.json" \
            -o output/data/local_heartbeat.json.tmp \
            && mv output/data/local_heartbeat.json.tmp output/data/local_heartbeat.json \
            || rm -f output/data/local_heartbeat.json.tmp
    fi
}

# Один коммит без истории: ветка не растёт, репозиторий не пухнет.
push_data() {
    [ -s output/data/local_cache.json ] || return 0
    rm -f "$INDEX"
    GIT_INDEX_FILE="$INDEX" git read-tree --empty || return 0
    GIT_INDEX_FILE="$INDEX" git add -f \
        output/data/local_cache.json output/data/local_heartbeat.json || return 0
    tree=$(GIT_INDEX_FILE="$INDEX" git write-tree) || return 0
    commit=$(printf 'data: local cache %s\n' "$(date -u +%FT%TZ)" \
        | git commit-tree "$tree") || return 0
    if git push -f --quiet origin "$commit:refs/heads/$LOCAL_BRANCH"; then
        log "данные отправлены в GitHub ($LOCAL_BRANCH)"
    else
        log "! не удалось отправить данные в GitHub"
    fi
    rm -f "$INDEX"
}

last_hash=""
last_push=0
while true; do
    # Код обновляем из main, данные — из служебных веток.
    git pull --rebase --autostash --quiet origin main 2>/dev/null || true
    sync_from_github

    # Непрерывный цикл вместо одного запуска в час: бесплатные конфиги живут
    # часы, и чем быстрее перебираем кандидатов, тем больше успеваем подтвердить.
    # Подтверждённые освежаются первыми, свежие пропускаются.
    # 4 воркера и 10 с: на armv7l 6 воркеров и 6 с дают ложные «не работает».
    # --lenient: одиночный таймаут на приставке не понижает рабочий конфиг.
    python scripts/local_probe.py \
        --singbox "$HOME/vpn-checker/tools/sing-box" \
        --workers 4 --timeout 10 --max 400 --lenient --retry-ok \
        --no-pull --no-push \
        >> work/local_probe_cron.log 2>&1 || true

    # Пушим, когда набор рабочих изменился, но не чаще раза в 5 минут,
    # и в любом случае раз в 30 минут — чтобы «пульс» не устаревал.
    if [ -s output/data/local_cache.json ]; then
        hash=$(md5sum output/data/local_cache.json | cut -d' ' -f1)
        now=$(date +%s)
        if [ "$hash" != "$last_hash" ] || [ $((now - last_push)) -ge 1800 ]; then
            push_data
            last_hash="$hash"
            last_push=$now
        fi
    fi
    sleep 180
done
