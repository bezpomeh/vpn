#!/data/data/com.termux/files/usr/bin/sh
# Автозапуск проверки на ТВ-приставке. Кладётся в ~/.termux/boot/start.sh
# (Termux:Boot должен быть установлен и хотя бы раз открыт).
export TZ=Europe/Moscow
export PATH="$PREFIX/bin:$PATH"

termux-wake-lock 2>/dev/null || true
mkdir -p "$PREFIX/var/run/sshd"
pgrep -f "[s]shd" >/dev/null 2>&1 || sshd 2>/dev/null || true

cd "$HOME/vpn-checker" 2>/dev/null || exit 0
mkdir -p work

while true; do
    # Спим до ближайшего :55 (облако собирает подписку в :17 чётных часов).
    now=$(date +%s)
    target=$(date -d "$(date +%Y-%m-%d) $(date +%H):55:00" +%s 2>/dev/null || echo 0)
    if [ "$target" -le "$now" ]; then
        target=$((target + 3600))
    fi
    # Если date -d не сработал — простой часовой интервал.
    [ "$target" -gt "$now" ] || target=$((now + 3600))
    sleep $((target - now))

    # 4 воркера и 10 с: на armv7l 6 воркеров и 6 с дают ложные «не работает».
    # --lenient: одиночный таймаут на приставке не понижает рабочий конфиг.
    python scripts/local_probe.py \
        --singbox "$HOME/vpn-checker/tools/sing-box" \
        --workers 4 --timeout 10 --max 600 --lenient --retry-ok \
        >> work/local_probe_cron.log 2>&1 || true
done
