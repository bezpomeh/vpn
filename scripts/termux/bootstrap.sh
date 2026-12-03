#!/data/data/com.termux/files/usr/bin/bash
# Первичная настройка Termux на ТВ-приставке (Vontar X3 и похожие, arm64).
# Запуск в Termux:
#   pkg install -y curl
#   curl -fsSL https://raw.githubusercontent.com/bezpomeh/vpn/main/scripts/termux/bootstrap.sh | bash
set -u

echo "== Termux bootstrap для проверки VPN-конфигов =="

pkg update -y || true
pkg install -y python curl git openssh net-tools || {
    echo "! Не удалось установить пакеты. Проверьте интернет и запустите ещё раз."
    exit 1
}

mkdir -p "$HOME/.ssh" "$PREFIX/var/run/sshd"
chmod 700 "$HOME/.ssh"

KEY_URL="https://raw.githubusercontent.com/bezpomeh/vpn/main/scripts/termux/authorized_keys"
KEY_URL_FALLBACK="https://cdn.jsdelivr.net/gh/bezpomeh/vpn@main/scripts/termux/authorized_keys"
tmpkey="$HOME/.ssh/authorized_keys.new"
if ! curl -fsSL --max-time 30 "$KEY_URL" -o "$tmpkey"; then
    curl -fsSL --max-time 30 "$KEY_URL_FALLBACK" -o "$tmpkey" || {
        echo "! Не удалось скачать ключ доступа. Проверьте интернет."
        exit 1
    }
fi
cat "$tmpkey" >> "$HOME/.ssh/authorized_keys" 2>/dev/null || cp "$tmpkey" "$HOME/.ssh/authorized_keys"
rm -f "$tmpkey"
sort -u "$HOME/.ssh/authorized_keys" > "$HOME/.ssh/authorized_keys.tmp" && \
    mv "$HOME/.ssh/authorized_keys.tmp" "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"

ssh-keygen -A >/dev/null 2>&1 || true
if ! pgrep -f "[s]shd" >/dev/null 2>&1; then
    sshd || echo "! sshd не запустился, попробуем ещё раз после перезапуска Termux"
fi

echo
echo "=================================================="
echo "Пользователь: $(whoami)"
echo "Архитектура:  $(uname -m)"
echo "IP-адреса:"
ifconfig 2>/dev/null | awk '/inet /{print "  " $2}' | grep -v '127.0.0.1' || true
echo "SSH: порт 8022"
echo "=================================================="
echo "Готово. Передайте эти данные на ПК."
