#!/data/data/com.termux/files/usr/bin/bash
# Установка репозитория и sing-box на приставке. Запускается с ПК по SSH.
set -u
export TZ=Europe/Moscow
REPO_DIR="$HOME/vpn-checker"
VER="1.14.7"

if [ ! -d "$REPO_DIR/.git" ]; then
    echo "== clone =="
    git clone https://github.com/bezpomeh/vpn.git "$REPO_DIR" || exit 1
else
    echo "== pull =="
    cd "$REPO_DIR" && git pull --rebase --autostash origin main || true
fi

cd "$REPO_DIR" || exit 1
mkdir -p tools work

ARCH="$(uname -m)"
case "$ARCH" in
    aarch64|arm64) SB="android-arm64" ;;
    armv7l|armv8l) SB="android-arm" ;;
    x86_64)        SB="android-amd64" ;;
    *)             SB="android-arm64" ;;
esac
echo "== arch: $ARCH, sing-box: $SB =="

if [ ! -x tools/sing-box ]; then
    URL="https://github.com/SagerNet/sing-box/releases/download/v${VER}/sing-box-${VER}-${SB}.tar.gz"
    TMP="${TMPDIR:-$PREFIX/tmp}"
    mkdir -p "$TMP"
    echo "== download $URL =="
    curl -fL --max-time 300 -o "$TMP/sb.tar.gz" "$URL" || {
        echo "! не скачался sing-box"; exit 1; }
    tar -xzf "$TMP/sb.tar.gz" -C "$TMP" || exit 1
    cp "$TMP/sing-box-${VER}-${SB}/sing-box" tools/sing-box || exit 1
    chmod +x tools/sing-box
    rm -rf "$TMP/sb.tar.gz" "$TMP/sing-box-${VER}-${SB}"
fi

tools/sing-box version | head -n 2

if [ ! -f "$HOME/.ssh/github_vpn" ]; then
    ssh-keygen -t ed25519 -N "" -f "$HOME/.ssh/github_vpn" -C "vontar-x3" >/dev/null
fi
echo "---DEPLOY_KEY---"
cat "$HOME/.ssh/github_vpn.pub"
echo "---END---"
