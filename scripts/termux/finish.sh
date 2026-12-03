#!/data/data/com.termux/files/usr/bin/bash
# Завершение настройки: git по deploy-ключу, автозапуск, первый тест.
set -u
export TZ=Europe/Moscow
REPO_DIR="$HOME/vpn-checker"
cd "$REPO_DIR" || exit 1

mkdir -p "$HOME/.ssh" "$HOME/.termux/boot"
chmod 700 "$HOME/.ssh"
cat > "$HOME/.ssh/config" <<'CFG'
Host github.com
  HostName github.com
  User git
  IdentityFile ~/.ssh/github_vpn
  IdentitiesOnly yes
  StrictHostKeyChecking accept-new
CFG
chmod 600 "$HOME/.ssh/config"

git remote set-url origin git@github.com:bezpomeh/vpn.git
git config user.name "vontar-x3"
git config user.email "vontar-x3@users.noreply.github.com"

echo "== git auth =="
ssh -T git@github.com 2>&1 | tail -n 2 || true

cp scripts/termux/start-checker.sh "$HOME/.termux/boot/start.sh"
chmod +x "$HOME/.termux/boot/start.sh" scripts/termux/*.sh

echo "== первый тест (10 конфигов, без push) =="
python scripts/local_probe.py \
    --singbox "$HOME/vpn-checker/tools/sing-box" \
    --workers 4 --max 10 --no-push

echo "== готово =="
