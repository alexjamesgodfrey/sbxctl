#!/usr/bin/env bash
# Neovim with your config: installs the pinned version if missing, makes vim/vi point at it,
# installs the config the broker uploaded (a copy of ~/.config/nvim on the broker host), and
# restores plugins from lazy-lock.json in the background. Safe to rerun; never fails the boot.
set -uo pipefail
v="${SBX_NVIM_VERSION:?}"
if [ "$(nvim --version 2>/dev/null | head -1)" != "NVIM v$v" ]; then
  echo "[sbx] installing neovim $v"
  rm -rf /opt/nvim && mkdir -p /opt/nvim
  curl -fsSL "https://github.com/neovim/neovim/releases/download/v$v/nvim-linux-$(uname -m | sed s/aarch64/arm64/).tar.gz" \
    | tar -xz -C /opt/nvim --strip-components=1 || { echo "[sbx] warning: neovim install failed"; exit 0; }
fi
for n in nvim vim vi; do ln -sf /opt/nvim/bin/nvim "/usr/local/bin/$n"; done
git config --global core.editor nvim
grep -q 'EDITOR=nvim' /root/.bashrc 2>/dev/null || printf 'export EDITOR=nvim VISUAL=nvim\nalias vim=nvim\n' >> /root/.bashrc

if [ -s /run/sbx/nvim-config.tgz.b64 ]; then
  rm -rf /root/.config/nvim.new && mkdir -p /root/.config/nvim.new
  base64 -d /run/sbx/nvim-config.tgz.b64 | tar -xz -C /root/.config/nvim.new \
    && rm -rf /root/.config/nvim && mv /root/.config/nvim.new /root/.config/nvim \
    && echo "[sbx] nvim config installed"
  rm -f /run/sbx/nvim-config.tgz.b64
  # Plugins live in ~/.local/share/nvim and persist in the snapshot; restore to the lockfile.
  (nvim --headless "+Lazy! restore" +qa >/var/log/nvim-plugins.log 2>&1 \
     && echo "[sbx] nvim plugins ready" >>/var/log/nvim-plugins.log) &
fi
