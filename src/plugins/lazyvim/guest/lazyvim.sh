#!/usr/bin/env bash
# LazyVim: installs the pinned Neovim and lazygit if missing, makes vim/vi and lg point at them,
# installs the config the broker uploaded (a copy of ~/.config/nvim on the broker host) or, when
# there is none and the sandbox has no config yet, LazyVim's starter, and installs the plugins in
# the background. Safe to rerun; never fails the boot.
set -uo pipefail
v="${SBX_NVIM_VERSION:?}"; g="${SBX_LAZYGIT_VERSION:?}"
arch=$(uname -m | sed s/aarch64/arm64/)
if [ "$(nvim --version 2>/dev/null | head -1)" != "NVIM v$v" ]; then
  echo "[sbx] installing neovim $v"
  rm -rf /opt/nvim && mkdir -p /opt/nvim
  curl -fsSL "https://github.com/neovim/neovim/releases/download/v$v/nvim-linux-$arch.tar.gz" \
    | tar -xz -C /opt/nvim --strip-components=1 || { echo "[sbx] warning: neovim install failed"; exit 0; }
fi
for n in nvim vim vi; do ln -sf /opt/nvim/bin/nvim "/usr/local/bin/$n"; done
if ! lazygit --version 2>/dev/null | grep -q "version=$g,"; then
  echo "[sbx] installing lazygit $g"
  curl -fsSL "https://github.com/jesseduffield/lazygit/releases/download/v$g/lazygit_${g}_linux_$arch.tar.gz" \
    | tar -xz -C /usr/local/bin lazygit || echo "[sbx] warning: lazygit install failed"
fi
# A command, not an alias: it is there in every shell and for every person's account.
ln -sf /usr/local/bin/lazygit /usr/local/bin/lg
git config --global core.editor nvim
grep -q 'EDITOR=nvim' /root/.bashrc 2>/dev/null || printf 'export EDITOR=nvim VISUAL=nvim\nalias vim=nvim\n' >> /root/.bashrc

# Plugins live in ~/.local/share/nvim and persist in the snapshot. Two nvims installing plugins
# at once break each other's clones, so this one holds a lock that the editor pane waits for
# (index.ts). It is taken here, before this script returns, and let go when the install ends,
# however it ends.
plugins() {  # $1: the Lazy command
  exec 9>/run/sbx/nvim-plugins.lock
  flock 9 2>/dev/null || true
  (nvim --headless "+Lazy! $1" +qa >/var/log/nvim-plugins.log 2>&1 9>&- \
     && echo "[sbx] nvim plugins ready" >>/var/log/nvim-plugins.log) &
  exec 9>&-
}

if [ -s /run/sbx/nvim-config.tgz.b64 ]; then
  rm -rf /root/.config/nvim.new && mkdir -p /root/.config/nvim.new
  base64 -d /run/sbx/nvim-config.tgz.b64 | tar -xz -C /root/.config/nvim.new \
    && rm -rf /root/.config/nvim && mv /root/.config/nvim.new /root/.config/nvim \
    && echo "[sbx] nvim config installed"
  rm -f /run/sbx/nvim-config.tgz.b64
  plugins restore   # to the config's lazy-lock.json
elif [ ! -e /root/.config/nvim ]; then
  mkdir -p /root/.config
  git clone -q --depth 1 https://github.com/LazyVim/starter /root/.config/nvim \
    && rm -rf /root/.config/nvim/.git && echo "[sbx] LazyVim starter config installed" && plugins install
fi
