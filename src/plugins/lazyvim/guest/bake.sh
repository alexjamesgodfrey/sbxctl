# Neovim's plugins install in the background after the boot: an image taken in the middle of that
# would hold half of them.
for _ in $(seq 1 600); do pgrep -f 'nvim --headless' >/dev/null || break; sleep 1; done
rm -rf /root/.local/state/nvim/shada /root/.local/state/nvim/swap /root/.local/state/nvim/undo
exit 0
