# Codex's own state is one sandbox's, and whoever used it there: a sign-in, conversations,
# memories, an install's identity. What stays is what configures it (the boot step writes
# config.toml anew); anything else in ~/.codex goes, also what a later Codex starts keeping there.
if [ -d /root/.codex ]; then
  find /root/.codex -mindepth 1 -maxdepth 1 \
    ! -name config.toml ! -name AGENTS.md ! -name skills ! -name prompts ! -name rules \
    -exec rm -rf {} + || exit 1
fi
exit 0
