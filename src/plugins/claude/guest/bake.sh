# Claude's own state is one sandbox's, and whoever used it there: a sign-in, conversations, an
# install's identity. What stays is what configures it, which a setup script may have written;
# anything else in ~/.claude goes, also what a later Claude starts keeping there.
if [ -d /root/.claude ]; then
  find /root/.claude -mindepth 1 -maxdepth 1 \
    ! -name settings.json ! -name sbx-mcp.json ! -name CLAUDE.md ! -name plugins ! -name skills ! -name commands ! -name agents \
    -exec rm -rf {} + || exit 1
fi
# Of ~/.claude.json only the MCP servers stay; the boot step writes the rest anew.
if [ -f /root/.claude.json ]; then
  jq '{mcpServers: (.mcpServers // {})}' /root/.claude.json > /root/.claude.json.tmp && mv /root/.claude.json.tmp /root/.claude.json \
    || rm -f /root/.claude.json /root/.claude.json.tmp /root/.claude/sbx-mcp.json
fi
exit 0
