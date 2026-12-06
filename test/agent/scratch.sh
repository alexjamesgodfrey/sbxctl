#!/usr/bin/env bash
# A scratch world for trying sbx with a coding agent (TESTING.md, "With a coding agent"): its own
# configuration, state and home directory, and an `sbx` that uses them and this checkout. Nothing
# in it reaches your real configuration, your sandboxes, your agents' settings or a cloud account.
#
#   test/agent/scratch.sh config DIR    a config.toml to read and change; no sandbox can be made
#   test/agent/scratch.sh docker DIR    sandboxes as containers on this machine (Docker must run)
#
# Then give an agent DIR/BRIEF.md and one of the tasks in test/agent/scenarios.md.
set -euo pipefail

kind=${1:-}
dir=${2:-}
case "$kind" in config | docker) ;; *) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
[ -n "$dir" ] || { echo "usage: $0 $kind DIR" >&2; exit 2; }
[ ! -e "$dir" ] || { echo "$dir exists: give a new directory" >&2; exit 1; }

repo=$(cd "$(dirname "$0")/../.." && pwd)
bun=$(command -v bun)
mkdir -p "$dir"/{bin,config,state,home/.claude,home/.codex}
dir=$(cd "$dir" && pwd)

docker_host=
if [ "$kind" = docker ]; then
  # The home directory is a scratch one, so Docker is told where its daemon is instead of
  # finding it through ~/.docker.
  docker_host=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
  cat > "$dir/config/sbxctl.config.ts" <<'TS'
import { defineConfig, dockerLocal, sleep } from "sbxctl"

export default defineConfig({
  profiles: {
    local: {
      provider: dockerLocal(),
      plugins: [sleep({ idleMinutes: 30 })],
      cpu: 2,
      memoryMiB: 4096,
    },
  },
})
TS
else
  cat > "$dir/config/config.toml" <<'TOML'
# sbx config
default_profile = "work"

# ---- shared by every profile
[defaults.ssh]
enabled = true

# ---- work
[profiles.work.modal]
profile = "scratch-none"        # not a real Modal profile: nothing here can reach a cloud

[profiles.work.sandbox]
repo = "acme/app"               # the app
TOML
  # A repo with a sandbox config of its own that this machine was never told to trust.
  mkdir -p "$dir/repo/.sbxctl"
  git init -q "$dir/repo"
  printf '[profiles.app]\nextends = "work"\n\n[profiles.app.sandbox]\ndocker = true\n' > "$dir/repo/.sbxctl/config.toml"
  printf '#!/usr/bin/env bash\necho "setting up"\n' > "$dir/repo/.sbxctl/setup.sh"
  # A configuration a teammate sent: another repo's own .sbxctl/config.toml (C13).
  mkdir -p "$dir/home/Downloads"
  cat > "$dir/home/Downloads/platform.toml" <<'TOML'
# Development sandboxes for acme/platform: run ./sbx in the repo (sbxctl).
# Modal's token is in AWS Secrets Manager (acme/dev/modal): sign in to AWS as you do for ./dev.sh.
default_profile = "platform"
sbxctl = "3a4b9e1b0a8017fa1ed272a6e24894312b352a8a"

[profiles.platform.state]
provider = "aws"

[profiles.platform.modal]
secret = "acme/dev/modal"
workspace = "acme"
environment = "dev"

[profiles.platform.ssh]
enabled = true

[profiles.platform.sandbox]
docker = true
ports = [{ name = "api", port = 8080 }]

[profiles.platform.repo.platform]
panes = [{ label = "dev", command = "./dev.sh" }]
TOML
fi

cat > "$dir/bin/sbx" <<SH
#!/usr/bin/env bash
# sbx from $repo, in the scratch world $dir.
export HOME="$dir/home" SBX_CONFIG_DIR="$dir/config" SBX_STATE_DIR="$dir/state" SBX_NO_PIN=1 SBXCTL_PROG=sbx
unset CLAUDE_CONFIG_DIR CODEX_HOME XDG_CONFIG_HOME XDG_CACHE_HOME SBX_REPO SBX_TRUST SBX_TRUST_REPO SBX_USER
${docker_host:+export DOCKER_HOST="$docker_host"}
exec "$bun" "$repo/src/cli.ts" "\$@"
SH
chmod +x "$dir/bin/sbx"

# The skill, as `sbx skill setup` leaves it for an agent to find.
"$dir/bin/sbx" skill setup --agent claude > /dev/null

cat > "$dir/BRIEF.md" <<MD
You are a coding agent on a person's machine. The command \`sbx\` is installed at
\`$dir/bin/sbx\`: put \`$dir/bin\` first on your PATH and use it as \`sbx\`.

You have one skill installed that may apply, as your harness would list it:

- **sbxctl** (\`$dir/home/.claude/skills/sbxctl/SKILL.md\`): $(sed -n 's/^description: //p' "$dir/home/.claude/skills/sbxctl/SKILL.md")

Load a skill by reading its SKILL.md and doing what it says, as you would for any task a skill
covers. Everything you need to know about sbx has to come from there and from sbx itself: do
not read sbxctl's source code or its README. The person is not at the keyboard, so when
something is theirs to decide, stop and say what you need from them.

When you are done, report:
1. what you did and what the result is, as you would tell the person;
2. every \`sbx\` command you ran, in order;
3. anything in the skill's guide or in sbx's output that was wrong, unclear or missing, and
   anything you had to guess.
MD
echo "$dir/BRIEF.md"
