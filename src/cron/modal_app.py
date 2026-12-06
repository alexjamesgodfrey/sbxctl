"""
Made by `sbx cron setup`: one Modal function that runs `sbx wake --due` for one profile every
minute. Everything about it is in JOB, which sbx fills in; change it by running `sbx cron setup`
again, and take it away with `sbx cron rm`.
"""
import base64
import json
import os
import subprocess

import modal

JOB = json.loads(base64.b64decode("__SBX_JOB__"))
ROOT = "/opt/sbx"

app = modal.App(JOB["app"])

if modal.is_local():
    image = modal.Image.debian_slim(python_version="3.12").apt_install("git", "curl", "unzip", "ca-certificates", "openssh-client")
    image = image.run_commands(*JOB["install"])
    if JOB.get("source"):
        image = image.add_local_dir(
            JOB["source"],
            "/opt/sbxctl",
            copy=True,
            ignore=["node_modules", ".git", ".dev", ".venv", "dist", "site", "test", "experiments", "infra", "docs", "**/__pycache__"],
        ).run_commands("cd /opt/sbxctl && bun install --frozen-lockfile --production")
    # Last, and not copied into a layer: a changed configuration builds nothing again.
    image = image.add_local_dir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "bundle"), ROOT)
else:
    image = modal.Image.debian_slim()


@app.function(
    image=image,
    schedule=modal.Cron("* * * * *"),
    secrets=[modal.Secret.from_name(name) for name in JOB["secrets"]],
    timeout=1500,
    max_containers=1,
    # A new container for each run, with a new identity token: one kept warm would go on
    # presenting the token it started with after that has run out.
    scaledown_window=2,
)
def tick():
    # Without what Modal sets in its own containers: sbx talks to Modal from here as it does from
    # anyone's machine, with the profile's token, and not through this container's own socket.
    env = {key: value for key, value in os.environ.items() if not key.startswith("MODAL_")}
    env.update({key: value.replace("$ROOT", ROOT) for key, value in JOB["env"].items()})
    env["SBX_STATE_DIR"] = "/tmp/sbx-state"
    env["HOME"] = "/root"
    if JOB.get("role_arn"):
        # AWS takes Modal's word for who this function is, and gives it the role's credentials.
        token = os.environ.get("MODAL_IDENTITY_TOKEN")
        if not token:
            raise RuntimeError("Modal gave this function no identity token (MODAL_IDENTITY_TOKEN): it cannot sign in to AWS")
        try:
            claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
            import time

            left = int((claims.get("exp", 0) - time.time()) / 60)
            print(f"sbx: signing in to AWS as {claims.get('sub')}, for {JOB['role_arn']} (Modal's token is good for {left} more minutes)", flush=True)
        except Exception:
            pass
        path = "/tmp/modal-identity-token"
        with open(path, "w") as file:
            file.write(token)
        env.update(AWS_ROLE_ARN=JOB["role_arn"], AWS_WEB_IDENTITY_TOKEN_FILE=path, AWS_ROLE_SESSION_NAME="sbx-cron")
        if JOB.get("region"):
            env.update(AWS_REGION=JOB["region"], AWS_DEFAULT_REGION=JOB["region"])
    done = subprocess.run(JOB["command"], env=env, cwd=ROOT)
    if done.returncode != 0:
        raise RuntimeError(f"sbx wake --due exited {done.returncode}: its lines above say why")
