"""`sbx aws-setup`: give a profile AWS access with no stored keys.

In the target account (reached with a local AWS profile that can change IAM):
  1. register Modal's OIDC issuer (oidc.modal.com) once per account;
  2. create or update the role `sbx-<modal profile>-<modal environment>`, trusting only containers in
     this profile's Modal workspace, environment and app (the edge sidecar uses its OIDC token);
  3. attach the managed policies (default AdministratorAccess).
Idempotent: rerunning brings the trust policy and attachments back in line.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile

ISSUER = "oidc.modal.com"


def _say(msg: str) -> None:
    print(f"sbx: {msg}", file=sys.stderr, flush=True)


def _aws(aws_profile: str, *args: str, check: bool = True) -> dict | str:
    r = subprocess.run(["aws", *args, "--profile", aws_profile, "--output", "json"],
                       capture_output=True, text=True, check=False)
    if check and r.returncode != 0:
        raise SystemExit(f"aws {' '.join(args[:2])} failed: {r.stderr.strip()[:400]}")
    if r.returncode != 0:
        return r.stderr
    return json.loads(r.stdout) if r.stdout.strip() else {}


def modal_workspace_id(cfg: dict) -> str:
    env = {**os.environ, "MODAL_PROFILE": cfg["modal"]["profile"]}
    r = subprocess.run([sys.executable, "-m", "modal", "token", "info"], capture_output=True, text=True, env=env, check=False)
    m = re.search(r"\((ac-[A-Za-z0-9]+)\)", r.stdout)
    if not m:
        raise SystemExit(f"couldn't read the Modal workspace id for profile {cfg['modal']['profile']}: {r.stderr.strip()[:300]}")
    return m.group(1)


def trust_subjects(workspace_id: str, environment: str, app: str) -> list[str]:
    """The identity-token subjects that may assume the role.

    Modal changed the subject format: SDKs up to Python 1.6.2 issue `...:sandbox_id:<id>:...`;
    Python 1.7.0+ and the JS SDK 0.12.0+ issue `...:sandbox_name:<name>:container_name:<name>:...`.
    Both are trusted, so an SDK upgrade doesn't cut AWS access. The newer format names the
    container, so it is limited to the `edge` sidecar of a workspace sandbox (`ws-<name>`)."""
    base = f"modal:workspace_id:{workspace_id}:environment_name:{environment}:app_name:{app}"
    return [f"{base}:sandbox_id:*", f"{base}:sandbox_name:ws-*:container_name:edge:container_id:*"]


def trust_policy(account: str, workspace_id: str, environment: str, app: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "SbxEdgeSidecarsOnly",
            "Effect": "Allow",
            "Principal": {"Federated": f"arn:aws:iam::{account}:oidc-provider/{ISSUER}"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{ISSUER}:aud": ISSUER},
                "StringLike": {f"{ISSUER}:sub": trust_subjects(workspace_id, environment, app)},
            },
        }],
    }


def setup(cfg: dict, aws_profile: str, policy_arns: list[str], role_name: str) -> None:
    policy_arns = policy_arns or ["arn:aws:iam::aws:policy/AdministratorAccess"]
    role_name = role_name or f"sbx-{cfg['modal']['profile']}-{cfg['modal']['environment']}"
    ident = _aws(aws_profile, "sts", "get-caller-identity")
    account = ident["Account"]
    workspace_id = modal_workspace_id(cfg)
    _say(f"AWS account {account} as {ident['Arn']}; Modal workspace {workspace_id} ({cfg['modal']['profile']}/{cfg['modal']['environment']})")

    providers = _aws(aws_profile, "iam", "list-open-id-connect-providers")["OpenIDConnectProviderList"]
    provider_arn = f"arn:aws:iam::{account}:oidc-provider/{ISSUER}"
    if any(p["Arn"] == provider_arn for p in providers):
        _say(f"OIDC provider {ISSUER} already registered")
    else:
        _aws(aws_profile, "iam", "create-open-id-connect-provider", "--url", f"https://{ISSUER}",
             "--client-id-list", ISSUER, "--tags", "Key=purpose,Value=sbx-modal-sandboxes")
        _say(f"registered OIDC provider {ISSUER}")

    policy = trust_policy(account, workspace_id, cfg["modal"]["environment"], cfg["modal"]["app"])
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(policy, f)
        doc = f.name
    try:
        existing = _aws(aws_profile, "iam", "get-role", "--role-name", role_name, check=False)
        if isinstance(existing, dict) and "Role" in existing:
            _aws(aws_profile, "iam", "update-assume-role-policy", "--role-name", role_name, "--policy-document", f"file://{doc}")
            role_arn = existing["Role"]["Arn"]
            _say(f"role {role_name} exists; trust policy brought up to date")
        else:
            out = _aws(aws_profile, "iam", "create-role", "--role-name", role_name, "--max-session-duration", "3600",
                       "--assume-role-policy-document", f"file://{doc}",
                       "--description", f"sbx profile {cfg['profile']}: Modal {cfg['modal']['profile']}/{cfg['modal']['environment']}, app {cfg['modal']['app']}",
                       "--tags", "Key=purpose,Value=sbx-modal-sandboxes", f"Key=sbx-profile,Value={cfg['profile']}")
            role_arn = out["Role"]["Arn"]
            _say(f"created role {role_name}")
    finally:
        os.unlink(doc)
    for arn in policy_arns:
        _aws(aws_profile, "iam", "attach-role-policy", "--role-name", role_name, "--policy-arn", arn)
    _say(f"attached {', '.join(a.rsplit('/', 1)[-1] for a in policy_arns)}")

    print(f"""
Add to ~/.config/sbx/config.toml (if it isn't there):

[profiles.{cfg['profile']}.aws]
enabled = true
role_arn = "{role_arn}"
region = "{cfg['aws']['region']}"
""")
