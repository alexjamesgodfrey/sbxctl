# /// script
# requires-python = ">=3.11"
# dependencies = ["modal==1.6.2"]
# ///
"""Throwaway probe: what OIDC identity does an sbx edge sidecar get? (claims only, never the token)"""

import json

import modal

app = modal.App.lookup("sbx", create_if_missing=True)
img = modal.Image.debian_slim(python_version="3.12")
img.build(app)

DUMP = r"""
import base64, json, os, time
tok = os.environ.get("MODAL_IDENTITY_TOKEN", "")
f = os.environ.get("MODAL_IDENTITY_TOKEN_FILE")
p = tok.split(".")[1] if tok.count(".") == 2 else ""
claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))) if p else {}
print(json.dumps({"claims": claims, "lifetime_s": claims.get("exp", 0) - claims.get("iat", 0),
                  "token_file": f, "token_file_exists": bool(f and os.path.exists(f))}))
"""

sb = modal.Sandbox.create("sleep", "300", app=app, image=img, timeout=300)
try:
    sc = sb._experimental_sidecars.create("sleep", "300", name="edge", image=img, include_oidc_identity_token=True)
    p = sc.exec("python3", "-c", DUMP)
    print(json.dumps(json.loads(p.stdout.read()), indent=1))
finally:
    sb.terminate()
