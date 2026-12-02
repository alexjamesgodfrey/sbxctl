# /// script
# requires-python = ">=3.11"
# dependencies = ["modal==1.6.2"]
# ///
"""Throwaway probe: does runtime="vm" keep what sbx relies on (egress header injection, sidecars,
filesystem snapshots), and does Docker work and survive a snapshot?"""

import sys
import time

import modal
import modal.experimental

app = modal.App.lookup("sbx-probe", create_if_missing=True)
image = modal.Image.debian_slim(python_version="3.12").apt_install(
    "curl", "procps", "iproute2", "dnsutils", "docker.io", "ca-certificates", "jq"
)
side_image = modal.Image.debian_slim(python_version="3.12")
with modal.enable_output():
    side_image.build(app)


def run(sb, cmd, timeout=300):
    p = sb.exec("bash", "-lc", cmd, timeout=timeout)
    out, err = p.stdout.read(), p.stderr.read()
    p.wait()
    return p.returncode, out.strip(), err.strip()


def show(label, res):
    rc, out, err = res
    print(f"\n### {label} (rc={rc})")
    if out:
        print(out[-2500:])
    if err:
        print("[stderr]", err[-1200:])
    sys.stdout.flush()


DOCKERD = ("mkdir -p /var/log; (dockerd >/var/log/dockerd.log 2>&1 &); "
           "for i in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 0.5; done; "
           "docker info 2>&1 | grep -E 'Storage Driver|Cgroup|Server Version|Kernel|ERROR|WARN' ; tail -5 /var/log/dockerd.log")

policy = modal.experimental.OutboundPolicy().with_header_replacement(
    domain="api.github.com", headers={"Authorization": "Bearer $GITHUB_TOKEN"}, secret=modal.Secret.from_name("sbx-github")
)
t0 = time.time()
sb = modal.Sandbox.create(
    "sleep", "infinity", app=app, image=image, timeout=1200, runtime="vm", cpu=4, memory=8192,
    _experimental_outbound_policy=policy,
)
print("vm sandbox", sb.object_id, f"{time.time() - t0:.1f}s")
try:
    show("kernel / devices / fs", run(sb, "uname -a; id -un; ls -la /dev/net/tun 2>&1; df -h / | tail -1; "
                                          "touch /etc/resolv.conf && echo resolv-writable || echo resolv-readonly; cat /etc/resolv.conf; "
                                          "mount | grep -E ' / | /run ' ; env | grep -E '^MODAL' | cut -c1-60"))
    try:
        t = time.time()
        sb._experimental_sidecars.create("python3", "-m", "http.server", "9000", "--bind", "0.0.0.0", name="probe", image=side_image)
        time.sleep(4)
        show(f"sidecar ({time.time() - t:.1f}s)", run(sb, "getent hosts probe; curl -s -o /dev/null -w '%{http_code}\\n' --max-time 3 http://probe:9000/"))
    except Exception as e:  # noqa: BLE001
        print("\n### sidecar FAILED:", type(e).__name__, str(e)[:400])
    show("egress header injection (host)", run(sb, "curl -s --max-time 15 -H 'Authorization: Bearer placeholder' https://api.github.com/user | jq -r .login"))
    t = time.time()
    show("dockerd", run(sb, DOCKERD))
    show(f"hello-world ({time.time() - t:.1f}s)", run(sb, "docker run --rm hello-world 2>&1 | head -4"))
    show("container egress + injection", run(sb, "docker run --rm curlimages/curl -s --max-time 15 -H 'Authorization: Bearer placeholder' https://api.github.com/user 2>&1 | grep -E 'login|message|curl' | head -3"))
    show("published port", run(sb, "docker run -d --name web -p 127.0.0.1:8088:80 nginx:alpine >/dev/null 2>&1; sleep 3; "
                                   "curl -s -o /dev/null -w '%{http_code}\\n' http://127.0.0.1:8088/; docker ps --format '{{.Names}} {{.Status}}'"))
    t = time.time()
    run(sb, "docker stop web >/dev/null; pkill dockerd; sleep 2; sync")
    snap = sb.snapshot_filesystem(timeout=600)
    print(f"\nsnapshot {snap.object_id} in {time.time() - t:.1f}s")
finally:
    sb.terminate()

t = time.time()
sb2 = modal.Sandbox.create("sleep", "infinity", app=app, image=snap, timeout=600, runtime="vm", cpu=4, memory=8192)
print("restored", sb2.object_id, f"{time.time() - t:.1f}s")
try:
    show("dockerd after restore", run(sb2, DOCKERD))
    show("images + stopped container survive", run(sb2, "docker images --format '{{.Repository}}:{{.Tag}}'; docker ps -a --format '{{.Names}} {{.Status}}'; "
                                                        "docker start web >/dev/null && sleep 2 && curl -s -o /dev/null -w '%{http_code}\\n' http://127.0.0.1:8088/"))
finally:
    sb2.terminate()
    try:
        modal.experimental.image_delete(snap.object_id)
    except Exception as e:  # noqa: BLE001
        print("could not delete snapshot:", e)
