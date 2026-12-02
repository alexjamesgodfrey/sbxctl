# /// script
# requires-python = ">=3.11"
# dependencies = ["modal==1.6.2"]
# ///
"""Throwaway probe: can Modal sandboxes do what sbx needs?

1. t3 server starts under Modal's runtime
2. outbound policy header injection reaches the origin
3. how the main container reaches a sidecar, and whether sidecar env leaks into main
4. snapshot_filesystem round-trips files
"""

import json
import sys
import time

import modal
import modal.experimental

T3_VERSION = "0.1.10-nightly.20261116.4787"
MARK = "SIDECAR_CANARY_7f3a"

app = modal.App.lookup("sbx-probe", create_if_missing=True)

image = (
    modal.Image.debian_slim(python_version="3.12")
    .apt_install("git", "curl", "ca-certificates", "procps", "jq", "iproute2", "dnsutils")
    .run_commands(
        "curl -fsSL https://deb.nodesource.com/setup_24.x | bash -",
        "apt-get install -y nodejs",
        f"npm i -g t3@{T3_VERSION}",
    )
)
side_image = modal.Image.debian_slim(python_version="3.12")


def run(sb, cmd, timeout=120):
    p = sb.exec("bash", "-lc", cmd, timeout=timeout)
    out = p.stdout.read()
    err = p.stderr.read()
    p.wait()
    return p.returncode, out.strip(), err.strip()


def show(label, res):
    rc, out, err = res
    print(f"\n### {label} (rc={rc})")
    if out:
        print(out[-3000:])
    if err:
        print("[stderr]", err[-1500:])


policy = modal.experimental.OutboundPolicy().with_header_replacement(
    domain="postman-echo.com",
    headers={"Authorization": "Bearer injected-by-modal", "X-Sbx-Probe": "yes"},
)

t0 = time.time()
sb = modal.Sandbox.create(
    "sleep",
    "infinity",
    app=app,
    image=image,
    timeout=1800,
    cpu=2,
    memory=4096,
    _experimental_outbound_policy=policy,
)
print("sandbox", sb.object_id, f"created in {time.time() - t0:.1f}s")

try:
    show("whoami / kernel / runtime", run(sb, "id; uname -a; cat /proc/version; node --version; t3 --version"))

    show(
        "header injection",
        run(
            sb,
            "curl -s -H 'Authorization: Bearer placeholder' https://postman-echo.com/headers | jq -c .headers",
        ),
    )
    show("no injection elsewhere", run(sb, "curl -s https://httpbin.org/headers | jq -c .headers"))

    # sidecar
    try:
        sc = sb._experimental_sidecars.create(
            "python3",
            "-m",
            "http.server",
            "9000",
            name="probe",
            image=side_image,
            env={"CANARY": MARK},
        )
        time.sleep(4)
        show(
            "reach sidecar",
            run(
                sb,
                "cat /etc/hosts; echo; cat /etc/resolv.conf; echo; ip -brief addr; "
                "for h in localhost 127.0.0.1 probe sidecar-probe; do printf '%s -> ' $h; "
                "curl -s -o /dev/null -w '%{http_code}\\n' --max-time 3 http://$h:9000/ || echo fail; done",
            ),
        )
        show(
            "sidecar env visible from main?",
            run(sb, f"ps -eo pid,comm | head -30; grep -l {MARK} /proc/*/environ 2>/dev/null || echo 'no canary in main /proc'"),
        )
        rc, out, err = 0, "", ""
        p = sc.exec("bash", "-lc", "hostname -I 2>/dev/null; ip -brief addr 2>/dev/null; cat /etc/hosts")
        show("sidecar view", (0, p.stdout.read(), p.stderr.read()))
    except Exception as e:  # noqa: BLE001
        print("\n### sidecar FAILED:", type(e).__name__, e)

    # t3 server
    show(
        "t3 serve",
        run(
            sb,
            "export T3CODE_SERVER_BROWSER_SANDBOX=0; mkdir -p /work && cd /work && "
            "(nohup t3 serve --host 127.0.0.1 --port 3773 --base-dir /root/.t3 > /tmp/t3.log 2>&1 &) ; "
            "for i in $(seq 1 40); do curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3773/ && break; sleep 1; done; echo; "
            "tail -40 /tmp/t3.log; ls -la /root/.t3 /root/.t3/userdata 2>/dev/null | head -40",
            timeout=180,
        ),
    )

    # snapshot round-trip
    run(sb, "mkdir -p /root/persist && date > /root/persist/stamp && echo hello > /work/file")
    t1 = time.time()
    snap = sb.snapshot_filesystem(timeout=300, ttl=3600)
    print(f"\n### snapshot {snap.object_id} in {time.time() - t1:.1f}s")
    sb2 = modal.Sandbox.create("sleep", "infinity", app=app, image=snap, timeout=600)
    try:
        show("restored", run(sb2, "cat /root/persist/stamp /work/file; ls /root/.t3/userdata | head; du -sh /root/.t3 2>/dev/null"))
    finally:
        sb2.terminate()
finally:
    sb.terminate()
    print(f"\ntotal {time.time() - t0:.1f}s")
