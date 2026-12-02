# /// script
# requires-python = ">=3.11"
# dependencies = ["modal==1.6.2"]
# ///
"""Throwaway probe: sidecar reachability and secret isolation, plus restore timing."""

import time

import modal

MARK = "SIDECAR_CANARY_7f3a"
app = modal.App.lookup("sbx-probe", create_if_missing=True)

main_image = modal.Image.debian_slim(python_version="3.12").apt_install("curl", "procps", "iproute2", "dnsutils")
side_image = modal.Image.debian_slim(python_version="3.12").apt_install("procps", "iproute2")
with modal.enable_output():
    side_image.build(app)


def run(sb, cmd, timeout=120):
    p = sb.exec("bash", "-lc", cmd, timeout=timeout)
    out, err = p.stdout.read(), p.stderr.read()
    p.wait()
    return p.returncode, out.strip(), err.strip()


def show(label, res):
    rc, out, err = res
    print(f"\n### {label} (rc={rc})")
    if out:
        print(out[-3000:])
    if err:
        print("[stderr]", err[-1500:])


secret = modal.Secret.from_dict({"CANARY_SECRET": MARK})
t0 = time.time()
sb = modal.Sandbox.create("sleep", "infinity", app=app, image=main_image, timeout=900)
print("sandbox", sb.object_id, f"{time.time() - t0:.1f}s")
try:
    t1 = time.time()
    sc = sb._experimental_sidecars.create(
        "python3", "-m", "http.server", "9000", "--bind", "0.0.0.0",
        name="probe", image=side_image, secrets=[secret],
    )
    print(f"sidecar created in {time.time() - t1:.1f}s")
    time.sleep(5)
    show(
        "main: network view + reach sidecar",
        run(
            sb,
            "cat /etc/hosts; echo; ip -brief addr; ip route; echo; "
            "for h in localhost 127.0.0.1 probe; do printf '%s -> ' $h; "
            "curl -s -o /dev/null -w '%{http_code}\\n' --max-time 3 http://$h:9000/ || echo fail; done; "
            "getent hosts probe || echo 'no dns for probe'",
        ),
    )
    p = sc.exec("bash", "-lc", "ip -brief addr; ip route; cat /etc/hosts; echo CANARY_IN_SIDECAR=$CANARY_SECRET | cut -c1-30")
    show("sidecar: network view", (0, p.stdout.read(), p.stderr.read()))
    show(
        "main: can it see sidecar processes / secret?",
        run(
            sb,
            f"ps -eo pid,comm; grep -l {MARK} /proc/*/environ 2>/dev/null || echo 'canary NOT readable from main'; "
            f"grep -rl {MARK} / --exclude-dir=proc --exclude-dir=sys 2>/dev/null | head -5 || true; echo done",
            timeout=300,
        ),
    )
    # try reaching sidecar by its IP if found
    p = sc.exec("bash", "-lc", "hostname -I | awk '{print $1}'")
    sip = p.stdout.read().strip()
    if sip:
        show(f"main -> sidecar ip {sip}", run(sb, f"curl -s -o /dev/null -w '%{{http_code}}\\n' --max-time 3 http://{sip}:9000/"))

    snap = sb.snapshot_filesystem(timeout=300, ttl=3600)
    t2 = time.time()
    sb2 = modal.Sandbox.create("sleep", "infinity", app=app, image=snap, timeout=300)
    show("restore from snapshot", run(sb2, "echo up"))
    print(f"restore-to-exec {time.time() - t2:.1f}s")
    sb2.terminate()
finally:
    sb.terminate()
