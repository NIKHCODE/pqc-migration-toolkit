import csv, os, re, subprocess, time

PROFILE = os.environ.get("PROFILE", "baseline")
N = int(os.environ.get("ITERATIONS", "200"))
HOST = os.environ.get("SERVER_HOST", "server")

KEX = ["X25519", "X25519MLKEM768", "MLKEM768"]
CERTS = {"ecdsa": (4433, "/certs/ecdsa.crt"), "mldsa65": (4434, "/certs/mldsa.crt")}

def one(group, port, ca):
    cmd = ["openssl", "s_client", "-connect", f"{HOST}:{port}", "-tls1_3",
           "-groups", group, "-CAfile", ca, "-verify_hostname", "server", "-brief"]
    t0 = time.perf_counter()
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=15)
        dt = (time.perf_counter() - t0) * 1000
        out = (p.stdout + p.stderr).decode(errors="ignore")
        ok = p.returncode == 0 and "Verification: OK" in out
        m = re.search(r"Negotiated TLS1.3 group: (\S+)", out)
        return ok, dt, m.group(1) if m else ""
    except subprocess.TimeoutExpired:
        return False, 15000.0, ""

os.makedirs("/results", exist_ok=True)
path = f"/results/{PROFILE}.csv"
with open(path, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["profile", "kex", "cert", "iter", "ok", "ms", "negotiated_group"])
    for kex in KEX:
        for cert, (port, ca) in CERTS.items():
            for i in range(N):
                ok, ms, grp = one(kex, port, ca)
                w.writerow([PROFILE, kex, cert, i, int(ok), f"{ms:.2f}", grp])
            print(f"done {PROFILE} {kex} {cert}", flush=True)
print("wrote", path)
