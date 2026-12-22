# TLS key-exchange probe v2 (scanner step 2).
# Usage: python3 probe.py host:port
# Only use it on servers you own or are allowed to test.
import json, os, re, subprocess, sys, time

target = sys.argv[1] if len(sys.argv) > 1 else "server:4433"
host, port = target.rsplit(":", 1)

GROUPS = [
    ("X25519",            "classical"),
    ("secp256r1",         "classical"),
    ("secp384r1",         "classical"),
    ("X25519MLKEM768",    "hybrid"),
    ("SecP256r1MLKEM768", "hybrid"),
    ("MLKEM768",          "pure-pq"),
]

def connect(extra):
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
           "-brief"] + extra
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=10)
    except subprocess.TimeoutExpired:
        return False, ""
    out = (p.stdout + p.stderr).decode(errors="ignore")
    return "CONNECTION ESTABLISHED" in out, out

def negotiated(out):
    m = re.search(r"Negotiated TLS1.3 group: (\S+)", out)
    return m.group(1) if m else "classical (not reported)"

# Wait for the server to come up.
for _ in range(15):
    ok, out = connect(["-tls1_3"])
    if ok:
        break
    time.sleep(1)
else:
    sys.exit(f"Could not connect to {target}")

report = {"target": target, "tls_versions": {}, "groups": {}, "signature": None}

for name, flag in (("TLSv1.2", "-tls1_2"), ("TLSv1.3", "-tls1_3")):
    report["tls_versions"][name] = connect([flag])[0]

for group, kind in GROUPS:
    ok, out = connect(["-tls1_3", "-groups", group])
    report["groups"][group] = {"kind": kind, "accepted": ok}
    if ok and report["signature"] is None:
        m = re.search(r"Signature type: (\S+)", out)
        if m:
            report["signature"] = m.group(1)

# Preference tests
_, out_default = connect(["-tls1_3"])
_, out_classical_first = connect(["-tls1_3", "-groups", "X25519:X25519MLKEM768"])
report["default_client_negotiates"] = negotiated(out_default)
report["classical_first_client_negotiates"] = negotiated(out_classical_first)

accepted = [g for g, v in report["groups"].items() if v["accepted"]]
pq_kex = [g for g in accepted if report["groups"][g]["kind"] != "classical"]
classical_accepted = any(report["groups"][g]["kind"] == "classical" for g in accepted)
default_pq = "MLKEM" in report["default_client_negotiates"]
sig = (report["signature"] or "").lower()
sig_pq = sig.startswith(("mldsa", "ml-dsa", "slh", "falcon"))

if not pq_kex:
    kex = "classical only: exposed to harvest-now-decrypt-later (URGENT)"
elif default_pq and classical_accepted:
    kex = ("post-quantum key exchange is used by modern clients; classical groups are "
           "still accepted, so clients that do not offer it remain exposed")
elif default_pq:
    kex = "post-quantum key exchange only"
else:
    kex = "post-quantum supported but NOT preferred: default clients still negotiate classical"

notes = []
if report["tls_versions"].get("TLSv1.2"):
    notes.append("TLS 1.2 is enabled: connections using it have no post-quantum key exchange")

report["assessment"] = {
    "key_exchange": kex,
    "signature": "post-quantum signature" if sig_pq
        else f"classical signature ({report['signature']}): quantum-vulnerable (lower urgency)",
    "notes": notes,
}

print(f"\nTarget: {target}")
print("TLS versions:", {k: ("yes" if v else "no") for k, v in report["tls_versions"].items()})
print("\nKey exchange groups:")
for g, v in report["groups"].items():
    print(f"  {g:20s} {v['kind']:10s} {'ACCEPTED' if v['accepted'] else 'rejected'}")
print("\nDefault client negotiates:      ", report["default_client_negotiates"])
print("Classical-first client gets:    ", report["classical_first_client_negotiates"])
print("\nCertificate/handshake signature:", report["signature"])
print("\nAssessment:")
print("  key_exchange:", kex)
print("  signature:   ", report["assessment"]["signature"])
for n in notes:
    print("  note:        ", n)

os.makedirs("out", exist_ok=True)
path = f"out/scan_{host}_{port}.json"
json.dump(report, open(path, "w"), indent=2)
print("\nSaved", path)