# Migration report: combines scanner results with the testbed's measured costs.
# Usage (from the project root): python migrate_report.py
import json, os

MSS = 1448           # bytes per TCP segment
PENALTY_RTTS = 1.4   # measured: a loss event cost about 1.4 round trips
RANK = {"URGENT": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "DONE": 4}

def measured_deltas():
    """Extra bytes per handshake, taken from the testbed's own captures."""
    try:
        import pandas as pd
        d = pd.read_csv("results/baseline_bytes.csv")
        m = d.groupby(["cert", "kex"]).total.median()
        kex = m[("ecdsa", "X25519MLKEM768")] - m[("ecdsa", "X25519")]
        sig = m[("mldsa65", "X25519")] - m[("ecdsa", "X25519")]
        return float(kex), float(sig), "measured from results/baseline_bytes.csv"
    except Exception:
        return 2276.0, 8627.0, "fallback constants (earlier baseline measurements)"

def cost_ms(extra_bytes, link):
    """Transmission time plus expected extra loss-recovery time (uncalibrated model)."""
    tx = extra_bytes * 8 / link["bandwidth_kbps"]
    n = extra_bytes / MSS
    p = link["loss_pct"] / 100
    loss = (1 - (1 - p) ** n) * PENALTY_RTTS * link["rtt_ms"]
    return tx, loss

cfg = json.load(open("endpoints.json"))
A = cfg["assumptions"]
kex_bytes, sig_bytes, source = measured_deltas()
results = []

for ep in cfg["endpoints"]:
    host, port = ep["target"].rsplit(":", 1)
    path = f"scanner/out/scan_{host}_{port}.json"
    if not os.path.exists(path):
        print(f"SKIP {ep['target']}: no scan file at {path}")
        continue
    scan = json.load(open(path))
    link = cfg["links"][ep["link"]]
    exposed = ep["data_lifetime_years"] + A["years_to_migrate"] > A["years_until_quantum_threat"]

    groups = scan["groups"]
    pq_supported = any(v["accepted"] and v["kind"] != "classical" for v in groups.values())
    classical_ok = any(v["accepted"] and v["kind"] == "classical" for v in groups.values())
    default_pq = "MLKEM" in scan.get("default_client_negotiates", "")
    tls12 = scan["tls_versions"].get("TLSv1.2", False)

    if not pq_supported:
        kex_pri = "URGENT" if exposed else "MEDIUM"
        tx, loss = cost_ms(kex_bytes, link)
        kex_action = f"enable a hybrid group (X25519MLKEM768); estimated cost +{tx+loss:.0f} ms per handshake on this link"
    elif "default_client_negotiates" in scan and not default_pq:
        kex_pri = "HIGH" if exposed else "MEDIUM"
        kex_action = "post-quantum group is supported but not preferred: change the server group preference"
    elif default_pq:
        kex_pri = "LOW"
        kex_action = "post-quantum key exchange already in use; cost already paid"
        if classical_ok or tls12:
            kex_action += "; later, retire TLS 1.2 / classical-only fallbacks"
    else:
        kex_pri = "HIGH" if exposed else "MEDIUM"
        kex_action = "post-quantum group supported; check that clients actually negotiate it"

    sig = (scan.get("signature") or "").lower()
    if sig.startswith(("mldsa", "ml-dsa")):
        sig_pri, sig_action = "DONE", "post-quantum signature in use"
    else:
        tx, loss = cost_ms(sig_bytes, link)
        sig_pri = "LOW"
        sig_action = (f"classical signature: plan migration before the quantum threat "
                      f"(est. +{tx+loss:.0f} ms per handshake with ML-DSA-65: "
                      f"{tx:.0f} transmission + {loss:.0f} loss recovery)")

    overall = min(kex_pri, sig_pri, key=lambda x: RANK[x])
    results.append({"name": ep["name"], "target": ep["target"], "link": ep["link"],
                    "lifetime": ep["data_lifetime_years"], "mosca_exposed": exposed,
                    "overall": overall, "kex_priority": kex_pri, "kex_action": kex_action,
                    "sig_priority": sig_pri, "sig_action": sig_action})

results.sort(key=lambda r: (RANK[r["overall"]], -r["lifetime"]))

lines = ["# Post-quantum migration report", "",
         f"Assumptions: quantum threat in {A['years_until_quantum_threat']} years, "
         f"migration takes {A['years_to_migrate']} years (editable placeholders).",
         f"Extra bytes per handshake: key exchange +{kex_bytes:.0f}, ML-DSA-65 +{sig_bytes:.0f} ({source}).",
         "Cost estimates come from an uncalibrated model; treat them as rough guides.", ""]
for i, r in enumerate(results, 1):
    lines += [f"## {i}. [{r['overall']}] {r['name']}",
              f"- Target: {r['target']}  |  link: {r['link']}  |  data lifetime: {r['lifetime']} years",
              f"- Exposed to harvest-now-decrypt-later by Mosca's inequality: {'yes' if r['mosca_exposed'] else 'no'}",
              f"- Key exchange [{r['kex_priority']}]: {r['kex_action']}",
              f"- Signature [{r['sig_priority']}]: {r['sig_action']}", ""]
text = "\n".join(lines)
print(text)
open("migration_report.md", "w").write(text)
print("Saved migration_report.md")