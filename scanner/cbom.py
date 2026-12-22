# Convert scanner/out/scan_*.json into a CycloneDX 1.6 CBOM.
# Usage (from the project root): python scanner\cbom.py
import datetime, glob, json, uuid

# name: (primitive, parameter set, NIST quantum security level)
ALG = {
    "X25519":            ("key-agree", "Curve25519", 0),
    "secp256r1":         ("key-agree", "P-256", 0),
    "secp384r1":         ("key-agree", "P-384", 0),
    "X25519MLKEM768":    ("kem", "X25519+ML-KEM-768 (hybrid)", 3),
    "SecP256r1MLKEM768": ("kem", "P-256+ML-KEM-768 (hybrid)", 3),
    "MLKEM768":          ("kem", "ML-KEM-768", 3),
}

def alg_component(ref, name, primitive, param, qlevel):
    return {
        "type": "cryptographic-asset", "bom-ref": ref, "name": name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": primitive,
                "parameterSetIdentifier": param,
                "nistQuantumSecurityLevel": qlevel,
            },
        },
    }

components, deps, seen = [], [], set()

for path in sorted(glob.glob("scanner/out/scan_*.json")):
    r = json.load(open(path))
    target = r["target"]
    proto_ref = f"tls-{target}"
    children = []

    for g, v in r["groups"].items():
        if not v["accepted"]:
            continue
        ref = f"alg-{g}"
        if ref not in seen:
            prim, param, q = ALG.get(g, ("unknown", g, 0))
            components.append(alg_component(ref, g, prim, param, q))
            seen.add(ref)
        children.append(ref)

    sig = r.get("signature")
    if sig:
        ref = f"alg-{sig}"
        if ref not in seen:
            pq = sig.lower().startswith(("mldsa", "ml-dsa"))
            components.append(alg_component(ref, sig, "signature", sig, 3 if pq else 0))
            seen.add(ref)
        children.append(ref)

    versions = [k.replace("TLSv", "") for k, ok in r["tls_versions"].items() if ok]
    a = r.get("assessment", {})
    props = [
        {"name": "pqc:tls_versions", "value": ", ".join(versions)},
        {"name": "pqc:key_exchange_assessment", "value": a.get("key_exchange", "")},
        {"name": "pqc:signature_assessment", "value": a.get("signature", "")},
    ]
    if r.get("default_client_negotiates"):
        props.append({"name": "pqc:default_client_negotiates",
                      "value": r["default_client_negotiates"]})
    for n in a.get("notes", []):
        props.append({"name": "pqc:note", "value": n})

    components.append({
        "type": "cryptographic-asset", "bom-ref": proto_ref,
        "name": f"TLS endpoint {target}",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {"type": "tls", "version": versions[-1] if versions else ""},
        },
        "properties": props,
    })
    deps.append({"ref": proto_ref, "dependsOn": children})

bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
    "version": 1,
    "metadata": {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "tools": {"components": [{"type": "application",
                                  "name": "pqc-migration-toolkit", "version": "0.1"}]},
    },
    "components": components,
    "dependencies": deps,
}

with open("scanner/out/cbom.json", "w") as f:
    json.dump(bom, f, indent = 2)
print(f"Wrote scanner/out/cbom.json with {len(components)} components "
      f"from {len(deps)} scanned endpoints")