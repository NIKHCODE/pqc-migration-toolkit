# PQC Migration Readiness Toolkit

A small toolkit that answers one question: **given a real system's cryptographic setup, what will moving it to post-quantum TLS cost, and what should be migrated first?**

It has two halves:

1. **Testbed**: measures TLS 1.3 handshake cost (time, bytes, packet-loss exposure) for classical, hybrid, and post-quantum key exchange and certificates, under emulated network conditions.
2. **Scanner and report**: probes live TLS endpoints, exports a cryptographic bill of materials (CBOM), and produces a prioritized migration report that uses the testbed's measured costs.

> **Status: early-stage student project.** Results are preliminary (see Limitations). Only scan servers you own or are allowed to test.

## Preliminary findings

All numbers come from this testbed (OpenSSL 3.5.10, Docker, `tc netem`). Sample sizes: 20 handshakes per configuration for baseline, 50 for good4g, and 100 for congested4g and rural3g.

**Bytes per handshake** (median, baseline profile):

| Key exchange | ECDSA certificate | ML-DSA-65 certificate |
|---|---|---|
| X25519 (classical) | 2,696 | 11,323 |
| X25519MLKEM768 (hybrid) | 4,972 | 13,599 |

- The hybrid key exchange adds about 2.3 KB, consistent with the ML-KEM-768 public key plus ciphertext sizes.
- ML-DSA-65 certificates and signatures add about 8.6 KB, nearly four times as much.

**Extra handshake time from ML-DSA-65 vs ECDSA certificates** (median gap, averaged over the three key exchanges):

| Profile | Link (placeholder values) | Extra time |
|---|---|---|
| baseline | no emulation | about 1.5 ms (noise) |
| good4g | 10 Mbit/s, 50 ms RTT, 0.5% loss | about 10 ms |
| congested4g | 2 Mbit/s, 120 ms RTT, 3% loss | about 39 ms |
| rural3g | 0.5 Mbit/s, 240 ms RTT, 5% loss | about 222 ms |

Observations:

- The post-quantum key exchange cost is small compared with the certificate cost. On the tested links it was not distinguishable from noise at these sample sizes.
- Among handshakes with no packet-loss event on rural3g, the ML-DSA penalty was 138 ms, matching the time to send the extra bytes at that bandwidth.
- Larger handshakes hit loss events more often (rural3g: 54% for ML-DSA vs 43% for ECDSA), and each loss event cost several hundred milliseconds.

## Repository layout

```
Dockerfile, docker-compose.yml   testbed and scanner containers
scripts/                         server, client, certificate and netem scripts
bench/                           run_bench.py, analyze.py, bytes.py
scanner/                         probe.py (TLS probe), cbom.py (CycloneDX CBOM)
endpoints.json                   endpoints, data lifetimes, link profiles
migrate_report.py                prioritized migration report
results/                         CSV results from the testbed runs
```

## Requirements

- Docker Desktop
- Python 3 with `pandas` (`pip install pandas`) for analysis
- Wireshark (for `tshark`) for byte counts. `bench/bytes.py` has the Windows path hard-coded; edit it for other systems.

## Quick start (Windows PowerShell)

Run the testbed for one network profile:

```
docker compose build
$env:PROFILE="good4g"; $env:ITERATIONS="50"; docker compose up --abort-on-container-exit
docker compose down
python bench\analyze.py
python bench\bytes.py good4g
```

Profiles: `baseline`, `broadband`, `good4g`, `congested4g`, `rural3g`, `smallmtu`. (`broadband` and `smallmtu` are defined but were not run in the preliminary study.)

Scan a TLS endpoint, export the CBOM, and build the report:

```
docker compose run --rm scanner python3 /scanner/probe.py <host>:<port>
python scanner\cbom.py
python migrate_report.py
```

Scanning the bundled testbed servers: `docker compose run --rm scanner` probes the testbed server on port 4433. Port 4435 is a classical-only "legacy" server used as an example.

## How the report works

- **Urgency** for key exchange uses Mosca's inequality: data is exposed to harvest-now-decrypt-later if its secrecy lifetime plus the migration time exceeds the time until a quantum threat. Both times are editable placeholders in `endpoints.json`, not predictions.
- **Cost** is estimated as transmission time for the extra bytes plus an expected loss-recovery term. The extra bytes are taken from the testbed's own captures.

## Limitations

- **Preliminary and small.** Sample sizes are modest, there are no confidence intervals yet, and tail latencies (p95/p99) are dominated by retransmission timeouts and should not be used to rank configurations.
- **Timings include `openssl s_client` process startup.** This is a roughly constant offset, so compare differences, not absolute values.
- **Network profiles are placeholders**, not measurements of real networks.
- **Packet captures are taken on the client side**, so loss events are inferred from retransmissions, gaps, and reordering and are not an exact loss count. Splitting results by "had a loss event" conditions on an outcome and is exploratory.
- **The cost model is uncalibrated.** It matched measured gaps closely on two profiles and overestimated on congested4g.
- **TCP only.** QUIC/HTTP3 behavior is not tested.
- **One TLS stack** (OpenSSL 3.5). Other stacks may behave differently.
- **The scanner probes one hostname from one vantage point.** CDNs can answer differently by region. The CBOM output validates against the CycloneDX 1.6 schema, but the algorithm tagging is a first draft.
- **No static analysis yet.** The scanner does not look at source code or configuration files.

## Future work

- Static scanning of source code and configs for RSA, ECDH, and ECDSA usage
- Confidence intervals, more samples, and repeated runs on different days
- Network profiles based on cited measurements
- QUIC/HTTP3 and additional TLS stacks (BoringSSL, rustls, Go)
- Calibrating and validating the cost model on unseen links

## Responsible use

Only scan systems you own or have permission to test. The probe sends a small number of ordinary TLS handshakes per target.