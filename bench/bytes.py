# Usage (from the project root): python bench\bytes.py <profile>
# For each TLS handshake in results/<profile>.pcap this computes bytes sent each way
# and whether the connection suffered a loss event (retransmission, gap or reordering),
# then joins that with the timing in results/<profile>.csv.
import subprocess, sys
import pandas as pd

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
profile = sys.argv[1] if len(sys.argv) > 1 else "baseline"

out = subprocess.run(
    [TSHARK, "-r", f"results/{profile}.pcap", "-Y", "tcp", "-T", "fields",
     "-e", "tcp.stream", "-e", "frame.time_epoch", "-e", "tcp.srcport",
     "-e", "tcp.dstport", "-e", "frame.len",
     "-e", "tcp.analysis.retransmission", "-e", "tcp.analysis.lost_segment",
     "-e", "tcp.analysis.out_of_order", "-E", "separator=,"],
    capture_output=True, text=True).stdout

rows = []
for line in out.splitlines():
    p = line.split(",")
    if len(p) == 8 and all(p[:5]):
        rows.append(p)
df = pd.DataFrame(rows, columns=["stream", "t", "sport", "dport", "len",
                                 "retx", "lost", "ooo"])
df = df.astype({"stream": int, "t": float, "sport": int, "dport": int, "len": int})
df["flag"] = ((df.retx != "") | (df.lost != "") | (df.ooo != "")).astype(int)

# Server ports (4433/4434) are lower than the client's ephemeral ports.
df["server_port"] = df[["sport", "dport"]].min(axis=1)
to_server = df.dport == df.server_port
df["c2s"] = df.len.where(to_server, 0)
df["s2c"] = df.len.where(~to_server, 0)

g = (df.groupby("stream")
       .agg(start=("t", "min"), port=("server_port", "first"),
            c2s=("c2s", "sum"), s2c=("s2c", "sum"), loss_events=("flag", "sum"))
       .reset_index().sort_values("start"))
g["total"] = g.c2s + g.s2c
g["hit"] = (g.loss_events > 0).astype(int)

csv = pd.read_csv(f"results/{profile}.csv")
parts = []
for cert, port in {"ecdsa": 4433, "mldsa65": 4434}.items():
    s = g[g.port == port].reset_index(drop=True)
    c = csv[csv.cert == cert].reset_index(drop=True)
    if len(s) < len(c):
        print(f"NOTE: {cert}: capture has {len(s)} of {len(c)} connections (tail lost); matching the first {len(s)}")
        c = c.iloc[:len(s)].reset_index(drop=True)
    elif len(s) > len(c):
        print(f"WARNING: {cert}: more connections in pcap than CSV rows; skipping")
        continue
    s["kex"] = c.kex
    s["cert"] = cert
    s["ms"] = c.ms
    parts.append(s)

res = pd.concat(parts)
res.to_csv(f"results/{profile}_bytes.csv", index=False)

print("\nPer configuration:")
summary = res.groupby(["cert", "kex"]).agg(
    n=("hit", "size"), median_bytes=("total", "median"),
    frac_with_loss=("hit", "mean"), p50_ms=("ms", "median"))
print(summary.round(3).to_string())

print("\nBy certificate type:")
print(res.groupby("cert").agg(frac_with_loss=("hit", "mean")).round(3).to_string())

print("\nHandshake time with and without a loss event (ms, median):")
print(res.groupby("hit").ms.median().round(1).to_string())