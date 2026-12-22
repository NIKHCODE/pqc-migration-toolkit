# Run on the host after experiments: python3 bench/analyze.py
import glob, pandas as pd
df = pd.concat(pd.read_csv(f) for f in glob.glob("results/*.csv"))
def pct(q): return lambda s: s.quantile(q)
ok = df[df.ok == 1]
summary = ok.groupby(["profile", "kex", "cert"]).ms.agg(["count", "median", pct(0.95), pct(0.99)])
summary.columns = ["n_ok", "p50_ms", "p95_ms", "p99_ms"]
fail = (1 - df.groupby(["profile", "kex", "cert"]).ok.mean()).rename("fail_rate")
print(summary.join(fail).round(2).to_string())
