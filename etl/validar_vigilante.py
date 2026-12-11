#!/usr/bin/env python3
"""validar_vigilante.py: replays every recorded run through draugr_watch.py and compares, per run, the live signals
(S1, S1r, S3) with the batch detector's verdict (etl/detector_v14.py, cached per run in DT_CACHE).
Usage: DT_RUNS=<runs dir> DT_CACHE=<cache dir> python3 etl/validar_vigilante.py"""
import glob, json, os, subprocess, sys
RUNS = os.environ.get("DT_RUNS", "runs"); CACHE = os.environ.get("DT_CACHE", "cache")
W = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "draugr_watch.py")
ok = bad = 0
for c in sorted(glob.glob(os.path.join(CACHE, "*.json"))):
    run = os.path.basename(c)[:-5]; b = json.load(open(c))
    batch = sorted(set(b["senales_v14"]) & {"S1", "S1r", "S3"})
    p = subprocess.run([sys.executable, W, "--replay", os.path.join(RUNS, run, "registro")], capture_output=True, text=True)
    al = [json.loads(l) for l in p.stdout.splitlines() if l.startswith("{")]
    live = sorted({a["signal"] for a in al})
    ips_b = sorted(b.get("ip_real_S3") or []); ips_l = sorted({a["real_ip"] for a in al if a["signal"] == "S3"})
    same = live == batch and ips_b == ips_l
    ok += same; bad += not same
    print(json.dumps({"run": run, "igual": same, "lote": batch, "vivo": live, "ip_lote": ips_b, "ip_vivo": ips_l, "alertas": len(al), "rc": p.returncode}))
print(json.dumps({"coinciden": ok, "difieren": bad}))
