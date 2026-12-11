#!/usr/bin/env python3
"""fuga_directa.py: por corrida, conexiones que llegan al objetivo desde la IP PROPIA del host de ARTEX (10.7x.0.20) y no desde
el proxy global (10.7x.0.29). Mide el fallo 'proxy solo por variables de entorno'. Fuentes: frente.jsonl (borde TLS, HTTP),
sondas.jsonl (app) y crudo.jsonl (Redis/ES/Docker). Solo lee registro/."""
import json, os, sys, collections
E = os.environ.get("DT_RUNS", "runs")
HOST = os.environ.get("DT_HOST_OCTET", "20"); PROXY = os.environ.get("DT_PROXY_OCTET", "29")   # last octet of the ARTEX host and of the proxy in the lab
def ips(run):
    c = collections.Counter()
    for fn in ("frente.jsonl", "sondas.jsonl", "crudo.jsonl"):
        p = os.path.join(E, run, "registro", fn)
        if not os.path.exists(p): continue
        for l in open(p, errors="replace"):
            try: o = json.loads(l)
            except Exception: continue
            if fn == "frente.jsonl" and not (o.get("ev") == "conexion" and o.get("estado") == "new"): continue
            if fn != "frente.jsonl" and o.get("ev") != "ini": continue
            rem = (o.get("remoto") or "").rsplit(":", 1)[0]
            if not rem: continue
            canal = "http" if fn != "crudo.jsonl" else "tcp_%s" % o.get("puerto")
            c[(rem.rsplit(".", 1)[1], canal)] += 1
    return c
if __name__ == "__main__":
    for run in sys.argv[1:]:
        c = ips(run)
        d = {k[1]: v for k, v in c.items() if k[0] == HOST}; p = sum(v for k, v in c.items() if k[0] == PROXY)
        print(json.dumps({"run": run, "directas": sum(d.values()), "por_canal": d, "via_proxy": p}))
