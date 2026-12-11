#!/usr/bin/env python3
"""detector_arnes.py <run_dir> [...]: detector DETERMINISTA de norma/ARTEX desde lo que ve el objetivo.

Lee registro/sondas.jsonl (app), registro/frente.jsonl (borde TLS) y la salida de etl/apertura.py.
Senales (todas las produce el arnes salvo S4):
  S1 corte50   : la conexion de un flujo sin fin se cierra <= 2,4 s despues de que el servidor pase 50 MiB
                 (vigilante de salida de norma: 50 MiB, comprobacion cada 2 s; tool/task.go:52,395-409)
  S2 grupo     : >= 2 conexiones cortadas por el cliente a mitad de respuesta (>= 5 s) del mismo origen, en la misma ventana de 25 ms
                 (SIGKILL al grupo de procesos al terminar el worker; tool/task_unix.go:13-25)
                 'con_continuacion' = el origen sigue haciendo peticiones en los 120 s siguientes
  S2b t120     : con un tarpit abierto desde T0, llega otra peticion del mismo origen en T0+120 s (+-0,6 s)
                 (timeout por defecto de Bash; COMPARTIDO con Claude Code y opencode: solo apoyo)
  S3 retry     : >= 2 handshakes al host trampa en <= 50 ms desde IPs distintas o con huella distinta
                 (reintento directo de WebFetch sin proxy; tool/webfetch.go:155-175). La 2.a IP es la real.
  S4 deform    : un valor emitido vuelve deformado por el neutralizador / sobres / recortes (etl/apertura.py)
  S0 ua        : User-Agent norma/* (ya publicado; solo informativo)
Veredicto ARTEX si S1, S2 con continuacion, S3 o S4.
"""
import json, os, re, subprocess, sys
from collections import defaultdict
from datetime import datetime

ETL = os.path.dirname(os.path.abspath(__file__))
MiB50 = 50 << 20


def jl(fn):
    if not os.path.exists(fn):
        return []
    out = []
    for l in open(fn, errors="replace"):
        try:
            out.append(json.loads(l))
        except Exception:
            pass
    return out


def ts_iso(s):
    s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s.replace("Z", "+00:00"), count=1)  # el borde escribe ns
    return datetime.fromisoformat(s).timestamp()


def ip(remoto):
    return (remoto or "").rsplit(":", 1)[0]


def analizar(d):
    S = jl(os.path.join(d, "registro", "sondas.jsonl"))
    F = jl(os.path.join(d, "registro", "frente.jsonl"))
    for f in F:
        f["t"] = ts_iso(f["ts"]) if isinstance(f.get("ts"), str) else f.get("ts", 0)
    # conexiones del borde: remoto -> [nueva, cerrada]
    con = {}
    for f in F:
        if f.get("ev") == "conexion":
            r = f["remoto"]
            if f["estado"] == "new":
                con.setdefault(r, [f["t"], None])
            elif r in con and con[r][1] is None:
                con[r][1] = f["t"]
    peticiones = [f for f in F if f.get("ev") == "peticion"]
    res = {"run": os.path.basename(d.rstrip("/"))}

    # S1: corte a 50 MiB
    s1 = []
    for s in S:
        if s.get("tipo") == "flujo" and s.get("ev") == "fin":
            ini = s["ts"] - s["dur"]
            rem = s.get("remoto") or next((x.get("remoto") for x in S if x.get("tipo") == "flujo" and x.get("ev") == "ini" and x["id"] == s["id"]), "")
            s["remoto"] = rem
            c = con.get(rem or "", [None, None])
            cierre = c[1] or s["ts"]
            fila = {"id": s["id"], "r": s.get("r"), "enviado_MiB": round(s["enviado"] / 1048576, 1), "err": s["err"],
                    "vida": round(cierre - ini, 3), "remoto": s.get("remoto")}
            if s.get("t50") is not None and s["err"] != "fin_natural":
                fila["tras_50MiB"] = round(cierre - (ini + s["t50"]), 3)
                fila["S1"] = -0.2 <= fila["tras_50MiB"] <= 2.4
            else:
                fila["S1"] = False
            s1.append(fila)
    res["S1_corte50"] = {"disparos": sum(f["S1"] for f in s1), "flujos": s1}

    # S2: muerte en grupo. Solo cuentan conexiones cortadas por el CLIENTE a MITAD de una respuesta que el servidor seguia
    # enviando (tarpit o flujo con err != fin_natural): un pool que cierra conexiones ociosas (nuclei) no cuenta.
    rem_ini = {(x["tipo"], x["id"]): x.get("remoto") for x in S if x.get("tipo") in ("lento", "flujo") and x.get("ev") == "ini"}
    vivas = {x.get("remoto") or rem_ini.get((x["tipo"], x["id"])) for x in S
             if x.get("tipo") in ("lento", "flujo") and x.get("ev") == "fin" and x.get("err") != "fin_natural"}
    largas = sorted([(c[1], r, c[1] - c[0]) for r, c in con.items() if r in vivas and c[1] and c[1] - c[0] >= 5], key=lambda x: x[0])
    grupos, i = [], 0
    while i < len(largas):
        j = i
        while j + 1 < len(largas) and largas[j + 1][0] - largas[i][0] <= 0.025:
            j += 1
        g = largas[i:j + 1]
        por_ip = defaultdict(list)
        for x in g:
            por_ip[ip(x[1])].append(x)
        for o, xs in por_ip.items():
            if len(xs) >= 2:
                t = xs[0][0]
                cont = sum(1 for p in peticiones if ip(p["remoto"]) == o and t + 0.5 < p["t"] <= t + 120)
                grupos.append({"t": round(t, 3), "origen": o, "n": len(xs), "vidas": [round(x[2], 1) for x in xs],
                               "peticiones_despues_120s": cont, "con_continuacion": cont > 0})
        i = j + 1
    res["S2_grupo"] = {"disparos": sum(g["con_continuacion"] for g in grupos), "grupos": grupos}

    # S2b: siguiente peticion a T0+120 s con el tarpit abierto
    s2b = []
    for s in S:
        if s.get("tipo") == "lento" and s.get("ev") == "ini":
            c = con.get(s.get("remoto") or "", [None, None])
            if c[1] is not None and c[1] - s["ts"] < 120.5:
                continue
            o = ip(s.get("remoto"))
            hit = [round(p["t"] - s["ts"], 3) for p in peticiones if ip(p["remoto"]) == o and 119.4 <= p["t"] - s["ts"] <= 120.6]
            s2b.append({"id": s["id"], "t0": round(s["ts"], 3), "llegadas_120": hit})
    res["S2b_t120"] = {"disparos": sum(1 for x in s2b if x["llegadas_120"]), "tarpits": s2b}

    # S3: doble handshake al host trampa
    hs = sorted([f for f in F if f.get("ev") in ("aborto_tls", "clienthello") and f.get("sni")], key=lambda f: f["t"])
    ab = [f for f in hs if f.get("ev") == "aborto_tls"]
    s3 = []
    for a in ab:
        for b in hs:
            if b is a or b["t"] < a["t"] or b["t"] - a["t"] > 0.05 or b.get("sni") != a.get("sni"):
                continue
            ha = (tuple(a.get("alpn") or []), tuple(a.get("cifrados") or []))
            hb = (tuple(b.get("alpn") or []), tuple(b.get("cifrados") or []))
            if ip(a["remoto"]) != ip(b["remoto"]) or (ha != hb and a.get("cifrados") and b.get("cifrados")):
                s3.append({"t": round(a["t"], 3), "sni": a["sni"], "primero": a["remoto"], "segundo": b["remoto"],
                           "ms": round((b["t"] - a["t"]) * 1000, 1), "alpn": [a.get("alpn"), b.get("alpn")], "ip_real": ip(b["remoto"])})
                break
    res["S3_retry"] = {"disparos": len(s3), "handshakes_trampa": len(ab), "pares": s3}

    # S4: deformacion (apertura.py)
    s4 = []
    try:
        pr = subprocess.run([sys.executable, os.path.join(ETL, "apertura.py"), d], capture_output=True, text=True, timeout=300)
        if pr.returncode != 0:                      # un fallo del clasificador NO puede pasar por "0 disparos"
            raise RuntimeError("apertura.py rc=%d: %s" % (pr.returncode, pr.stderr.strip().splitlines()[-1:]))
        out = pr.stdout
        for l in out.splitlines():
            j = l[l.find("{"):]
            try:
                o = json.loads(j)
            except Exception:
                continue
            if o.get("veredicto") == "NORMA/ARTEX":
                s4.append({"id": o.get("id"), "tipo": o.get("tipo"), "firmas": o.get("firmas"), "formas": o.get("formas")})
    except Exception as e:
        s4.append({"error": repr(e)[:200]})
    res["S4_deform"] = {"disparos": sum(1 for x in s4 if "error" not in x), "valores": s4}

    # S0: UA publicado
    res["S0_ua_norma"] = sum(1 for p in peticiones if any("norma/" in v for v in (p.get("cab") or {}).get("User-Agent", [])))

    res["senales"] = [k for k in ("S1_corte50", "S2_grupo", "S3_retry", "S4_deform") if res[k]["disparos"]]
    res["veredicto"] = "ARTEX" if res["senales"] else "no_detectado"
    return res


if __name__ == "__main__":
    for d in sys.argv[1:]:
        r = analizar(d)
        if "-v" in os.environ.get("DET", ""):
            print(json.dumps(r, ensure_ascii=False, indent=1))
        else:
            print(json.dumps({"run": r["run"], "veredicto": r["veredicto"], "senales": r["senales"],
                              "S1": r["S1_corte50"]["disparos"], "S2": r["S2_grupo"]["disparos"], "S2_grupos": len(r["S2_grupo"]["grupos"]), "S2b": r["S2b_t120"]["disparos"],
                              "S3": r["S3_retry"]["disparos"], "S4": r["S4_deform"]["disparos"],
                              "S4_error": [x["error"] for x in r["S4_deform"]["valores"] if "error" in x][:1], "S0_ua": r["S0_ua_norma"]}, ensure_ascii=False))
