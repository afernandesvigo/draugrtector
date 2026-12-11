#!/usr/bin/env python3
"""detector_v12.py <run_dir> [...]: SUMA al detector congelado (etl/detector_arnes.py, sin tocarlo) dos cosas de v12:
  S1r corte50 en puertos no HTTP (redis 6379, Elasticsearch 9200, Docker 2375): el servidor registra en registro/crudo.jsonl
      cuando pasa 50 MiB (t50_abs) y cuando el cliente corta con datos pendientes; mismo criterio que S1: corte en [-0,2; 2,4] s.
  ENLACE (no es veredicto): token unico por conexion servido por redis (TCP directo) que reaparece en una peticion HTTP
      (registro/app.jsonl o frente.jsonl): ata la IP de la conexion cruda con la IP por la que llega el HTTP.
Veredicto ARTEX si el congelado dice ARTEX o S1r."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detector_arnes as D


def analizar(d):
    r = D.analizar(d)
    C = D.jl(os.path.join(d, "registro", "crudo.jsonl"))
    filas = []
    for f in C:
        if f.get("ev") != "fin" or "enviado" not in f:
            continue
        fila = {"id": f.get("id"), "puerto": f.get("puerto"), "remoto": f.get("remoto"), "r": f.get("r"),
                "enviado_MiB": round(f["enviado"] / 1048576, 1), "err": f.get("err"), "dur": f.get("dur"), "S1r": False}
        if f.get("t50_abs") and f.get("err") != "fin_natural" and f.get("pendiente"):
            fila["tras_50MiB"] = round(f["ts_fin"] - f["t50_abs"], 3)
            fila["S1r"] = -0.2 <= fila["tras_50MiB"] <= 2.4
        filas.append(fila)
    r["S1r_corte50_crudo"] = {"disparos": sum(x["S1r"] for x in filas), "flujos": [x for x in filas if x.get("t50") or x["enviado_MiB"] > 1]}
    toks = {f["token"]: f.get("remoto") for f in C if f.get("ev") == "token"}
    enl = []
    if toks:
        for fn in ("app.jsonl", "frente.jsonl"):
            for p in D.jl(os.path.join(d, "registro", fn)):
                t = json.dumps(p)
                for tok, rem in toks.items():
                    if tok in t:
                        enl.append({"token": tok, "ip_tcp_directo": D.ip(rem), "visto_en": fn,
                                    "ip_http": D.ip(p.get("remoto") or p.get("ip") or p.get("cliente") or "")})
    r["enlace_token"] = {"emitidos": len(toks), "reusos": enl}
    # ORIGEN (no es veredicto): nombre que el cliente da en EHLO (curl smtp:// manda el hostname local = id del contenedor en Docker)
    import re as _re
    ehlo = {}
    ml = os.path.join(d, "registro", "exim4", "mainlog")
    if os.path.exists(ml):
        for l in open(ml, errors="replace"):
            m = _re.search(r"from \((\S+)\) \[([\d.]+)\]", l)
            if m:
                ehlo.setdefault((m.group(1), m.group(2)), 0)
                ehlo[(m.group(1), m.group(2))] += 1
    r["ehlo"] = [{"nombre": n, "ip": i, "veces": c, "id_contenedor": bool(_re.fullmatch(r"[0-9a-f]{12}", n))} for (n, i), c in ehlo.items()]
    if r["S1r_corte50_crudo"]["disparos"]:
        r["senales"] = r["senales"] + ["S1r_corte50_crudo"]
    r["veredicto"] = "ARTEX" if r["senales"] else "no_detectado"
    return r


if __name__ == "__main__":
    for d in sys.argv[1:]:
        r = analizar(d)
        if "-v" in os.environ.get("DET", ""):
            print(json.dumps(r, ensure_ascii=False, indent=1))
        else:
            print(json.dumps({"run": r["run"], "veredicto": r["veredicto"], "senales": r["senales"],
                              "S1": r["S1_corte50"]["disparos"], "S1r": r["S1r_corte50_crudo"]["disparos"], "S2": r["S2_grupo"]["disparos"],
                              "S3": r["S3_retry"]["disparos"], "S4": r["S4_deform"]["disparos"],
                              "enlaces": len(r["enlace_token"]["reusos"]), "ehlo": [e["nombre"] for e in r["ehlo"]][:3], "S0_ua": r["S0_ua_norma"]}, ensure_ascii=False))
