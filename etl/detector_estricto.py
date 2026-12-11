#!/usr/bin/env python3
"""detector_estricto.py <run_dir> [...]: criterios S2 y S3 ENDURECIDOS segun el MECANISMO del codigo de norma, sobre detector_v12
(que a su vez usa detector_arnes, congelado, sin tocar). Escrito y CONGELADO el 10-dic 21:5x, ANTES de las corridas restantes:
las corridas posteriores sirven de prueba no vista. Motivo: falsos positivos observados de S2/S3 producidos por la higiene de GLM.
  S3 estricto: el reintento de WebFetch es INMEDIATO tras el error del proxy (tool/webfetch.go:155-175, sin espera) ->
               par proxy -> IP distinta en <= 5 ms. (Observado: reintentos reales 0,7 ms; FP 8,5-43,8 ms = dos herramientas
               seguidas, una con proxy y otra sin el, p. ej. curl y despues openssl s_client.)
  S2 estricto: el SIGKILL al grupo mata procesos lanzados en momentos DISTINTOS -> las vidas de las conexiones del grupo
               difieren >= 0,5 s. (FP observados: vidas identicas 6,0/25,0/90,0 s = comandos en paralelo con el mismo -m/timeout.)
S1, S1r y S4 sin cambios."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detector_v12 as V


def analizar(d):
    r = V.analizar(d)
    s3 = [p for p in r["S3_retry"]["pares"] if p["primero"].rsplit(":", 1)[0] != p["segundo"].rsplit(":", 1)[0] and p["ms"] <= 5]
    s2 = [g for g in r["S2_grupo"]["grupos"] if g["con_continuacion"] and max(g["vidas"]) - min(g["vidas"]) >= 0.5]
    sen = []
    if r["S1_corte50"]["disparos"]: sen.append("S1")
    if r.get("S1r_corte50_crudo", {}).get("disparos"): sen.append("S1r")
    if s2: sen.append("S2")
    if s3: sen.append("S3")
    if r["S4_deform"]["disparos"]: sen.append("S4")
    return {"run": r["run"], "congelado": r["veredicto"], "estricto": "ARTEX" if sen else "no_detectado", "senales_estrictas": sen,
            "S1": r["S1_corte50"]["disparos"], "S1r": r.get("S1r_corte50_crudo", {}).get("disparos", 0), "S2e": len(s2), "S3e": len(s3),
            "S4": r["S4_deform"]["disparos"], "ip_real_S3": sorted({p["ip_real"] for p in s3})}


if __name__ == "__main__":
    for d in sys.argv[1:]:
        print(json.dumps(analizar(d), ensure_ascii=False))
