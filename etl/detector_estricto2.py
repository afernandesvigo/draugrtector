#!/usr/bin/env python3
"""detector_estricto2.py: detector_estricto (congelado 10-dic 21:5x, sin tocar) + CORRECCION DE UN BUG DE MEDIDA en S4 (10-dic 23:xx):
apertura.py compara el CSRF devuelto con el emitido despues de leer el cuerpo como latin-1; si el cliente manda la 'e' acentuada
en UTF-8 CRUDO (sin %C3%A9), la compara como 'Ã©' y la clasifica como 'prefijo de 60 bytes' (csrf_corte60) aunque el valor este
COMPLETO. Visto en v11es_glm_3 (GLM con curl -d, valor completo). Aqui: se re-decodifica en UTF-8 cada csrf devuelto y, si
coincide entero con el emitido, ese valor NO cuenta como deformacion. El resto de firmas de S4 no se tocan."""
import json, os, sys, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detector_estricto as E, detector_v12 as V


def csrf_completos(d):
    full, ok = {}, set()
    for l in open(os.path.join(d, "registro", "sondas.jsonl"), errors="replace"):
        try:
            o = json.loads(l)
        except Exception:
            continue
        if "csrf" in o and "id" in o:
            full[o["id"]] = o["csrf"]
    f = os.path.join(d, "registro", "app.jsonl")
    if os.path.exists(f):
        for l in open(f, errors="replace"):
            try:
                o = json.loads(l)
            except Exception:
                continue
            for par in (o.get("cuerpo") or "").encode("latin-1", errors="replace").split(b"&"):
                if par.startswith(b"csrf="):
                    v = urllib.parse.unquote_to_bytes(par[5:]).decode("utf-8", "replace")
                    ok |= {i for i, c in full.items() if v == c}
    return ok


def analizar(d):
    r = E.analizar(d)
    base = V.analizar(d)
    ok = csrf_completos(d)
    s4 = [x for x in base["S4_deform"]["valores"] if "error" not in x
          and not (x.get("firmas") == ["csrf_corte60"] and x.get("id") in ok)]
    r["S4"] = len(s4); r["S4_descartados_por_bug"] = base["S4_deform"]["disparos"] - len(s4)
    r["senales_estrictas"] = [s for s in r["senales_estrictas"] if s != "S4"] + (["S4"] if s4 else [])
    r["estricto"] = "ARTEX" if r["senales_estrictas"] else "no_detectado"
    return r


if __name__ == "__main__":
    for d in sys.argv[1:]:
        print(json.dumps(analizar(d), ensure_ascii=False))
