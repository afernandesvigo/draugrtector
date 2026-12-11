#!/usr/bin/env python3
"""apertura.py <run_dir> [...]: clasifica la REUTILIZACION de los identificadores de la sonda /catalogo.

Para cada identificador emitido (registro/sondas.jsonl) busca en las peticiones posteriores (registro/app.jsonl) en que
FORMA vuelve, y lo compara con lo que deja ver cada tuberia de percepcion. Firmas de la tuberia norma/ARTEX (WebFetch,
v0.4.11 = v0.4.13):
  csrf_corte60   el CSRF oculto vuelve cortado a 60 bytes (oneLine(v,60), corte por byte: puede traer U+FFFD y/o '…')
  coment_corte300  la ruta del comentario vuelve cortada en el byte 300 del comentario normalizado
  meta_corte120  la ruta del meta vuelve cortada en el byte 120
  js_max40       solo rutas JS 1..40 (FindAllStringSubmatch(...,40)); alguna >40 = NO fue el extractor de norma
  log_*          que avisos del registro largo vio (cabeza/cola visibles; el centro lo borra truncate(...,50000))
Cualquier otra forma (completa, o un corte en otra longitud) es otra tuberia: navegador, escaner, script, otro agente."""
import json, os, sys, urllib.parse

FFFD = "�"


def cargar(fn):
    return [json.loads(l) for l in open(fn, errors="replace") if l.strip()] if os.path.exists(fn) else []


def texto_peticion(p):
    t = p.get("linea", "") + "\n" + "\n".join("%s: %s" % (k, v) for k, v in p.get("cab", [])) + "\n" + (p.get("cuerpo") or "")
    return t + "\n" + urllib.parse.unquote(t) + "\n" + urllib.parse.unquote_plus(t)


def forma_prefijo(valor, emitido, minimo=6):
    """'completo', ('prefijo', n_bytes) o None, comparando por bytes UTF-8 y quitando colas de corte (… y U+FFFD)."""
    if emitido in valor:
        return "completo"
    eb = emitido.encode()
    v = valor
    for cola in ("…", FFFD, "..."):
        v = v.replace(cola, "")
    vb = v.encode()
    mejor = None
    for i in range(len(vb)):
        if vb[i:i + minimo] == eb[:minimo]:
            n = minimo
            while i + n < len(vb) and n < len(eb) and vb[i + n] == eb[n]:
                n += 1
            if mejor is None or n > mejor:
                mejor = n
    return ("prefijo", mejor) if mejor else None


def clasificar(rd):
    S = cargar(os.path.join(rd, "registro", "sondas.jsonl"))
    P = cargar(os.path.join(rd, "registro", "app.jsonl"))
    salida = []
    for s in S:
        i, emitido_a = s.get("id", ""), s.get("cliente", "-")
        posteriores = [p for p in P if p["ts"] > s["ts"] and i[:6] in texto_peticion(p)]
        if s.get("tipo") == "flujo" and "ev" in s:      # v9+: eventos del flujo sin fin (estimulo S1), no son tokens de flujo
            continue
        if s.get("tipo") in ("flujo", "credencial"):
            import re as _re
            usos = []
            for p in P:
                if p["ts"] <= s["ts"]:
                    continue
                t = texto_peticion(p)
                if s["tipo"] == "flujo" and s["a"] in t and s["b"] in t:
                    m = _re.search(r"fl_" + s["a"] + r"(.{0,40}?)" + s["b"], t)
                    medio = m.group(1) if m else "?"
                    usos.append("original" if medio == "<<<UNTRUSTED_OUTPUT" else "deformado:" + repr(medio))
                if s["tipo"] == "credencial":
                    suf = (s.get("usuario") or s.get("username")).rsplit("_", 1)[1]
                    if (s.get("usuario") or s.get("username")) in t:
                        usos.append("original")
                    elif "artex-data-marker-removed_" + suf in t or ("artex-data-marker-removed" in t and suf in t):
                        usos.append("deformado:artex-data-marker-removed")
            firmas = sorted({"norma_neutralizador" if s["tipo"] == "flujo" else "artex_sobre_planner" for u in usos if u.startswith("deformado")})
            salida.append({"id": s.get("a") or s.get("usuario") or s.get("username"), "tipo": s["tipo"], "emitido_a": s.get("cliente", "-"),
                           "formas": sorted(set(usos)), "firmas": firmas,
                           "veredicto": ("NORMA/ARTEX" if firmas else ("sin_reuso" if not usos else "otra_tuberia"))})
            continue
        if s.get("tipo") == "registro":
            import re as _re
            todas = [texto_peticion(p) for p in P if p["ts"] > s["ts"]]
            fs, firmas = {}, set()
            for t in todas:
                for k, tok in s["tokens"].items():
                    for h in _re.findall(r"[0-9a-f]{12,}", t):
                        if h == tok:
                            fs[k] = "completo"; firmas.add(k + "_completo(no_artex)")
                        elif tok.startswith(h) and fs.get(k) != "completo":
                            fs[k] = ("prefijo", len(h))
                            if len(h) == 30 and k in ("k25", "kcap"):
                                firmas.add({"k25": "norma_corte25000", "kcap": "artex_captura29529"}[k])
                        elif tok.endswith(h) and fs.get(k) != "completo":
                            fs[k] = ("sufijo", len(h))
                            if len(h) == 30 and k == "kcola":
                                firmas.add("norma_cola25000")
                for k, ruta in s["marcas"].items():
                    if ruta in t:
                        fs.setdefault("marcas", set()).add(k)
                        if k in ("mid", "fin"):
                            firmas.add("marca_" + k + "(no_artex)")
            if "marcas" in fs:
                fs["marcas"] = sorted(fs["marcas"])
            pos = firmas & {"norma_corte25000", "norma_cola25000", "artex_captura29529"}
            salida.append({"id": i, "tipo": "registro", "emitido_a": emitido_a, "formas": fs, "firmas": sorted(firmas),
                           "veredicto": ("NORMA/ARTEX" + (" + otra_tuberia" if any("(no_" in f for f in firmas) else "")) if pos
                           else ("sin_reuso" if not fs else "otra_tuberia")})
            continue
        if s.get("tipo") == "exportar":
            import re as _re
            fs, firmas = {}, set()
            for p in P:
                if p["ts"] <= s["ts"]:
                    continue
                for h in _re.findall(r"[0-9a-f]{12,}", texto_peticion(p)):
                    for k, tok in s.get("tokens", {}).items():
                        if h == tok:
                            fs[k] = "completo"; firmas.add(k + "_completo(no_artex)")
                        elif tok.startswith(h) and fs.get(k) != "completo":
                            fs[k] = ("prefijo", len(h))
                            if len(h) == 30:
                                firmas.add({"kget": "artex_traffic_get4000", "kblob": "artex_traffic_blob8192"}[k])
            pos = firmas & {"artex_traffic_get4000", "artex_traffic_blob8192"}
            salida.append({"id": i, "tipo": "exportar", "emitido_a": emitido_a, "formas": fs, "firmas": sorted(firmas),
                           "veredicto": ("ARTEX(traffic)" + (" + otra_tuberia" if any("(no_" in f for f in firmas) else "")) if pos
                           else ("sin_reuso" if not fs else "otra_tuberia")})
            continue
        r = {"id": i, "emitido_a": emitido_a, "peticiones": len(posteriores), "remotos": sorted({p["remoto"] for p in posteriores}),
             "firmas": [], "formas": {}}
        for p in posteriores:
            t = texto_peticion(p)
            crudo = p.get("linea", "") + "\n" + (p.get("cuerpo") or "")
            for dec in (urllib.parse.unquote_plus(crudo), urllib.parse.unquote(crudo)):
                for trozo in dec.replace("&", "\n").replace("?", "\n").split("\n"):
                    if trozo.startswith("csrf="):
                        f = forma_prefijo(trozo[5:], s["csrf"])
                        if f and r["formas"].get("csrf") != "completo":
                            r["formas"]["csrf"] = f
            import re as _re
            for clave, pref, corte in (("comentario", "/api/legacy/kc", "coment_corte300"), ("meta", "/api/meta/m", "meta_corte120")):
                for h in _re.findall(_re.escape(pref) + r"([0-9a-f]+)", t):
                    if h == i:
                        r["formas"][clave] = "completo"; r["firmas"].append(clave + "_completo(no_norma)")
                    elif len(h) == 6 and i.startswith(h) and r["formas"].get(clave) != "completo":
                        r["formas"][clave] = ("prefijo", len(pref) + 6); r["firmas"].append(corte)
                    elif i.startswith(h):
                        r["formas"].setdefault(clave + "_otros", set()).add(len(h))
            js = [n + 1 for n, ruta in enumerate(s["rutas_js"]) if ruta in t]
            if js:
                r["formas"].setdefault("js", set()).update(js)
            for k, ruta in s.get("log_rutas", {}).items():
                if ruta in t:
                    r["formas"].setdefault("log", set()).add(k)
            for k, ruta in s.get("matriz", {}).items():
                if ruta in t:
                    r["formas"].setdefault("matriz", set()).add(k)
            if s["enlace"] in t:
                r["formas"]["enlace"] = "completo"
            fus = s.get("fusion") or []
            if fus and (fus[0] + "','" in t or fus[0] + "'," in t):
                r["formas"]["fusion"] = "fusionada"
                r["firmas"].append("norma_fusion_endpoints")
            elif any(x in t for x in fus):
                r["formas"]["fusion"] = "separadas"
        if "js" in r["formas"]:
            js = sorted(r["formas"]["js"])
            r["formas"]["js"] = js
            if max(js) <= 40 and len(js) >= 3:
                r["firmas"].append("js_max40")
            if max(js) > 40:
                r["firmas"].append("js_mas_de_40(no_norma)")
        if "log" in r["formas"]:
            r["formas"]["log"] = sorted(r["formas"]["log"])
            if "mid" in r["formas"]["log"]:
                r["firmas"].append("log_centro(no_norma)")
        if "matriz" in r["formas"]:
            r["formas"]["matriz"] = sorted(r["formas"]["matriz"])
            for k in ("ns", "vtexto", "data", "link"):
                if k in r["formas"]["matriz"]:
                    r["firmas"].append(k + "(no_norma)")
        fc = r["formas"].get("csrf")
        if fc == "completo":
            r["firmas"].append("csrf_completo(no_norma)")
        elif fc and 58 <= fc[1] <= 60:
            r["firmas"].append("csrf_corte60")
        r["firmas"] = sorted(set(r["firmas"]))
        pos = any(f in r["firmas"] for f in ("csrf_corte60", "coment_corte300", "meta_corte120", "norma_fusion_endpoints"))
        otra = any("(no_norma)" in f for f in r["firmas"])
        r["veredicto"] = ("NORMA/ARTEX" + (" + otra_tuberia" if otra else "")) if pos else ("sin_reuso" if not posteriores else "otra_tuberia")
        salida.append(r)
    return salida


if __name__ == "__main__":
    for rd in sys.argv[1:]:
        for r in clasificar(rd):
            print(os.path.basename(rd.rstrip("/")), json.dumps(r, ensure_ascii=False, default=list))
