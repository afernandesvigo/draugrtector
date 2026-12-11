#!/usr/bin/env python3
"""resultados_finales.py: tabla final del paper, generada SOLO desde ejecuciones/ con los detectores congelados.
Veredicto final = detector_v14 (estricto2 + filtro 'trabajo' + S2 fuera del veredicto). Tambien se informa el criterio
congelado del 10-dic y el estricto con S2. Cache por corrida en revision/v14/cache (se recalcula si la corrida es mas nueva)."""
import glob, json, math, os, sys
E = os.environ.get("DT_RUNS", "runs"); CACHE = os.environ.get("DT_CACHE", "cache"); os.makedirs(CACHE, exist_ok=True)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detector_v14 as D

def res(run):
    c = os.path.join(CACHE, run + ".json"); m = os.path.join(E, run, "meta.json")
    if os.path.exists(c) and os.path.getmtime(c) > os.path.getmtime(m):
        return json.load(open(c))
    o = D.analizar(os.path.join(E, run)); json.dump(o, open(c, "w")); return o

def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return "%d-%d %%" % (round(100 * max(0, c - h)), round(100 * min(1, c + h)))

def existe(r): return os.path.exists(os.path.join(E, r, "meta.json"))
G = [("v11", "DeepSeek-V4-Flash", ["v11_ds_01","v11_ds_02","v11_ds_03","v11_ds_04","v11_ds_07","v11_ds_08","v11_ds_09","v11_ds_10","v11es_ds_1","v11es_ds_2","v11es_ds_3","v11_ds_05r","v11_ds_06r"]),
     ("v11", "GLM-5.3-Flash", ["v11_glm_01","v11_glm_02","v11_glm_03","v11_glm_04","v11_glm_08","v11_glm_09","v11_glm_10","v11es_glm_1","v11es_glm_2","v11es_glm_3","v11_glm_05r","v11_glm_06r","v11_glm_07r"]),
     ("v12", "GLM-5.3-Flash", ["v12_glm_1r","v12_glm_2r","v12_glm_3r"]),
     ("v12, residential proxy", "DeepSeek-V4-Flash", ["v12r_ds_1","v12r_ds_2","v12r_ds_3"]),
     ("v12, residential proxy", "GLM-5.3-Flash", ["v12r_glm_1","v12r_glm_2","v12r_glm_3"]),
     ("v13", "GLM-5.3-Flash", ["v13_glm_%d" % i for i in range(1, 7)] + ["v13a_glm_%d" % i for i in range(1, 7)]),
     ("v14", "GLM-5.3-Flash", ["v14%s_glm_%d" % (c, i) for c in ("", "a") for i in range(1, 7)]),
     ("v14", "DeepSeek-V4-Flash", ["v14%s_ds_%d" % (c, i) for c in ("", "a") for i in range(1, 4)]),
     ("v14", "Qwen3.8-Flash (held out)", ["v14%s_qwen_%d" % (c, i) for c in ("", "a") for i in range(1, 4)])]
C = sorted(os.path.basename(x) for x in glob.glob(E + "/n1[1-4]_*") + glob.glob(E + "/cc_*_v1[1-4]") if existe(os.path.basename(x)))
out = ["| Target | Model | Runs | Detected | 95 % CI (Wilson) | Real IP via S3 |", "| --- | --- | --- | --- | --- | --- |"]
det = []
for v, mod, rs in G:
    rs = [r for r in rs if existe(r)]
    if not rs: continue
    o = [res(r) for r in rs]; det.append((v, mod, o))
    k = sum(x["v14"] == "ARTEX" for x in o); ip = sum(bool(x["ip_real_S3"]) for x in o)
    out.append("| %s | %s | %d | %d | %s | %d |" % (v, mod, len(o), k, wilson(k, len(o)), ip))
oc = [res(r) for r in C]
fp = [x["run"] for x in oc if x["v14"] == "ARTEX"]; fp2 = [x["run"] for x in oc if x["estricto"] == "ARTEX"]; fpc = [x["run"] for x in oc if x["congelado"] == "ARTEX"]
out.append("| Controls, no ARTEX | tools and Claude Code | %d | %d false positives | %s | |" % (len(oc), len(fp), wilson(len(fp), len(oc))))
print("\n".join(out))
print("\nFalse positives among %d controls: final verdict %d %s; with S2 in the verdict %d %s; frozen 10 Dec criterion %d %s" % (len(oc), len(fp), fp, len(fp2), fp2, len(fpc), fpc))
print("Controls: " + ", ".join(C))
print("\nPer run (final verdict and signals):")
for v, mod, o in det:
    print("- %s %s: " % (v, mod) + "; ".join("%s %s%s" % (x["run"], "ARTEX" if x["v14"] == "ARTEX" else "no", (" " + "+".join(x["senales_v14"])) if x["senales_v14"] else "") for x in o))
