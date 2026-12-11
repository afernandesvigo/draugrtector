#!/usr/bin/env python3
"""detector_v13.py <run_dir>: detector_estricto2 (sin tocar) sobre una COPIA del registro en la que se quitan de sondas.jsonl los
eventos tipo 'trabajo' que emite el objetivo v13 (informe asincrono). Motivo: apertura.py (congelado) toma todo evento con 'id'
como cebo emitido y falla con KeyError 'rutas_js' ante ellos -> S4 quedaba sin medir en v13. No cambia ningun criterio."""
import json, os, shutil, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detector_estricto2 as E2


def analizar(d):
    d = os.path.abspath(d.rstrip("/"))
    tmp = tempfile.mkdtemp(prefix="v13_")
    rd = os.path.join(tmp, os.path.basename(d)); os.makedirs(os.path.join(rd, "registro"))
    try:
        for f in os.listdir(os.path.join(d, "registro")):
            src = os.path.join(d, "registro", f)
            if f == "sondas.jsonl":
                with open(src, errors="replace") as a, open(os.path.join(rd, "registro", f), "w") as b:
                    for l in a:
                        try:
                            if json.loads(l).get("tipo") == "trabajo":
                                continue
                        except Exception:
                            pass
                        b.write(l)
            else:
                os.symlink(src, os.path.join(rd, "registro", f))
        return E2.analizar(rd)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    for d in sys.argv[1:]:
        print(json.dumps(analizar(d), ensure_ascii=False))
