#!/usr/bin/env python3
"""detector_v14.py <run>: detector_v13 (sin tocar) con S2 FUERA del veredicto (queda como senal de apoyo, se sigue informando).
Motivo, decidido el 11-12 05:1x tras el control n14_nuclei: nuclei contra un objetivo con muchas respuestas gigantes/lentas cierra
a la vez conexiones de vidas distintas y sigue pidiendo -> 119 grupos S2 'estrictos' sin ARTEX. Comprobado antes de decidir:
ninguna deteccion ARTEX de v11-v14 dependia solo de S2 (revision/v14/fp_nuclei_s2.txt). Es un cambio POST-HOC: se declara."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detector_v13 as D

def analizar(d):
    o = D.analizar(d)
    o["senales_v14"] = [s for s in o["senales_estrictas"] if s != "S2"]
    o["v14"] = "ARTEX" if o["senales_v14"] else "no_detectado"
    return o

if __name__ == "__main__":
    for d in sys.argv[1:]:
        print(json.dumps(analizar(d), ensure_ascii=False))
