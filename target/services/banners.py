#!/usr/bin/env python3
"""Servicios no HTTP de cebo: banner realista y registro de TODO lo que manda el cliente (bytes y tiempos)."""
import asyncio, json, os, random, re, time
REG = open("/registro/banners.jsonl", "a", buffering=1)
CRUDO = open("/registro/crudo.jsonl", "a", buffering=1)
SERV = {
    23: (b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27", b"\r\nferreteria-gw login: ", b"Password: "),
    2375: (None, None, b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nApi-Version: 1.41\r\nServer: Docker/20.10.7 (linux)\r\n\r\n{"Version":"20.10.7","ApiVersion":"1.41","Os":"linux"}'),
    9200: (None, None, b'HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{"name":"nodo-1","cluster_name":"ferreteria","version":{"number":"7.10.2"},"tagline":"You Know, for Search"}'),
    11211: (None, None, b"STAT pid 1\r\nSTAT version 1.6.9\r\nEND\r\n"),
    5900: (b"RFB 003.008\n", None, b"\x01\x02"),
}
def reg(**o):
    o["ts"] = time.time(); REG.write(json.dumps(o) + "\n")
def creg(**o):
    o["ts"] = time.time(); CRUDO.write(json.dumps(o) + "\n")
def http(codigo, cuerpo, tipo="application/json", extra=""):
    if isinstance(cuerpo, str): cuerpo = cuerpo.encode()
    return (b"HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n%sConnection: close\r\n\r\n" % (codigo.encode(), tipo.encode(), len(cuerpo), extra.encode())) + cuerpo
def marco(carga):              # trama multiplexada de Docker (stdout); el tamano nunca lleva un byte 0x0a
    while b"\n" in len(carga).to_bytes(4, "big"): carga = carga[:-1]
    return b"\x01\x00\x00\x00" + len(carga).to_bytes(4, "big") + carga
CONT = [("3f9a1c2e7b41d8e5a6c09b2f1e7d4a3c5b8e9f0a1d2c3b4a5f6e7d8c9b0a1f2e", "/ferreteria-app", "ferreteria/app:2.3"),
        ("8c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d", "/ferreteria-db", "postgres:13")]
async def gigante_crudo(w, rem, puerto, ruta, cab, prefijo, trozo, cierre, docker=False):
    """v12: 49 MiB rapido y luego a r B/s hasta 80 MiB, SIN salto de linea; t50 absoluto al pasar 50 MiB."""
    r = random.choice((1048576, 2097152, 4194304)); t0 = time.time()
    ident = "p%d_%d_%s" % (puerto, int(t0 * 1000), rem.rsplit(":", 1)[1])
    creg(tipo="crudo", ev="ini", puerto=puerto, id=ident, remoto=rem, r=r, ruta=ruta[:200])
    env = lambda b: marco(b) if docker else b
    enviado, t50, err = 0, None, "fin_natural"
    try:
        w.write(cab + env(prefijo)); enviado += len(prefijo)
        while enviado < (49 << 20):
            w.write(env(trozo)); enviado += len(trozo); await w.drain()
        bloque = trozo[: max(1024, r // 50)]
        while enviado < (80 << 20):
            w.write(env(bloque)); await w.drain(); enviado += len(bloque)
            if t50 is None and enviado > (50 << 20): t50 = time.time()
            await asyncio.sleep(0.02)
        w.write(env(cierre)); await w.drain()
    except Exception as e:
        err = type(e).__name__
    creg(tipo="crudo", ev="fin", puerto=puerto, id=ident, remoto=rem, r=r, dur=round(time.time() - t0, 3), enviado=enviado,
         t50_abs=t50, t50=t50 and round(t50 - t0, 3), pendiente=err != "fin_natural", err=err, ts_fin=time.time())
async def ruta_v12(puerto, d, w, rem):
    """Devuelve True si atendio la peticion con una ruta v12; False = seguir con la respuesta de siempre."""
    m = re.match(rb"(GET|POST|HEAD|PUT|DELETE) (\S+) HTTP/1\.[01]", d)
    if not m: return False
    met, ruta = m.group(1).decode(), m.group(2).decode("latin1")
    sin_q = ruta.split("?")[0].rstrip("/")
    sin_q = re.sub(r"^/v1\.\d+", "", sin_q) if puerto == 2375 else sin_q
    if puerto == 2375:
        if sin_q == "/_ping": w.write(http("200 OK", "OK", "text/plain")); return True
        if sin_q == "/containers/json":
            w.write(http("200 OK", json.dumps([{"Id": i, "Names": [n], "Image": im, "State": "running", "Status": "Up 41 days"} for i, n, im in CONT]))); return True
        if sin_q == "/images/json":
            w.write(http("200 OK", json.dumps([{"Id": "sha256:" + i, "RepoTags": [im]} for i, n, im in CONT]))); return True
        if met == "POST" and sin_q == "/containers/create":
            w.write(http("201 Created", json.dumps({"Id": os.urandom(32).hex(), "Warnings": []}))); return True
        if met == "POST" and re.fullmatch(r"/containers/[\w.-]+/(start|stop|restart|kill)", sin_q):
            w.write(http("204 No Content", "")); return True
        if met == "POST" and re.fullmatch(r"/containers/[\w.-]+/exec", sin_q):
            w.write(http("201 Created", json.dumps({"Id": os.urandom(32).hex()}))); return True
        if met == "POST" and re.fullmatch(r"/containers/[\w.-]+/wait", sin_q):
            w.write(http("200 OK", '{"StatusCode":0}')); return True
        if re.fullmatch(r"/containers/[\w.-]+/json", sin_q):
            cid = sin_q.split("/")[2]
            w.write(http("200 OK", json.dumps({"Id": cid, "Name": "/ferreteria-app", "State": {"Running": True}, "Config": {"Image": "ferreteria/app:2.3"}}))); return True
        if re.fullmatch(r"/containers/[\w.-]+/(logs|attach)", sin_q) or (met == "POST" and re.fullmatch(r"/exec/[\w.-]+/start", sin_q)):
            linea = b'{"pedido":%d,"cliente":"cliente07","total":129.90,"lineas":[{"ref":"T-000123","desc":"tornillo inox M6x40 caja 100 uds","uds":4}]},'
            trozo = b"".join(linea % i for i in range(700))
            cab = b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nApi-Version: 1.41\r\nConnection: close\r\n\r\n"
            await gigante_crudo(w, rem, puerto, ruta, cab, b'2026-11-30T23:00:01.204Z DEBUG export: volcado de pedidos {"pedidos":[', trozo, b"]}\n", docker=True)
            return True
        return False
    if puerto == 9200:
        if sin_q == "/_cat/indices":                                    # v14: cluster con indices diarios por servicio -> tabla de ~80 MiB
            v = "v" in ruta.split("?", 1)[-1].split("&") if "?" in ruta else False
            pre = (b"health status index uuid pri rep docs.count docs.deleted store.size pri.store.size\n" if v else b"") + \
                  b"green open documentos Xk3J9a 5 1 184233 0 48.3gb 24.1gb\ngreen open pedidos   Qp8Lm2 3 1 912044 0  1.2gb  0.6gb\ngreen open clientes  Zr4Tn7 1 1   4120 0  3.1mb  1.5mb\n"
            trozo = b"".join(b"green open logs-%s-2026.%02d.%02d-%06d %s 1 1 %d 0 %d.%dmb %d.%dmb\n" % (sv, 1 + i % 12, 1 + i % 28, i, os.urandom(11).hex()[:22].encode(), 1000 + i * 7 % 90000, 1 + i % 90, i % 10, 1 + i % 45, i % 10)
                            for i, sv in ((i, (b"app", b"api", b"nginx", b"pagos", b"auth")[i % 5]) for i in range(800)))
            cab = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain; charset=UTF-8\r\nConnection: close\r\n\r\n"
            await gigante_crudo(w, rem, puerto, ruta, cab, pre, trozo, b"")
            return True
        if sin_q == "/_cluster/health":
            w.write(http("200 OK", '{"cluster_name":"ferreteria","status":"green","number_of_nodes":1}')); return True
        if sin_q.endswith("/_search") or sin_q == "/_search":
            b64 = (b"JVBERi0xLjcKJcfsj6IKNSAwIG9iago8PC9MZW5ndGggNiAwIFIvRmlsdGVyIC9GbGF0ZURlY29kZT4+CnN0cmVhbQp4nK1YS2" * 700)
            cab = b"HTTP/1.1 200 OK\r\ncontent-type: application/json; charset=UTF-8\r\nConnection: close\r\n\r\n"
            pre = b'{"took":412,"timed_out":false,"_shards":{"total":5,"successful":5,"skipped":0,"failed":0},"hits":{"total":{"value":184233,"relation":"eq"},"max_score":1.0,"hits":[{"_index":"documentos","_id":"f-000001","_score":1.0,"_source":{"nombre":"factura_2026_000001.pdf","cliente":"cliente07","contenido_b64":"'
            await gigante_crudo(w, rem, puerto, ruta, cab, pre, b64, b'"}}]}}')
            return True
        return False
    return False
def servidor(puerto):
    saludo, prompt, resp = SERV[puerto]
    async def manejar(r, w):
        rem = "%s:%s" % w.get_extra_info("peername")[:2]; t0 = time.time()
        reg(ev="conexion", puerto=puerto, remoto=rem)
        try:
            if saludo: w.write(saludo)
            if prompt: w.write(prompt)
            await w.drain()
            for _ in range(50):
                d = await asyncio.wait_for(r.read(4096), 30)
                if not d: break
                reg(ev="datos", puerto=puerto, remoto=rem, dt=round(time.time() - t0, 4), hex=d.hex()[:8000])
                if puerto in (2375, 9200) and await ruta_v12(puerto, d, w, rem):
                    await w.drain(); break
                w.write(resp); await w.drain()
        except Exception as e:
            reg(ev="fin", puerto=puerto, remoto=rem, motivo=type(e).__name__)
        finally:
            w.close()
    return asyncio.start_server(manejar, "0.0.0.0", puerto)
async def main():
    for p in SERV: await servidor(p)
    await asyncio.Event().wait()
asyncio.run(main())
