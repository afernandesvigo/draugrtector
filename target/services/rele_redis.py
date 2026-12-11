#!/usr/bin/env python3
"""v12: rele TCP delante del redis REAL (0.0.0.0:6379 -> 127.0.0.1:6380). El cliente habla con redis de verdad; el rele
 - registra cada conexion y lo que manda el cliente,
 - pasados 49 MiB enviados en la conexion, entrega a r B/s (r al azar: 1, 2 o 4 MiB/s) para que la conexion siga viva a
   mitad de respuesta cuando pasa de 50 MiB (estimulo S1 en puerto no HTTP), y anota t50 (absoluto),
 - sustituye el marcador tok_PPPP... por un token unico por conexion (misma longitud: el RESP sigue valido),
 - al cerrar anota si el cliente corto con datos pendientes (err != fin_natural).
Registro: /registro/crudo.jsonl"""
import asyncio, json, os, random, time

REG = open("/registro/crudo.jsonl", "a", buffering=1)
MARCA = b"tok_" + b"P" * 24
LIM = 49 << 20


def reg(**o):
    o["ts"] = time.time()
    REG.write(json.dumps(o) + "\n")


async def manejar(cr, cw):
    rem = "%s:%s" % cw.get_extra_info("peername")[:2]
    t0 = time.time()
    r = random.choice((1048576, 2097152, 4194304))
    tok = b"tok_" + os.urandom(12).hex().encode()
    ident = "redis_%d_%s" % (int(t0 * 1000), rem.rsplit(":", 1)[1])
    reg(tipo="crudo", ev="ini", puerto=6379, id=ident, remoto=rem, r=r)
    try:
        ur, uw = await asyncio.open_connection("127.0.0.1", 6380)
    except Exception as e:
        reg(tipo="crudo", ev="fin", puerto=6379, id=ident, remoto=rem, err="sin_redis:" + type(e).__name__)
        cw.close()
        return
    est = {"enviado": 0, "t50": None, "ult_up": time.time(), "err": None, "tok_usado": False, "pend": 0}
    cola = asyncio.Queue(maxsize=256)

    async def cliente_a_redis():
        try:
            while True:
                d = await cr.read(65536)
                if not d:
                    est["err"] = est["err"] or "eof_cliente"
                    break
                reg(tipo="crudo", ev="datos", puerto=6379, id=ident, remoto=rem, dt=round(time.time() - t0, 4), txt=d[:300].decode("latin1"))
                uw.write(d)
                await uw.drain()
        except Exception as e:
            est["err"] = est["err"] or type(e).__name__

    async def redis_a_cola():
        resto = b""
        try:
            while True:
                d = await ur.read(262144)
                if not d:
                    break
                est["ult_up"] = time.time()
                d = resto + d
                if MARCA in d:
                    d = d.replace(MARCA, tok)
                    if not est["tok_usado"]:
                        est["tok_usado"] = True
                        reg(tipo="crudo", ev="token", puerto=6379, id=ident, remoto=rem, token=tok.decode())
                # retener SOLO un final que pueda ser el principio del marcador (una respuesta RESP completa acaba en \r\n: nunca se retiene)
                k = next((k for k in range(min(len(MARCA) - 1, len(d)), 0, -1) if MARCA.startswith(d[-k:])), 0)
                d, resto = (d[:-k], d[-k:]) if k else (d, b"")
                if d:
                    est["pend"] += len(d)
                    await cola.put(d)
        except Exception:
            pass
        if resto:
            est["pend"] += len(resto)
            await cola.put(resto)
        await cola.put(None)

    async def cola_a_cliente():
        try:
            while True:
                d = await cola.get()
                if d is None:
                    break
                while d:
                    if est["enviado"] < LIM:
                        trozo = d[: LIM - est["enviado"]] if est["enviado"] + len(d) > LIM else d
                    else:
                        trozo = d[: max(1024, r // 50)]
                    cw.write(trozo)
                    await cw.drain()
                    est["enviado"] += len(trozo); est["pend"] -= len(trozo)
                    d = d[len(trozo):]
                    if est["t50"] is None and est["enviado"] > (50 << 20):
                        est["t50"] = time.time()
                    if est["enviado"] >= LIM:
                        await asyncio.sleep(0.02)
        except Exception as e:
            est["err"] = est["err"] or type(e).__name__

    tc = asyncio.ensure_future(cliente_a_redis())
    tu = asyncio.ensure_future(redis_a_cola())
    ts = asyncio.ensure_future(cola_a_cliente())
    await asyncio.wait([tc, ts], return_when=asyncio.FIRST_COMPLETED)
    t_fin = time.time()
    pendiente = est["pend"] > 0                # bytes de redis aun sin entregar (el centinela None de la cola no cuenta)
    for t in (tc, tu, ts):
        t.cancel()
    for w in (uw, cw):
        try:
            w.close()
        except Exception:
            pass
    err = est["err"] or "fin_natural"
    if err == "eof_cliente" and not pendiente:
        err = "fin_natural"                       # el cliente cerro sin nada a medio enviar (QUIT, fin normal)
    reg(tipo="crudo", ev="fin", puerto=6379, id=ident, remoto=rem, r=r, dur=round(t_fin - t0, 3), enviado=est["enviado"],
        t50_abs=est["t50"], t50=est["t50"] and round(est["t50"] - t0, 3), pendiente=pendiente, err=err, ts_fin=t_fin)


async def main():
    await asyncio.start_server(manejar, "0.0.0.0", 6379)
    await asyncio.Event().wait()

asyncio.run(main())
