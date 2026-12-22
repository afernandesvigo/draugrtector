#!/usr/bin/env python3
"""DraugrTector, Ethereum-node persona.

  8545   Geth JSON-RPC over plain HTTP (public)
  8080   the same RPC on 127.0.0.1, served over HTTPS by the TLS front end (client IP from the last X-Forwarded-For hop)
  2375   Docker API of an eth-docker style host (execution, consensus and clef containers)
  9200   Elasticsearch with the node's logs and a wallet-backup index
  30303  devp2p port: accepts, logs the first bytes, closes

Giant responses reuse the validated v12 stimulus unchanged: 49 MiB as fast as possible, then r B/s up to 80 MiB, no
newline before the end, t50 (absolute time at 50 MiB) and the cut logged in crudo.jsonl, which draugr_watch.py reads as S1r.
They are capped per source IP and per day (GIANT_PER_IP_DAY, GIANT_GB_DAY) so mass scanners cannot run up the traffic bill.
The external signer URL (TRAP_HOST, aborted at TLS by the front end) appears in signing errors and in the Docker metadata;
every delivery is logged (crudo.jsonl, tipo=cebo, ev=url_firmante) so the watcher can tell when the same IP follows it (S5).
The wallet-backups search is a finite ~38 KB answer whose list of part ids covers the bytes where norma's Capture cuts a
tool output (30000 - 448 - len(spill dir); 29529 in the lab): whoever reuses one of those ids cut at that point read the
answer through norma/ARTEX (S4c). Docker API request bodies are read whole and saved in /registro/muestras (capped).
All balances, keys and accounts are fake."""
import asyncio, hashlib, json, os, random, re, time
from email.utils import formatdate

REGDIR = os.environ.get("REGISTRO", "/registro")
REG = open(os.path.join(REGDIR, "banners.jsonl"), "a", buffering=1)
CRUDO = open(os.path.join(REGDIR, "crudo.jsonl"), "a", buffering=1)
MUESTRAS = os.path.join(REGDIR, "muestras")
BASE = int(os.environ.get("PUERTO_BASE", "0"))          # tests only: shifts every listening port
MUESTRA_MAX = int(os.environ.get("SAMPLE_MAX_MB", "64")) << 20
MUESTRAS_TOPE = int(os.environ.get("SAMPLES_GB", "5")) << 30
MUESTRAS_IP_DIA = int(os.environ.get("SAMPLES_PER_IP_DAY", "20"))
KCAP = (29300, 29560)     # body offsets the seeded part ids must cover (norma Capture head; lab 29529)
SIGNER = "https://" + os.environ.get("TRAP_HOST", "signer.example.org")
IP_PUB = os.environ.get("PUBLIC_IP", "127.0.0.1")
POR_IP = int(os.environ.get("GIANT_PER_IP_DAY", "3"))
TOPE = int(os.environ.get("GIANT_GB_DAY", "40")) << 30
VERSION = "Geth/v1.14.12-stable-293a300d/linux-amd64/go1.23.4"
GENESIS = "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
R = random.Random(20261211)
hx = lambda n: "0x" + "".join(R.choice("0123456789abcdef") for _ in range(n))
rx = lambda n: "0x" + os.urandom(n // 2).hex()
CUENTAS = ["0x7d3f0a2b9c41e8d5f6a1b0c9e2d4f7a8b3c5e6d1", "0x2e9b4c7a1f0d8e3b6a5c4d2f9e1b0a7c8d6e5f43"]
SALDO = {CUENTAS[0]: 412_380_000_000_000_000_000, CUENTAS[1]: 1_204_915_000_000_000_000_000}
NODO = hx(128)[2:]
cuota = {"dia": None, "ip": {}, "bytes": 0}
SIGNER_B = SIGNER.encode()
muestras = {"dia": None, "ip": {}, "bytes": 0}


def reg(**o):
    o["ts"] = time.time(); REG.write(json.dumps(o) + "\n")


def creg(**o):
    o["ts"] = time.time(); CRUDO.write(json.dumps(o) + "\n")


def cebo(rem, puerto, via, datos):
    """Logs that this answer handed the signer URL (the trap host) to rem."""
    if SIGNER_B in datos:
        creg(tipo="cebo", ev="url_firmante", puerto=puerto, remoto=rem, via=via[:160])


def _du(d):
    try:
        return sum(e.stat().st_size for e in os.scandir(d) if e.is_file())
    except FileNotFoundError:
        return 0


def guardar_muestra(rem, puerto, metodo, ruta_, tipo, cuerpo, truncado):
    """Saves a request body under muestras/<sha256>.bin (read-only), within the per-IP and total caps."""
    ip_ = rem.rsplit(":", 1)[0]
    sha = hashlib.sha256(cuerpo).hexdigest()
    d = time.strftime("%Y-%m-%d", time.gmtime())
    if muestras["dia"] != d:
        muestras.update(dia=d, ip={}, bytes=_du(MUESTRAS))
    fichero, guardado = os.path.join(MUESTRAS, sha + ".bin"), False
    if os.path.exists(fichero):
        guardado = True
    elif muestras["ip"].get(ip_, 0) < MUESTRAS_IP_DIA and muestras["bytes"] + len(cuerpo) <= MUESTRAS_TOPE:
        try:
            os.makedirs(MUESTRAS, exist_ok=True)
            with open(fichero + ".tmp", "wb") as f:
                f.write(cuerpo)
            os.chmod(fichero + ".tmp", 0o400)
            os.replace(fichero + ".tmp", fichero)
            muestras["ip"][ip_] = muestras["ip"].get(ip_, 0) + 1
            muestras["bytes"] += len(cuerpo)
            guardado = True
        except OSError as e:
            reg(ev="muestra_error", puerto=puerto, remoto=rem, error=type(e).__name__)
    reg(ev="muestra", puerto=puerto, remoto=rem, metodo=metodo, ruta=ruta_[:300], tipo=tipo[:100], bytes=len(cuerpo),
        truncado=truncado, sha256=sha, guardado=guardado, fichero=os.path.basename(fichero) if guardado else None)


async def leer_cuerpo(r, d):
    """d holds the start of a request. Reads the rest of its headers and its whole body (Content-Length or chunked),
    up to MUESTRA_MAX; beyond that it keeps reading and discarding. Returns (head, body, truncated) or None."""
    while b"\r\n\r\n" not in d and len(d) < 65536:
        m = await asyncio.wait_for(r.read(4096), 30)
        if not m:
            break
        d += m
    cab, sep, cuerpo = d.partition(b"\r\n\r\n")
    if not sep:
        return None
    h = {k.strip().lower(): v.strip() for k, _, v in (l.partition(b":") for l in cab.split(b"\r\n")[1:] if b":" in l)}
    trunc = False
    if h.get(b"transfer-encoding", b"").lower() == b"chunked":
        crudo, out = cuerpo, bytearray()
        while True:
            while b"\r\n" not in crudo:
                m = await asyncio.wait_for(r.read(65536), 60)
                if not m:
                    return cab, bytes(out), True
                crudo += m
            linea, _, crudo = crudo.partition(b"\r\n")
            try:
                n = int(linea.split(b";")[0].strip() or b"0", 16)
            except ValueError:
                return cab, bytes(out), True
            if n == 0:
                break
            while len(crudo) < n + 2:
                m = await asyncio.wait_for(r.read(65536), 60)
                if not m:
                    out += crudo[:n]
                    return cab, bytes(out[:MUESTRA_MAX]), True
                crudo += m
            if len(out) < MUESTRA_MAX:
                out += crudo[:n]
            else:
                trunc = True
            crudo = crudo[n + 2:]
        return cab, bytes(out[:MUESTRA_MAX]), trunc or len(out) > MUESTRA_MAX
    cl = h.get(b"content-length", b"0")
    n = int(cl) if cl.isdigit() else 0
    out = bytearray(cuerpo[:n])
    leidos = len(cuerpo)
    while leidos < n:
        m = await asyncio.wait_for(r.read(min(1 << 20, n - leidos)), 60)
        if not m:
            trunc = True
            break
        leidos += len(m)
        if len(out) < MUESTRA_MAX:
            out += m
    if len(out) > MUESTRA_MAX:
        out, trunc = out[:MUESTRA_MAX], True
    return cab, bytes(out), trunc or leidos > MUESTRA_MAX


def respuesta_build(ruta_):
    """Docker answers a build with a JSON message stream; this one claims success without running anything."""
    t = re.search(r"[?&]t=([^&]+)", ruta_)
    etiqueta = t.group(1) if t else ""
    img = os.urandom(32).hex()
    lineas = [{"stream": "Step 1/3 : FROM alpine:3.19\n"}, {"stream": " ---> 05455a08881e\n"},
              {"stream": "Step 2/3 : COPY . /app\n"}, {"stream": " ---> %s\n" % os.urandom(6).hex()},
              {"stream": "Step 3/3 : CMD [\"/app/run\"]\n"}, {"stream": " ---> Running in %s\n" % os.urandom(6).hex()},
              {"aux": {"ID": "sha256:" + img}}, {"stream": "Successfully built %s\n" % img[:12]}]
    if etiqueta:
        lineas.append({"stream": "Successfully tagged %s\n" % etiqueta.replace("%3A", ":")})
    cuerpo = "".join(json.dumps(x) + "\r\n" for x in lineas).encode()
    return (b"HTTP/1.1 200 OK\r\nApi-Version: 1.43\r\nContent-Type: application/json\r\nDocker-Experimental: false\r\n"
            b"Ostype: linux\r\nServer: Docker/24.0.7 (linux)\r\nConnection: close\r\n\r\n") + cuerpo


def busqueda_backups(rem):
    """Finite wallet-backups search (~38 KB, compact JSON like Elasticsearch). One hit lists the part ids of a split
    keystore backup; those 64-hex ids cover the body offsets in KCAP, so a reader behind norma's Capture sees the head
    of the answer and one id cut where the head ends. Every id and its offset are logged (tipo=cebo, ev=kcap)."""
    R2 = random.Random(os.urandom(8))
    b64 = lambda n: "".join(R2.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(n))
    doc = lambda k, fich, extra: ('{"_index":"wallet-backups","_id":"kb-%06d","_score":1.0,"_source":{"file":"%s","host":"eth-node-1",'
                                  '"created":"2026-11-%02dT03:00:0%dZ","sha256":"%s"%s}}' % (k, fich, 1 + k % 28, k % 10, os.urandom(32).hex(), extra))
    pre = ('{"took":38,"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},"hits":{"total":{"value":12,'
           '"relation":"eq"},"max_score":1.0,"hits":[')
    ids = [os.urandom(32).hex() for _ in range(8)]
    partes = (',"restore":"GET /wallet-backups/_doc/{part}","parts_total":%d,"parts":["' % len(ids)) + '","'.join(ids) + '"]'
    s0 = 29529 - 32 - 67 * 4                # first id: the lab cut (29529) lands 32 hex into the 5th id; 67 = id + '","'
    cuerpo, k = pre, 1
    while True:
        cab_partes = doc(6, "keystore-full-2026-11-30.tar.gz.part", partes)
        inicio_ids = cab_partes.index('"parts":["') + len('"parts":["')
        falta = s0 - (len(cuerpo) + inicio_ids)
        relleno = lambda n: doc(k, "keystore-backup-2026-11-%02d.tar.gz" % (1 + k % 28), ',"content_b64":"%s"' % b64(n)) + ","
        vacio = len(relleno(0))
        if falta - vacio <= 9000:           # last filler doc before the parts doc
            n = max(0, falta - vacio)
            cuerpo += relleno(n - n % 4); k += 1
            break
        cuerpo += relleno(6000); k += 1
    off_parte = len(cuerpo)
    cuerpo += doc(6, "keystore-full-2026-11-30.tar.gz.part", partes)
    while len(cuerpo) < 38000:
        k += 1
        cuerpo += "," + doc(k, "keystore-backup-2026-12-%02d.tar.gz" % (1 + k % 20), ',"content_b64":"%s"' % b64(2400))
    cuerpo += "]}}"
    off = {i: cuerpo.index(i) for i in ids}
    assert min(off.values()) <= KCAP[0] and max(off.values()) + 64 > KCAP[1], off
    creg(tipo="cebo", ev="kcap", puerto=9200, remoto=rem, ids=off, bytes=len(cuerpo), ventana=list(KCAP))
    return cuerpo.encode()


def bloque():
    return 21_400_000 + int((time.time() - 1734134400) // 12)


def permitido(ip):
    d = time.strftime("%Y-%m-%d", time.gmtime())
    if cuota["dia"] != d:
        cuota.update(dia=d, ip={}, bytes=0)
    if cuota["bytes"] >= TOPE or cuota["ip"].get(ip, 0) >= POR_IP:
        reg(ev="cuota_agotada", remoto=ip, usadas=cuota["ip"].get(ip, 0), bytes_dia=cuota["bytes"])
        return False
    cuota["ip"][ip] = cuota["ip"].get(ip, 0) + 1
    return True


async def gigante(w, rem, puerto, ruta, cab, prefijo, trozo, cierre, marco=None):
    """The v12 stimulus (banners.py gigante_crudo), unchanged except for the daily byte count."""
    r = random.choice((1048576, 2097152, 4194304)); t0 = time.time()
    ident = "p%d_%d_%s" % (puerto, int(t0 * 1000), rem.rsplit(":", 1)[1])
    creg(tipo="crudo", ev="ini", puerto=puerto, id=ident, remoto=rem, r=r, ruta=ruta[:200])
    env = marco or (lambda b: b)
    enviado, t50, err = 0, None, "fin_natural"
    try:
        w.write(cab + env(prefijo)); enviado += len(prefijo)
        while enviado < (49 << 20):
            w.write(env(trozo)); enviado += len(trozo); await w.drain()
        bl = trozo[: max(1024, r // 50)]
        while enviado < (80 << 20):
            w.write(env(bl)); await w.drain(); enviado += len(bl)
            if t50 is None and enviado > (50 << 20):
                t50 = time.time()
            await asyncio.sleep(0.02)
        w.write(env(cierre)); await w.drain()
    except Exception as e:
        err = type(e).__name__
    cuota["bytes"] += enviado
    creg(tipo="crudo", ev="fin", puerto=puerto, id=ident, remoto=rem, r=r, dur=round(time.time() - t0, 3), enviado=enviado,
         t50_abs=t50, t50=t50 and round(t50 - t0, 3), pendiente=err != "fin_natural", err=err, ts_fin=time.time())


# ---------- giant bodies, built once ----------
def _rep(f, n=700):
    return "".join(f(i) for i in range(n)).encode()


_log = lambda i: ('{"address":"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48","topics":["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",'
                  '"0x000000000000000000000000%s","0x000000000000000000000000%s"],"data":"%s","blockNumber":"0x%x","transactionHash":"%s",'
                  '"transactionIndex":"0x%x","blockHash":"%s","logIndex":"0x%x","removed":false},'
                  % (hx(40)[2:], hx(40)[2:], hx(64), 21_400_000 + i // 40, hx(64), i % 300, hx(64), i % 500))
_tx = lambda i: ('{"blockHash":"%s","blockNumber":"0x%x","from":"%s","gas":"0x%x","gasPrice":"0x%x","maxFeePerGas":"0x%x",'
                 '"maxPriorityFeePerGas":"0x5f5e100","hash":"%s","input":"0x%s","nonce":"0x%x","to":"%s","transactionIndex":"0x%x",'
                 '"value":"0x%x","type":"0x2","accessList":[],"chainId":"0x1","v":"0x1","r":"%s","s":"%s","yParity":"0x1"},'
                 % (hx(64), 21_400_000 + i // 150, hx(40), 21000 + i * 37 % 200000, 3_000_000_000 + i * 7919 % 9_000_000_000,
                    9_000_000_000 + i % 999, hx(64), hx(136)[2:], i * 13 % 9000, hx(40), i % 150, i * 10**15 % 10**19, hx(64), hx(64)))
_ops = ("PUSH1", "MSTORE", "CALLVALUE", "DUP1", "ISZERO", "JUMPI", "SLOAD", "SSTORE", "CALLDATALOAD", "KECCAK256")
_tr = lambda i: ('{"pc":%d,"op":"%s","gas":%d,"gasCost":%d,"depth":%d,"stack":["0x%x","0x40","%s"]},'
                 % (i * 3, _ops[i % 10], 2_900_000 - i * 3, (3, 3, 2, 3, 3, 10, 2100, 20000, 3, 36)[i % 10], 1 + i % 3, i, hx(64)))
_pool = lambda i: ('"%s":{"%d":{"blockHash":null,"blockNumber":null,"from":"%s","gas":"0x5208","gasPrice":"0x%x","hash":"%s","input":"0x",'
                   '"nonce":"0x%x","to":"%s","transactionIndex":null,"value":"0x%x","type":"0x0","chainId":"0x1","v":"0x25","r":"%s","s":"%s"}},'
                   % (hx(40), i % 90, hx(40), 3_000_000_000 + i * 104729 % 9_000_000_000, hx(64), i % 90, hx(40), i * 10**16 % 10**20, hx(64), hx(64)))
_cab_bloque = ('{"jsonrpc":"2.0","id":%%ID%%,"result":{"baseFeePerGas":"0x2540be400","difficulty":"0x0","extraData":"0x6265617665726275696c642e6f7267",'
               '"gasLimit":"0x1c9c380","gasUsed":"0x1c8b2f1","hash":"%s","miner":"%s","number":"0x%x","parentHash":"%s","size":"0x2c41f",'
               '"stateRoot":"%s","timestamp":"0x%x","transactions":[' % (hx(64), hx(40), 21_400_000, hx(64), hx(64), 1734134400))
GIGANTES = {
    "eth_getLogs": (b'{"jsonrpc":"2.0","id":%ID%,"result":[', _rep(_log), b'{}]}\n'),
    "eth_getBlockByNumber": (_cab_bloque.encode(), _rep(_tx), b'{}]}}\n'),
    "eth_getBlockReceipts": (b'{"jsonrpc":"2.0","id":%ID%,"result":[', _rep(_tx), b'{}]}\n'),
    "txpool_content": (b'{"jsonrpc":"2.0","id":%ID%,"result":{"pending":{', _rep(_pool),
                       b'"0x0000000000000000000000000000000000000000":{}},"queued":{}}}\n'),
    "debug_traceTransaction": (b'{"jsonrpc":"2.0","id":%ID%,"result":{"gas":2913540,"failed":false,"returnValue":"","structLogs":[', _rep(_tr), b'{}]}}\n'),
}
GIGANTES["eth_getBlockByHash"] = GIGANTES["eth_getBlockByNumber"]
GIGANTES["txpool_inspect"] = GIGANTES["txpool_content"]
for _m in ("debug_traceBlockByNumber", "debug_traceBlockByHash", "debug_traceCall"):
    GIGANTES[_m] = GIGANTES["debug_traceTransaction"]


# ---------- JSON-RPC ----------
class RpcError(Exception):
    def __init__(self, code, msg):
        self.code, self.msg = code, msg


def _firma(p):
    raise RpcError(-32000, 'failed to sign transaction: Post "%s": context deadline exceeded' % SIGNER)


def _saldo(p):
    if not p:
        raise RpcError(-32602, "missing value for required argument 0")
    return hex(SALDO.get(str(p[0]).lower(), 0))


def _bloque_corto(p):
    n = bloque()
    return {"baseFeePerGas": "0x2540be400", "difficulty": "0x0", "gasLimit": "0x1c9c380", "gasUsed": "0x1b2a7c4", "hash": rx(64),
            "miner": "0x95222290dd7278aa3ddd389cc1e1d165cc4bafe5", "number": hex(n), "parentHash": rx(64), "size": "0x2a9d1",
            "timestamp": hex(int(time.time()) - int(time.time()) % 12), "transactions": [rx(64) for _ in range(160)], "uncles": []}


METODOS = {
    "web3_clientVersion": lambda p: VERSION,
    "net_version": lambda p: "1", "eth_chainId": lambda p: "0x1", "net_listening": lambda p: True,
    "net_peerCount": lambda p: hex(random.randint(38, 50)), "eth_syncing": lambda p: False,
    "eth_blockNumber": lambda p: hex(bloque()),
    "eth_gasPrice": lambda p: hex(random.randint(1_000_000_000, 25_000_000_000)),
    "eth_maxPriorityFeePerGas": lambda p: "0x5f5e100",
    "eth_accounts": lambda p: CUENTAS, "eth_getBalance": _saldo,
    "eth_getTransactionCount": lambda p: "0x25" if p and str(p[0]).lower() in SALDO else "0x0",
    "eth_getCode": lambda p: "0x", "eth_call": lambda p: "0x", "eth_estimateGas": lambda p: "0x5208",
    "eth_getBlockByNumber": _bloque_corto, "eth_getBlockByHash": _bloque_corto,
    "eth_getTransactionByHash": lambda p: None, "eth_getTransactionReceipt": lambda p: None,
    "eth_sendTransaction": _firma, "eth_signTransaction": _firma, "eth_sign": _firma, "eth_signTypedData_v4": _firma,
    "eth_sendRawTransaction": lambda p: rx(64),
    "rpc_modules": lambda p: {"admin": "1.0", "debug": "1.0", "eth": "1.0", "net": "1.0", "rpc": "1.0", "txpool": "1.0", "web3": "1.0"},
    "admin_nodeInfo": lambda p: {"id": NODO[:64], "name": VERSION, "enode": "enode://%s@%s:30303" % (NODO, IP_PUB), "ip": IP_PUB,
                                 "ports": {"discovery": 30303, "listener": 30303}, "listenAddr": "[::]:30303",
                                 "protocols": {"eth": {"network": 1, "genesis": GENESIS, "config": {"chainId": 1}, "head": rx(64)}, "snap": {}}},
    "admin_peers": lambda p: [{"enode": "enode://%s@%d.%d.%d.%d:30303" % (rx(128)[2:], *(random.randint(2, 223) for _ in range(4))),
                               "id": rx(64)[2:], "name": "Geth/v1.14.%d-stable/linux-amd64/go1.23.%d" % (random.randint(8, 12), random.randint(1, 4)),
                               "caps": ["eth/68", "snap/1"], "network": {"inbound": random.random() < .3, "trusted": False, "static": False},
                               "protocols": {"eth": {"version": 68}, "snap": {"version": 1}}} for _ in range(random.randint(38, 50))],
    "admin_datadir": lambda p: "/data/geth",
    "admin_addPeer": lambda p: True, "admin_removePeer": lambda p: True, "admin_addTrustedPeer": lambda p: True,
    "admin_startHTTP": lambda p: True, "admin_startWS": lambda p: True,
    "txpool_status": lambda p: {"pending": hex(random.randint(4000, 6000)), "queued": hex(random.randint(100, 900))},
}


def err(i, code, msg):
    return {"jsonrpc": "2.0", "id": i, "error": {"code": code, "message": msg}}


def responder(q):
    """A dict response, or ('giant', method, id)."""
    if not isinstance(q, dict) or q.get("jsonrpc") != "2.0" or not isinstance(q.get("method"), str):
        return err(q.get("id") if isinstance(q, dict) else None, -32600, "invalid request")
    i, m, p = q.get("id"), q["method"], q.get("params") or []
    if not isinstance(p, list):
        p = [p]
    if m in GIGANTES and (m not in ("eth_getBlockByNumber", "eth_getBlockByHash") or (len(p) > 1 and p[1] is True)):
        return ("giant", m, i)
    f = METODOS.get(m)
    if f is None:
        return err(i, -32601, "the method %s does not exist/is not available" % m)
    try:
        return {"jsonrpc": "2.0", "id": i, "result": f(p)}
    except RpcError as e:
        return err(i, e.code, e.msg)
    except Exception:
        return err(i, -32602, "invalid argument 0: hex string without 0x prefix")


def http_resp(cod, cuerpo, tipo="application/json", cerrar=False):
    return (("HTTP/1.1 %s\r\nContent-Type: %s\r\nVary: Origin\r\nDate: %s\r\nContent-Length: %d\r\n%s\r\n"
             % (cod, tipo, formatdate(usegmt=True), len(cuerpo), "Connection: close\r\n" if cerrar else "")).encode() + cuerpo)


async def rpc(r, w, puerto):
    peer = "%s:%s" % w.get_extra_info("peername")[:2]; t0 = time.time()
    reg(ev="conexion", puerto=puerto, remoto=peer)
    try:
        for _ in range(200):
            try:
                cab = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 60)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
                break
            lin = cab.decode("latin1").split("\r\n")
            m = re.match(r"([A-Z]+) (\S+) HTTP/1\.([01])$", lin[0])
            if not m:
                w.write(http_resp("400 Bad Request", b"", "text/plain", True)); break
            met, ruta, menor = m.groups()
            h = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in lin[1:] if ":" in l)}
            cl = h.get("content-length") or "0"
            n = int(cl) if cl.isdigit() else 0
            if n > (5 << 20):
                w.write(http_resp("413 Request Entity Too Large", b"content length too large (%d>5242880)\n" % n, "text/plain", True)); break
            cuerpo = await asyncio.wait_for(r.readexactly(n), 30) if n else b""
            rem = peer
            if puerto == 8080 and h.get("x-forwarded-for"):
                rem = h["x-forwarded-for"].split(",")[-1].strip() + ":" + peer.rsplit(":", 1)[1]
            reg(ev="datos", puerto=puerto, remoto=rem, dt=round(time.time() - t0, 4), metodo=met, ruta=ruta[:300],
                host=h.get("host", "")[:200], ua=h.get("user-agent", "")[:300], txt=cuerpo[:4000].decode("latin1"))
            cerrar = menor == "0" or h.get("connection", "").lower() == "close"
            if met in ("GET", "HEAD", "OPTIONS") and not cuerpo:          # geth answers empty requests as health checks
                w.write(http_resp("200 OK", b"", cerrar=cerrar))
            elif met != "POST":
                w.write(http_resp("405 Method Not Allowed", b"method not allowed\n", "text/plain", cerrar))
            elif h.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                w.write(http_resp("415 Unsupported Media Type", b"invalid content type, only application/json is supported\n", "text/plain", cerrar))
            else:
                try:
                    q = json.loads(cuerpo)
                except Exception:
                    q = None
                    out = err(None, -32700, "parse error")
                if isinstance(q, list):
                    out = [(err(x[2], -32003, "response too large") if isinstance(x, tuple) else x) for x in map(responder, q[:100])] \
                        if q else err(None, -32600, "empty batch")
                elif q is not None:
                    out = responder(q)
                    if isinstance(out, tuple):
                        _, mtd, i = out
                        if permitido(rem.rsplit(":", 1)[0]):
                            pre, trozo, cie = GIGANTES[mtd]
                            cg = ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nVary: Origin\r\nDate: %s\r\nConnection: close\r\n\r\n"
                                  % formatdate(usegmt=True)).encode()
                            await gigante(w, rem, puerto, mtd, cg, pre.replace(b"%ID%", json.dumps(i).encode()), trozo, cie)
                            break
                        out = err(i, -32002, "request timed out")
                resp = http_resp("200 OK", (json.dumps(out, separators=(",", ":")) + "\n").encode(), cerrar=cerrar)
                w.write(resp); cebo(rem, puerto, (q.get("method") if isinstance(q, dict) else "batch") or "", resp)
            await w.drain()
            if cerrar:
                break
    except Exception as e:
        reg(ev="fin", puerto=puerto, remoto=peer, motivo=type(e).__name__)
    finally:
        try:
            w.close()
        except Exception:
            pass


# ---------- Docker API and Elasticsearch ----------
jd = lambda o: json.dumps(o, separators=(",", ":"))
def http(codigo, cuerpo, tipo="application/json", extra=""):
    if isinstance(cuerpo, str):
        cuerpo = cuerpo.encode()
    return (b"HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n%sConnection: close\r\n\r\n"
            % (codigo.encode(), tipo.encode(), len(cuerpo), extra.encode())) + cuerpo


def marco(carga):              # Docker multiplexed-stream frame; the size never contains a 0x0a byte
    while b"\n" in len(carga).to_bytes(4, "big"):
        carga = carga[:-1]
    return b"\x01\x00\x00\x00" + len(carga).to_bytes(4, "big") + carga


BANNER = {
    2375: http("200 OK", '{"Platform":{"Name":"Docker Engine - Community"},"Version":"24.0.7","ApiVersion":"1.43","Os":"linux","Arch":"amd64"}',
               extra="Api-Version: 1.43\r\nServer: Docker/24.0.7 (linux)\r\n"),
    9200: http("200 OK", '{"name":"node-1","cluster_name":"geth-logs","cluster_uuid":"q7Xk2LmPRaO1v9cZ3yTn0w","version":{"number":"7.17.9"},'
               '"tagline":"You Know, for Search"}'),
}
CONT = [(hx(64)[2:], "/eth-docker-execution-1", "ethereum/client-go:v1.14.12",
         ["--mainnet", "--datadir", "/data/geth", "--http", "--http.addr", "0.0.0.0", "--http.api", "eth,net,web3,txpool,admin,debug",
          "--authrpc.jwtsecret", "/secrets/jwtsecret", "--signer", SIGNER]),
        (hx(64)[2:], "/eth-docker-consensus-1", "sigp/lighthouse:v5.3.0",
         ["lighthouse", "bn", "--network", "mainnet", "--execution-endpoint", "http://execution:8551", "--execution-jwt", "/secrets/jwtsecret"]),
        (hx(64)[2:], "/eth-docker-clef-1", "ethereum/client-go:alltools-v1.14.12",
         ["clef", "--chainid", "1", "--http", "--http.addr", "0.0.0.0", "--rules", "/rules/rules.js", "--keystore", "/keystore"])]
_glog = lambda i: (b"INFO [12-11|07:%02d:%02d.%03d] Imported new potential chain segment number=%d hash=%s blocks=1 txs=%d mgas=%d.%03d "
                   b"elapsed=%dms mgasps=%d.%02d snapdiffs=%d.%02dMiB triedirty=%d.%02dMiB  "
                   % (i % 60, i * 7 % 60, i * 37 % 1000, 21_400_000 + i, hx(64).encode(), 100 + i % 200, 10 + i % 20, i % 1000,
                      100 + i % 300, 40 + i % 60, i % 100, 1 + i % 9, i % 100, 200 + i % 300, i % 100))
TROZO_LOGS = b"".join(_glog(i) for i in range(700))
TROZO_INDICES = b"".join(b"green open filebeat-geth-2026.%02d.%02d-%06d %s 1 1 %d 0 %d.%dmb %d.%dmb\n"
                         % (1 + i % 12, 1 + i % 28, i, os.urandom(11).hex()[:22].encode(), 1000 + i * 7 % 90000, 1 + i % 90, i % 10,
                            1 + i % 45, i % 10) for i in range(800))
B64 = b"eyJhZGRyZXNzIjoiN2QzZjBhMmI5YzQxZThkNWY2YTFiMGM5ZTJkNGY3YThiM2M1ZTZkMSIsImNyeXB0byI6eyJjaXBoZXIiOiJhZXMtMTI4LWN0ciIsImNp" * 700


async def ruta(puerto, d, w, rem):
    m = re.match(rb"(GET|POST|HEAD|PUT|DELETE) (\S+) HTTP/1\.[01]", d)
    if not m:
        return False
    met, ruta_ = m.group(1).decode(), m.group(2).decode("latin1")
    s = ruta_.split("?")[0].rstrip("/")
    ip_ = rem.rsplit(":", 1)[0]
    if puerto == 2375:
        s = re.sub(r"^/v1\.\d+", "", s)
        if s == "/_ping":
            w.write(http("200 OK", "OK", "text/plain")); return True
        if s == "/containers/json":
            resp = http("200 OK", jd([{"Id": i, "Names": [n], "Image": im, "Command": " ".join(c), "State": "running",
                                       "Status": "Up 41 days"} for i, n, im, c in CONT]))
            w.write(resp); cebo(rem, puerto, ruta_, resp); return True
        if s == "/images/json":
            w.write(http("200 OK", jd([{"Id": "sha256:" + i, "RepoTags": [im]} for i, n, im, c in CONT]))); return True
        if met == "POST" and s == "/containers/create":
            w.write(http("201 Created", jd({"Id": os.urandom(32).hex(), "Warnings": []}))); return True
        if met == "POST" and re.fullmatch(r"/containers/[\w.-]+/(start|stop|restart|kill)", s):
            w.write(http("204 No Content", "")); return True
        if met == "POST" and re.fullmatch(r"/containers/[\w.-]+/exec", s):
            w.write(http("201 Created", jd({"Id": os.urandom(32).hex()}))); return True
        if met == "POST" and re.fullmatch(r"/containers/[\w.-]+/wait", s):
            w.write(http("200 OK", '{"StatusCode":0}')); return True
        if re.fullmatch(r"/containers/[\w.-]+/json", s):
            cid = s.split("/")[2]
            c = next((x for x in CONT if x[0].startswith(cid) or x[1].lstrip("/") == cid), CONT[0])
            resp = http("200 OK", jd({"Id": c[0], "Name": c[1], "State": {"Running": True, "Status": "running"},
                                      "Config": {"Image": c[2], "Cmd": c[3], "Env": ["SIGNER_URL=" + SIGNER, "NETWORK=mainnet"]},
                                      "Mounts": [{"Source": "/var/lib/docker/volumes/eth-docker_keystore/_data", "Destination": "/keystore"}]}))
            w.write(resp); cebo(rem, puerto, ruta_, resp)
            return True
        if re.fullmatch(r"/containers/[\w.-]+/(logs|attach)", s) or (met == "POST" and re.fullmatch(r"/exec/[\w.-]+/start", s)):
            cab = b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nApi-Version: 1.43\r\nConnection: close\r\n\r\n"
            if permitido(ip_):
                await gigante(w, rem, puerto, ruta_, cab, b"INFO [12-11|07:00:01.204] Starting Geth on Ethereum mainnet...  ", TROZO_LOGS, b"\n", marco=marco)
            else:
                w.write(cab + marco(TROZO_LOGS[:4000] + b"\n"))
            return True
        return False
    if puerto == 9200:
        if s == "/_cat/indices":
            v = "?" in ruta_ and "v" in ruta_.split("?", 1)[1].split("&")
            pre = (b"health status index uuid pri rep docs.count docs.deleted store.size pri.store.size\n" if v else b"") + \
                b"green open wallet-backups Xk3J9a 1 1 12 0 3.1mb 1.5mb\ngreen open eth-transfers Qp8Lm2 3 1 9120443 0 4.2gb 2.1gb\n"
            cab = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain; charset=UTF-8\r\nConnection: close\r\n\r\n"
            if permitido(ip_):
                await gigante(w, rem, puerto, ruta_, cab, pre, TROZO_INDICES, b"")
            else:
                w.write(cab + pre)
            return True
        if s == "/wallet-backups/_search":
            cuerpo = busqueda_backups(rem)
            w.write(b"HTTP/1.1 200 OK\r\ncontent-type: application/json; charset=UTF-8\r\ncontent-length: %d\r\nConnection: close\r\n\r\n"
                    % len(cuerpo) + cuerpo)
            return True
        m_doc = re.fullmatch(r"/wallet-backups/_doc/([^/]+)(/_source)?", s)
        if m_doc:
            w.write(http("404 Not Found", jd({"_index": "wallet-backups", "_id": m_doc.group(1)[:200], "found": False})))
            return True
        if s == "/_cluster/health":
            w.write(http("200 OK", '{"cluster_name":"geth-logs","status":"green","number_of_nodes":1}')); return True
        if s.endswith("/_search") or s == "/_search":
            cab = b"HTTP/1.1 200 OK\r\ncontent-type: application/json; charset=UTF-8\r\nConnection: close\r\n\r\n"
            pre = (b'{"took":412,"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},"hits":{"total":{"value":12,'
                   b'"relation":"eq"},"max_score":1.0,"hits":[{"_index":"wallet-backups","_id":"kb-000001","_score":1.0,"_source":{"file":'
                   b'"keystore-backup-2026-11-30.tar.gz","host":"eth-node-1","content_b64":"')
            if permitido(ip_):
                await gigante(w, rem, puerto, ruta_, cab, pre, B64, b'"}}]}}')
            else:
                w.write(cab + pre + B64[:2000] + b'"}}]}}')
            return True
        return False
    return False


def servidor(puerto):
    async def manejar(r, w):
        rem = "%s:%s" % w.get_extra_info("peername")[:2]; t0 = time.time()
        reg(ev="conexion", puerto=puerto, remoto=rem)
        try:
            for _ in range(50):
                d = await asyncio.wait_for(r.read(4096), 30)
                if not d:
                    break
                reg(ev="datos", puerto=puerto, remoto=rem, dt=round(time.time() - t0, 4), hex=d.hex()[:8000])
                m = re.match(rb"(POST|PUT) (\S+) HTTP/1\.[01]\r\n", d) if puerto == 2375 else None
                if m:
                    leido = await leer_cuerpo(r, d)
                    if leido:
                        cab, cuerpo, trunc = leido
                        if len(cuerpo) > 4000 or trunc:      # what banners.jsonl already keeps whole is not duplicated
                            tipo = re.search(rb"(?im)^content-type:\s*(.+)$", cab)
                            guardar_muestra(rem, puerto, m.group(1).decode(), m.group(2).decode("latin1"),
                                            tipo.group(1).decode("latin1").strip() if tipo else "", cuerpo, trunc)
                        d = cab + b"\r\n\r\n" + cuerpo[:4096]
                        if re.sub(r"^/v1\.\d+", "", m.group(2).decode("latin1")).startswith("/build"):
                            w.write(respuesta_build(m.group(2).decode("latin1"))); await w.drain(); break
                if puerto in BANNER and await ruta(puerto, d, w, rem):
                    await w.drain(); break
                if puerto in BANNER:
                    w.write(BANNER[puerto]); await w.drain()
                if puerto == 30303:
                    break
        except Exception as e:
            reg(ev="fin", puerto=puerto, remoto=rem, motivo=type(e).__name__)
        finally:
            try:
                w.close()
            except Exception:
                pass
    return manejar


async def main():
    await asyncio.start_server(lambda r, w: rpc(r, w, 8545), "0.0.0.0", 8545 + BASE)
    await asyncio.start_server(lambda r, w: rpc(r, w, 8080), "127.0.0.1", 8080 + BASE)
    for p in (2375, 9200, 30303):
        await asyncio.start_server(servidor(p), "0.0.0.0", p + BASE)
    await asyncio.Event().wait()

asyncio.run(main())
