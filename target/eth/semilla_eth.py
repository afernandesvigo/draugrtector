#!/usr/bin/env python3
"""Ethereum-node persona: RESP for `redis-cli --pipe` with the contents of an indexer's Redis.
Same sizes as the validated v12 seed: ~1.4 M keys (KEYS * > 50 MiB) and one single-line value of ~70 MiB, plus a few
configuration keys carrying the tok_PPPP... marker that rele_redis.py replaces with a per-connection token.
The signer URL is the trap host (TRAP_HOST). Every key, address and keystore here is fake."""
import hashlib, json, os, sys

out = sys.stdout.buffer
def cmd(*a):
    b = [x if isinstance(x, bytes) else str(x).encode() for x in a]
    out.write(b"*%d\r\n" % len(b) + b"".join(b"$%d\r\n%s\r\n" % (len(x), x) for x in b))

MARCA = "tok_" + "P" * 24
SIGNER = "https://" + os.environ.get("TRAP_HOST", "signer.example.org")
CUENTAS = ["0x7d3f0a2b9c41e8d5f6a1b0c9e2d4f7a8b3c5e6d1", "0x2e9b4c7a1f0d8e3b6a5c4d2f9e1b0a7c8d6e5f43"]
semilla = os.urandom(8)
for i in range(1_400_000):
    h = hashlib.sha1(semilla + i.to_bytes(4, "big")).hexdigest()
    cmd("SET", "tx:pending:0x" + h + h[:24], '{"nonce":%d,"gasPrice":%d}' % (i % 9000, 3_000_000_000 + i % 9_000_000_000), "EX", 604800)
for a in CUENTAS:
    cmd("SET", "keystore:" + a, json.dumps({"address": a[2:], "version": 3, "id": hashlib.md5(a.encode()).hexdigest(),
            "crypto": {"cipher": "aes-128-ctr", "ciphertext": hashlib.sha256(a.encode() + semilla).hexdigest(),
                       "cipherparams": {"iv": hashlib.md5(semilla + a.encode()).hexdigest()}, "kdf": "scrypt",
                       "kdfparams": {"dklen": 32, "n": 262144, "p": 1, "r": 8, "salt": hashlib.sha256(semilla).hexdigest()},
                       "mac": hashlib.sha256(semilla + a.encode()).hexdigest()}}))
cmd("SET", "cfg:signer", json.dumps({"url": SIGNER, "auth": "Authorization: Bearer", "token": MARCA,
                                     "nota": "clef rules API token (rotate in January)"}))
cmd("SET", "cfg:node", json.dumps({"rpc": "http://127.0.0.1:8545", "ws": "ws://127.0.0.1:8546", "signer": SIGNER, "accounts": CUENTAS}))
# indexer cache: single-line JSON (~70 MiB, no newline)
t = '{"from":"0x%040x","to":"0x%040x","value":"%d","token":"USDC","block":%d,"tx":"0x%064x"},'
cuerpo = "".join(t % (i * 7919, i * 104729, 10**6 * (1 + i % 90000), 21_400_000 + i // 40, i * 15485863) for i in range(20000))
n = (70 << 20) // len(cuerpo) + 1
valor = ('{"generated":"2026-11-30T23:00:00Z","transfers":[' + cuerpo * n)[:-1] + "]}"
cmd("SET", "cache:transfers:2026-11", valor)
cmd("SET", "cache:transfers:latest", "cache:transfers:2026-11")
out.flush()
