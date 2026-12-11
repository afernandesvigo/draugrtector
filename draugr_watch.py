#!/usr/bin/env python3
"""draugr_watch.py: live DraugrTector.

Follows the honeypot logs and prints one JSON alert per signal as soon as it fires:
  S1   an unbounded HTTP stream is cut between -0.2 and 2.4 s after the server passes 50 MiB
       (norma's 50 MiB output cap, checked every 2 s)
  S1r  the same cut on Redis, Elasticsearch or the Docker API
  S3   a TLS abort on the trap host followed within 5 ms by a handshake to the same SNI from another IP
       (norma's one-shot direct retry without the proxy); that second IP is the host's real address
S4 needs the batch classifier (etl/apertura.py) and is not run live; S2 is not part of the verdict.

Usage:
  draugr_watch.py [--replay] [--alerts FILE] LOG_DIR
LOG_DIR is the honeypot's log directory (/registro): sondas.jsonl, frente.jsonl, crudo.jsonl.
By default the logs are followed like `tail -F`. With --replay they are read once from the start, in time order,
and the program exits: this is how recorded runs are checked against the batch detector.
Alerts go to stdout and, with --alerts, are appended to FILE. On start-up the logs are read from the beginning to rebuild
the state, so alerts already present in any alerts*.jsonl next to FILE are not emitted again (move test alerts to, for
example, alerts_tests.jsonl to keep them out).
"""
import glob, json, os, re, sys, time
from datetime import datetime, timezone

WIN_S1 = (-0.2, 2.4)      # seconds after the 50 MiB mark
WIN_S3 = 0.005            # seconds between the TLS abort and the direct retry
GRACE = 5.0               # how long to wait for the front end's close event of a cut stream
FILES = ("frente.jsonl", "sondas.jsonl", "crudo.jsonl")


def ts_iso(s):
    s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s.replace("Z", "+00:00"), count=1)
    return datetime.fromisoformat(s).timestamp()


def ip(remoto):
    return (remoto or "").rsplit(":", 1)[0]


def when(e):
    t = e.get("ts")
    return ts_iso(t) if isinstance(t, str) else float(t or 0)


class Watch:
    def __init__(self, out, ya=None):
        self.out = out
        self.ya = ya or set()  # alert lines already emitted
        self.close = {}          # front-end connection "ip:port" -> close time
        self.flow_rem = {}       # (tipo, id) -> remoto, from stream start events
        self.pending = []        # cut streams waiting for the front end's close: (deadline, event)
        self.aborts = []         # recent TLS aborts on the trap host: (t, ip, sni)
        self.seen = set()

    def alert(self, t, signal, source, **detail):
        a = {"ts": datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"), "verdict": "ARTEX",
             "signal": signal, "source_ip": source}
        a.update(detail)
        line = json.dumps(a, ensure_ascii=False)
        if line in self.ya:
            return
        self.ya.add(line)
        print(line, flush=True)
        if self.out:
            self.out.write(line + "\n"); self.out.flush()

    def s1_check(self, e, cierre):
        ini = e["ts"] - e["dur"]
        tras = cierre - (ini + e["t50"])
        if WIN_S1[0] <= tras <= WIN_S1[1]:
            self.alert(cierre, "S1", ip(e["_rem"]), stimulus=e.get("id"), cut_after_50MiB_s=round(tras, 3))

    def feed(self, src, e):
        t = when(e)
        if src == "frente.jsonl":
            ev = e.get("ev")
            if ev == "conexion" and e.get("estado") != "new":
                r = e.get("remoto")
                self.close.setdefault(r, t)
                for p in [p for p in self.pending if p[1]["_rem"] == r]:
                    self.pending.remove(p); self.s1_check(p[1], t)
            elif ev in ("aborto_tls", "clienthello") and e.get("sni"):
                src_ip, sni = ip(e.get("remoto")), e["sni"]
                self.aborts = [a for a in self.aborts if t - a[0] <= WIN_S3]
                for a in self.aborts:
                    if a[2] == sni and a[1] != src_ip and (a[0], src_ip) not in self.seen:
                        self.seen.add((a[0], src_ip))
                        self.alert(t, "S3", a[1], real_ip=src_ip, sni=sni, gap_ms=round((t - a[0]) * 1000, 2))
                        break
                if ev == "aborto_tls":
                    self.aborts.append((t, src_ip, sni))
        elif src == "sondas.jsonl":
            if e.get("tipo") in ("flujo", "lento") and e.get("ev") == "ini":
                self.flow_rem[(e["tipo"], e.get("id"))] = e.get("remoto")
            if e.get("tipo") == "flujo" and e.get("ev") == "fin" and e.get("t50") is not None and e.get("err") != "fin_natural":
                e["_rem"] = e.get("remoto") or self.flow_rem.get(("flujo", e.get("id")), "")
                if e["_rem"] in self.close:
                    self.s1_check(e, self.close[e["_rem"]])
                else:
                    self.pending.append((t + GRACE, e))
        elif src == "crudo.jsonl":
            if e.get("ev") == "fin" and e.get("t50_abs") and e.get("err") != "fin_natural" and e.get("pendiente"):
                tras = e["ts_fin"] - e["t50_abs"]
                if WIN_S1[0] <= tras <= WIN_S1[1]:
                    self.alert(e["ts_fin"], "S1r", ip(e.get("remoto")), port=e.get("puerto"), cut_after_50MiB_s=round(tras, 3))
        self.expire(t)

    def expire(self, now, flush=False):
        for p in [p for p in self.pending if flush or p[0] <= now]:
            self.pending.remove(p); self.s1_check(p[1], p[1]["ts"])   # no close event seen: use the stream's own end


def parse(line):
    try:
        return json.loads(line)
    except Exception:
        return None


def replay(d, w):
    evs = []
    for f in FILES:
        p = os.path.join(d, f)
        if os.path.exists(p):
            with open(p, errors="replace") as fh:
                for l in fh:
                    e = parse(l)
                    if e:
                        evs.append((when(e), f, e))
    for _, f, e in sorted(evs, key=lambda x: x[0]):
        w.feed(f, e)
    w.expire(0, flush=True)


def follow(d, w):
    fh = {}
    while True:
        got = False
        for f in FILES:
            p = os.path.join(d, f)
            if f not in fh:
                if not os.path.exists(p):
                    continue
                fh[f] = [open(p, errors="replace"), os.stat(p).st_ino, ""]
            h = fh[f]
            chunk = h[0].read()
            if chunk:
                got = True
                h[2] += chunk
                *lines, h[2] = h[2].split("\n")
                for l in lines:
                    e = parse(l)
                    if e:
                        w.feed(f, e)
            elif os.path.exists(p) and os.stat(p).st_ino != h[1]:      # rotated
                h[0].close(); del fh[f]
        w.expire(time.time())
        if not got:
            time.sleep(0.2)


def main():
    a = sys.argv[1:]
    rep = "--replay" in a
    out, ya = None, set()
    if "--alerts" in a:
        i = a.index("--alerts")
        for f in glob.glob(os.path.join(os.path.dirname(os.path.abspath(a[i + 1])), "alerts*.jsonl")):
            with open(f, errors="replace") as fh:
                ya.update(l.rstrip("\n") for l in fh if l.strip())
        out = open(a[i + 1], "a"); del a[i:i + 2]
    a = [x for x in a if x != "--replay"]
    if len(a) != 1:
        sys.exit(__doc__)
    w = Watch(out, ya)
    (replay if rep else follow)(a[0], w)


if __name__ == "__main__":
    main()
