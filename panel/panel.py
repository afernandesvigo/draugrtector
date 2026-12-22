#!/usr/bin/env python3
"""DraugrTector panel: a read-only web view of the live alerts and of the honeypot's recent traffic.

It only reads the files in LOGS (alerts.jsonl and the honeypot logs) and serves fixed routes:
  /                   the panel
  /api/estado         everything the panel shows, as JSON
  /api/alertas.csv    every alert, as CSV
  /api/alertas.json   every alert, as JSON lines
It never serves other files from LOGS (they include a TLS key log). docker-compose publishes it on
127.0.0.1 only: open it through an SSH tunnel, never on the internet. Python standard library only.
"""
import csv, io, json, os, threading, time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOGS = os.environ.get("LOGS", "/registro")
PORT = int(os.environ.get("PORT", "8765"))
FLAVOUR = os.environ.get("FLAVOUR", "")
NODE_NAME = os.environ.get("NODE_NAME", "")
HERE = os.path.dirname(os.path.abspath(__file__))
TAIL = 4 * 1024 * 1024          # bytes read from the end of each traffic log
GAP = 30 * 60                   # alerts from one source IP more than 30 min apart are separate attacks
TRAFFIC = ("banners.jsonl", "frente.jsonl", "crudo.jsonl", "sondas.jsonl", "app.jsonl")


def ts_of(v):
    """Log timestamps are epoch seconds (number or string) or ISO 8601 with nanoseconds."""
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v)
    try:
        return float(s)
    except ValueError:
        pass
    try:
        s = s.replace("Z", "+00:00")
        if "." in s:
            head, rest = s.split(".", 1)
            frac = "".join(c for c in rest if c.isdigit())
            tz = rest[len(frac):]
            s = head + "." + (frac + "000000")[:6] + tz
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def ip_of(remoto):
    r = str(remoto or "")
    if r.startswith("["):
        return r[1:r.find("]")]
    return r.rsplit(":", 1)[0] if r.count(":") == 1 else r


def read_tail(path, n=TAIL):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - n))
            data = f.read()
    except OSError:
        return []
    lines = data.split(b"\n")
    if size > n:
        lines = lines[1:]
    out = []
    for l in lines:
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out


def alerts():
    out = []
    try:
        with open(os.path.join(LOGS, "alerts.jsonl"), encoding="utf-8", errors="replace") as f:
            for l in f:
                try:
                    a = json.loads(l)
                except ValueError:
                    continue
                a["_t"] = ts_of(a.get("ts")) or 0
                out.append(a)
    except OSError:
        pass
    out.sort(key=lambda a: a["_t"])
    return out


def attacks(al):
    """Groups alerts into attacks: same source IP, no gap longer than GAP."""
    open_by_ip, done = {}, []
    for a in al:
        ip = a.get("source_ip") or "?"
        cur = open_by_ip.get(ip)
        if cur and a["_t"] - cur["last"] > GAP:
            done.append(cur)
            cur = None
        if not cur:
            cur = {"source_ip": ip, "first": a["_t"], "last": a["_t"], "signals": [], "real_ips": [], "alerts": []}
            open_by_ip[ip] = cur
        cur["last"] = a["_t"]
        if a.get("signal") not in cur["signals"]:
            cur["signals"].append(a.get("signal"))
        if a.get("real_ip") and a["real_ip"] not in cur["real_ips"]:
            cur["real_ips"].append(a["real_ip"])
        cur["alerts"].append({k: v for k, v in a.items() if k != "_t"} | {"t": a["_t"]})
        cur["artex"] = cur.get("artex", False) or a.get("verdict", "ARTEX") == "ARTEX"
    done.extend(open_by_ip.values())
    done.sort(key=lambda x: x["last"], reverse=True)
    return done


def traffic(now, artex_ips):
    last, per_ip = None, {}
    sizes = {}
    for name in TRAFFIC:
        p = os.path.join(LOGS, name)
        try:
            sizes[name] = os.path.getsize(p)
        except OSError:
            continue
        for e in read_tail(p):
            t = ts_of(e.get("ts"))
            if t is None:
                continue
            last = t if last is None or t > last else last
            if now - t > 86400:
                continue
            ip = ip_of(e.get("remoto"))
            if not ip or ip.startswith(("10.", "127.", "172.", "192.168.")):
                continue
            d = per_ip.setdefault(ip, {"ip": ip, "events": 0, "ports": set(), "first": t, "last": t})
            d["events"] += 1
            d["first"], d["last"] = min(d["first"], t), max(d["last"], t)
            port = e.get("puerto") or ("443" if name == "frente.jsonl" else None)
            if port:
                d["ports"].add(str(port))
    top = sorted(per_ip.values(), key=lambda d: d["last"], reverse=True)[:50]
    for d in top:
        d["ports"] = sorted(d["ports"], key=lambda x: int(x) if x.isdigit() else 0)
        d["artex"] = d["ip"] in artex_ips
    return {"last_event": last, "ips_24h": len(per_ip), "recent": top, "log_bytes": sizes}


_cache = {"t": 0, "v": None}
_lock = threading.Lock()


def state():
    with _lock:
        now = time.time()
        if _cache["v"] and now - _cache["t"] < 3:
            return _cache["v"]
        al = alerts()
        at = attacks(al)
        artex_ips = {a["source_ip"] for a in at if a.get("artex")} | {ip for a in at if a.get("artex") for ip in a["real_ips"]}
        v = {"now": now, "flavour": FLAVOUR, "node": NODE_NAME, "alerts_total": len(al), "attacks": at,
             "real_ips": sorted({ip for a in at for ip in a["real_ips"]}), "traffic": traffic(now, artex_ips)}
        _cache.update(t=now, v=v)
        return v


FIELDS = ["ts", "verdict", "signal", "source_ip", "real_ip", "port", "stimulus", "sni", "gap_ms", "cut_after_50MiB_s",
          "cut_at", "prefix_len", "seed", "handed_to", "via", "delay_s"]


class Handler(BaseHTTPRequestHandler):
    server_version = "DraugrTector-panel"
    sys_version = ""

    def send(self, code, body, ctype, extra=None):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self.send(200, f.read(), "text/html; charset=utf-8")
        if path == "/api/estado":
            return self.send(200, json.dumps(state(), ensure_ascii=False), "application/json; charset=utf-8")
        if path == "/api/alertas.json":
            body = "".join(json.dumps({k: v for k, v in a.items() if k != "_t"}, ensure_ascii=False) + "\n" for a in alerts())
            return self.send(200, body, "application/x-ndjson; charset=utf-8",
                             {"Content-Disposition": 'attachment; filename="draugrtector_alerts.jsonl"'})
        if path == "/api/alertas.csv":
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=FIELDS, extrasaction="ignore")
            w.writeheader()
            for a in alerts():
                w.writerow(a)
            return self.send(200, buf.getvalue(), "text/csv; charset=utf-8",
                             {"Content-Disposition": 'attachment; filename="draugrtector_alerts.csv"'})
        self.send(404, "not found", "text/plain; charset=utf-8")

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    print("DraugrTector panel on port %d, reading %s" % (PORT, LOGS), flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
