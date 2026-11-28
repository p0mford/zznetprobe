import socket, ssl, struct, os, time, json

TARGETS = [
    ("falcon-bug-bounty-flag-pgsql-dev-sandbox.e.aivencloud.com", 12691, "direct"),
    ("falcon-bug-bounty-flag-pgsql-dev-sandbox.e.aivencloud.com", 12692, "pooler"),
]

def tls_startup(host, port, user="avnadmin", db="defaultdb"):
    out = {}
    try:
        ip = socket.gethostbyname(host)
        out["resolved"] = ip
    except Exception as e:
        out["resolved"] = "DNSFAIL:%s" % type(e).__name__
        return out
    try:
        raw = socket.create_connection((host, port), timeout=12)
        out["tcp"] = "ok"
    except Exception as e:
        out["tcp"] = "FAIL:%s" % type(e).__name__
        return out
    try:
        raw.sendall(struct.pack("!ii", 8, 80877103))
        r = raw.recv(1)
        out["ssl_request_reply"] = r.decode("latin1") if r else "empty"
        if r == b"S":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(raw, server_hostname=host)
            out["tls"] = "ok"
            p = (b"user\x00" + user.encode() + b"\x00database\x00" + db.encode() + b"\x00\x00")
            body = struct.pack("!i", 196608) + p
            s.sendall(struct.pack("!i", len(body) + 4) + body)
            d = s.recv(4096)
            if d[:1] == b"R":
                out["auth"] = "AuthRequest code %d" % struct.unpack("!i", d[5:9])[0]
            elif d[:1] == b"E":
                i, f = 5, {}
                while i < len(d):
                    ft = chr(d[i]); i += 1
                    j = d.find(b"\x00", i)
                    if j < 0: break
                    f[ft] = d[i:j].decode("latin1", "replace"); i = j + 1
                out["auth"] = "ERR %s: %s" % (f.get("C",""), f.get("M","")[:70])
            else:
                out["auth"] = "raw %r" % d[:60]
            s.close()
        else:
            out["tls"] = "not-offered"
    except Exception as e:
        out["err"] = "%s: %s" % (type(e).__name__, str(e)[:80])
    return out

print("=== TLS VANTAGE PROBE (running from inside Aiven) ===", flush=True)
print("hostname: %s" % socket.gethostname(), flush=True)
for host, port, label in TARGETS:
    r = tls_startup(host, port)
    print("VANTAGE %-7s :%d -> %s" % (label, port, json.dumps(r)), flush=True)
    time.sleep(1)
print("=== DONE ===", flush=True)
