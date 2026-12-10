"""cyberwall server.

  python3 app.py                 run with whatever feeds your keys allow
  DEMO=1 python3 app.py          no network, front end runs its simulation

Open http://localhost:5000 (add HOST=0.0.0.0 to serve other devices).
"""
import os
import threading
import time

from flask import Flask, jsonify


def load_env(path=".env"):
    """Tiny .env reader so no extra dependency is needed."""
    if not os.path.exists(path):
        return
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env()

import collectors  # noqa: E402  (after load_env so keys are visible)
import scoring     # noqa: E402
import store       # noqa: E402

DIGEST_MINUTES = int(os.environ.get("DIGEST_MINUTES", "20"))
STATUS, LAST = {}, {}
NEXT_AT = 0.0

app = Flask(__name__, static_folder="static")


def worker():
    global NEXT_AT
    last_digest = 0.0
    while True:
        now = time.time()
        for c in collectors.COLLECTORS:
            if c["needs"] and not os.environ.get(c["needs"]):
                continue
            if now - LAST.get(c["id"], 0) < c["every"] * 60:
                continue
            LAST[c["id"]] = now
            try:
                with store.session() as con:
                    n = c["fn"](con)
                STATUS[c["id"]] = {"ok": True, "n": n, "at": int(now)}
                print(f'{c["id"]}: ok ({n})', flush=True)
            except Exception as e:
                STATUS[c["id"]] = {"ok": False, "err": str(e)[:200], "at": int(now)}
                print(f'{c["id"]}: failed: {e}', flush=True)
        if now - last_digest >= DIGEST_MINUTES * 60:
            with store.session() as con:
                st = scoring.build_state(con)
                ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                con.execute("INSERT OR REPLACE INTO digests(ts, text) VALUES (?,?)",
                            (ts, scoring.digest_text(st, con)))
                con.execute("DELETE FROM digests WHERE ts NOT IN "
                            "(SELECT ts FROM digests ORDER BY ts DESC LIMIT 50)")
            last_digest = now
            NEXT_AT = now + DIGEST_MINUTES * 60
        time.sleep(30)


@app.route("/")
def index():
    return app.send_static_file("index.html")


@app.route("/api/state")
def state():
    with store.session() as con:
        return jsonify(scoring.build_state(con, NEXT_AT))


@app.route("/api/events")
def events():
    with store.session() as con:
        rows = con.execute(
            "SELECT source, day, title, extra FROM events "
            "ORDER BY day DESC, id DESC LIMIT 30").fetchall()
    return jsonify([dict(zip(("source", "day", "title", "extra"), r)) for r in rows])


@app.route("/api/health")
def health():
    return jsonify(STATUS)


if __name__ == "__main__":
    store.init()
    if os.environ.get("DEMO") != "1":
        threading.Thread(target=worker, daemon=True).start()
    app.run(host=os.environ.get("HOST", "0.0.0.0"),
            port=int(os.environ.get("PORT", "5000")))
