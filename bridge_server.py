#!/usr/bin/env python3
"""Scoped read-only bridge server for Gemini-Sentinel executor v2.

Closes the fleet_status / brain_search gap on the server side. Deploy on
Marcopaolo's own host (e.g. Sentinel3kali) behind Tailscale Funnel; the
Colab / Apps Script executor then calls it with a scoped revocable token.

Security contract (fail-closed):
- Only POST /fleet_status and POST /brain_search exist. Everything else 404.
- Bearer token required. Server stores only its SHA-256
  (GEMINI_BRIDGE_TOKEN_SHA256); the token itself lives in the executor's
  Script Properties / vault, never in code, never logged.
- actor_id must be gemini-sentinel, namespace gemini. No writes, ever:
  fleet_status reads a local status JSON file, brain_search reads a local
  corpus directory. No Picea controller, no fleet mutation, no exit node.
- Honest staleness: status older than BRIDGE_MAX_STALE_SEC (default 7200)
  is returned as STALE, missing status/corpus as UNVERIFIED. No invented data.
- Rate limit per minute, request size cap, hash-chained audit JSONL
  (tool, verdict, query hash only - never token, never raw query).

Env: GEMINI_BRIDGE_TOKEN_SHA256 (required), BRIDGE_BIND (127.0.0.1),
BRIDGE_PORT (8790), BRIDGE_STATUS_FILE, BRIDGE_BRAIN_DIR,
BRIDGE_AUDIT_LOG, BRIDGE_MAX_STALE_SEC, BRIDGE_RATE_PER_MIN (30).
"""
import hashlib, hmac, json, os, re, time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOOLS = {"fleet_status", "brain_search"}
ACTOR, NAMESPACE = "gemini-sentinel", "gemini"
MAX_BODY = 16384
_hits = []  # timestamps, rate limit


def _now():
    return datetime.now(timezone.utc)


def _audit(tool, verdict, query=""):
    path = os.environ.get("BRIDGE_AUDIT_LOG", "")
    if not path:
        return
    prev = "0" * 64
    try:
        with open(path) as f:
            lines = f.read().strip().splitlines()
        if lines:
            prev = json.loads(lines[-1])["entry_hash"]
    except Exception:
        pass
    entry = {"utc": _now().strftime("%Y-%m-%dT%H:%M:%SZ"), "actor_id": ACTOR,
             "tool": tool, "verdict": verdict,
             "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
             "prev_hash": prev}
    entry["entry_hash"] = hashlib.sha256(
        json.dumps(entry, sort_keys=True).encode()).hexdigest()
    with open(path, "a") as f:
        f.write(json.dumps(entry) + "\n")


def fleet_status():
    path = os.environ.get("BRIDGE_STATUS_FILE", "")
    if not path or not os.path.exists(path):
        return {"ok": False, "verdict": "UNVERIFIED", "tool": "fleet_status",
                "reason": "no BRIDGE_STATUS_FILE on bridge host; no data invented"}
    with open(path, "rb") as f:
        raw = f.read()
    try:
        data = json.loads(raw)
    except Exception:
        return {"ok": False, "verdict": "FAIL", "tool": "fleet_status",
                "reason": "status file is not valid JSON"}
    max_stale = int(os.environ.get("BRIDGE_MAX_STALE_SEC", "7200"))
    gen = data.get("generated_at_utc", "")
    age = None
    try:
        t = datetime.strptime(gen, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age = int((_now() - t).total_seconds())
    except Exception:
        pass
    stale = age is None or age > max_stale
    return {"ok": not stale, "verdict": "STALE" if stale else "PASS",
            "tool": "fleet_status", "actor_id": ACTOR, "namespace": NAMESPACE,
            "generated_at_utc": gen, "age_sec": age, "max_stale_sec": max_stale,
            "status_sha256": hashlib.sha256(raw).hexdigest(),
            "nodes": data.get("nodes", [])}


def brain_search(query):
    root = os.environ.get("BRIDGE_BRAIN_DIR", "")
    if not root or not os.path.isdir(root):
        return {"ok": False, "verdict": "UNVERIFIED", "tool": "brain_search",
                "reason": "no BRIDGE_BRAIN_DIR on bridge host; no data invented"}
    q = (query or "").strip()
    if not q or len(q) > 200:
        return {"ok": False, "verdict": "DENIED", "tool": "brain_search",
                "reason": "query empty or >200 chars"}
    terms = [t.lower() for t in re.split(r"\W+", q) if len(t) > 2][:8]
    if not terms:
        return {"ok": False, "verdict": "DENIED", "tool": "brain_search",
                "reason": "no searchable terms"}
    hits = []
    root_real = os.path.realpath(root)
    for dirpath, dirs, files in os.walk(root_real):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for name in sorted(files):
            if not name.lower().endswith((".md", ".txt", ".json")):
                continue
            p = os.path.realpath(os.path.join(dirpath, name))
            if not p.startswith(root_real + os.sep):
                continue  # symlink escape refused
            try:
                raw = open(p, "rb").read(1_000_000)
                text = raw.decode("utf-8", "replace")
            except Exception:
                continue
            low = text.lower()
            if all(t in low for t in terms):
                i = low.find(terms[0])
                hits.append({"file": os.path.relpath(p, root_real),
                             "sha256": hashlib.sha256(raw).hexdigest(),
                             "snippet": text[max(0, i - 80):i + 160].replace("\n", " ")})
            if len(hits) >= 10:
                break
        if len(hits) >= 10:
            break
    return {"ok": True, "verdict": "PASS", "tool": "brain_search",
            "actor_id": ACTOR, "namespace": NAMESPACE,
            "query_sha256": hashlib.sha256(q.encode()).hexdigest(),
            "hits": hits, "hit_count": len(hits)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # never log headers/tokens

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"ok": True, "service": "gemini-bridge",
                             "tools": sorted(TOOLS)})
        else:
            self._send(404, {"ok": False, "verdict": "DENIED"})

    def do_POST(self):
        tool = self.path.strip("/")
        if tool not in TOOLS:
            _audit(tool or "?", "DENIED")
            return self._send(404, {"ok": False, "verdict": "DENIED",
                                    "reason": "tool not on bridge allowlist"})
        now = time.time()
        _hits[:] = [t for t in _hits if now - t < 60]
        if len(_hits) >= int(os.environ.get("BRIDGE_RATE_PER_MIN", "30")):
            _audit(tool, "RATE_LIMITED")
            return self._send(429, {"ok": False, "verdict": "RATE_LIMITED"})
        _hits.append(now)
        expected = os.environ.get("GEMINI_BRIDGE_TOKEN_SHA256", "")
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        got = hashlib.sha256(token.encode()).hexdigest() if token else ""
        if not expected or not hmac.compare_digest(got, expected):
            _audit(tool, "DENIED_AUTH")
            return self._send(401, {"ok": False, "verdict": "DENIED",
                                    "reason": "scoped token required"})
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > MAX_BODY:
            return self._send(413, {"ok": False, "verdict": "DENIED"})
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._send(400, {"ok": False, "verdict": "DENIED"})
        if (payload.get("actor_id") != ACTOR or payload.get("namespace") != NAMESPACE
                or payload.get("tool") != tool):
            _audit(tool, "DENIED_ACTOR")
            return self._send(403, {"ok": False, "verdict": "DENIED",
                                    "reason": "actor/namespace/tool mismatch"})
        args = payload.get("args") or {}
        if tool == "fleet_status":
            result = fleet_status()
            _audit(tool, result["verdict"])
        else:
            result = brain_search(args.get("query", ""))
            _audit(tool, result["verdict"], args.get("query", ""))
        self._send(200 if result["verdict"] in ("PASS", "STALE") else 200, result)


def main():
    if not os.environ.get("GEMINI_BRIDGE_TOKEN_SHA256"):
        raise SystemExit("GEMINI_BRIDGE_TOKEN_SHA256 required (hash only, "
                         "token itself stays in executor vault/Script Properties)")
    bind = os.environ.get("BRIDGE_BIND", "127.0.0.1")
    port = int(os.environ.get("BRIDGE_PORT", "8790"))
    print(f"gemini-bridge listening {bind}:{port} tools={sorted(TOOLS)} read-only")
    ThreadingHTTPServer((bind, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
