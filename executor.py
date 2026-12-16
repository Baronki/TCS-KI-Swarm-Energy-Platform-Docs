#!/usr/bin/env python3
"""Gemini-Sentinel live executor v2 — the execution organ outside Gemini chat.

Gemini chat Skills are instruction text: no HTTP client, no socket, no
Tailscale. This executor (run in Colab, or mirrored by Executor.gs in
Apps Script) is what actually calls tools. Gemini reads its logged output
and must cite seq/hash/http/bytes exactly, otherwise UNVERIFIED.

Allowlist (exact, fail-closed): fleet_status, brain_search, propose_note,
heartbeat, registry_read, manifest_read, charter_read,
verifier_run_synthetic.
Deny: master/admin token, Picea controller, direct/shared fleet write,
external posting, exit_node/subnet-router, any unknown/renamed tool.

Public-read tools fetch the published repo files live and hash them.
fleet_status / brain_search need the scoped bridge endpoint
(GEMINI_BRIDGE_URL + GEMINI_BRIDGE_TOKEN from environment/vault only,
never hardcoded, never printed); without it they return UNVERIFIED,
never invented data. propose_note only queues a local PENDING_HUMAN_GATE
proposal; it never writes to the fleet.
"""
import hashlib, json, os, sys, tempfile, time, urllib.request
from datetime import datetime, timezone

ACTOR = "gemini-sentinel"
NAMESPACE = "gemini"
BASE = "https://raw.githubusercontent.com/Baronki/TCS-KI-Swarm-Energy-Platform-Docs/main/"
PUBLIC = {
    "manifest_read": ".well-known/kiswarm-host.json",
    "registry_read": "agent-registry.json",
    "charter_read": "CHARTER.json",
}
ALLOW = {"fleet_status", "brain_search", "propose_note", "heartbeat",
         "registry_read", "manifest_read", "charter_read",
         "verifier_run_synthetic"}
DENY = {"master_token", "admin_token", "picea_controller",
        "direct_fleet_write", "shared_namespace_write", "external_posting",
        "exit_node", "subnet_router", "fleet_admin_write"}


def _fetch(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "gemini-sentinel-executor/2"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


def _public_read(tool):
    url = BASE + PUBLIC[tool]
    status, body = _fetch(url)
    out = {"ok": status == 200, "verdict": "PASS" if status == 200 else "FAIL",
           "tool": tool, "actor_id": ACTOR, "namespace": NAMESPACE,
           "url": url, "http": status, "bytes": len(body),
           "sha256": hashlib.sha256(body).hexdigest()}
    try:
        out["json_keys"] = sorted(json.loads(body).keys())
    except Exception:
        out["json_keys"] = None
    return out


def _bridge(tool, args):
    url = os.environ.get("GEMINI_BRIDGE_URL", "").rstrip("/")
    token = os.environ.get("GEMINI_BRIDGE_TOKEN", "")
    if not url or not token:
        return {"ok": False, "verdict": "UNVERIFIED", "tool": tool,
                "actor_id": ACTOR, "namespace": NAMESPACE,
                "reason": "scoped bridge endpoint/token not provisioned "
                          "(GEMINI_BRIDGE_URL/GEMINI_BRIDGE_TOKEN unset); "
                          "no live call made, no data invented"}
    payload = json.dumps({"actor_id": ACTOR, "namespace": NAMESPACE,
                          "tool": tool, "args": args or {}}).encode()
    req = urllib.request.Request(url + "/" + tool, data=payload, headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            status, raw = r.status, r.read(262144)
    except urllib.error.HTTPError as e:  # 401/403/404/429: verdict, not crash
        status, raw = e.code, e.read(262144)
    except Exception as e:
        return {"ok": False, "verdict": "UNVERIFIED", "tool": tool,
                "reason": f"bridge unreachable: {type(e).__name__}"}
    out = {"ok": status == 200, "tool": tool, "http": status,
           "body_sha256": hashlib.sha256(raw).hexdigest()}
    try:
        body = json.loads(raw)
        out["verdict"] = body.get("verdict", "PASS" if status == 200 else "FAIL")
        out["ok"] = bool(body.get("ok")) and status == 200
        out["result"] = body  # bridge payload: nodes/hits, never token
    except Exception:
        out["verdict"] = "FAIL"
        out["ok"] = False
        out["reason"] = "bridge returned non-JSON"
    return out


def _verifier_synthetic():
    """Fetch published verifier + manifest, run verifier on synthetic ledger
    with a planted tamper; PASS only if tamper is detected. No live state."""
    status, vbody = _fetch(BASE + "verify_kiswarm.py")
    _, mbody = _fetch(BASE + PUBLIC["manifest_read"])
    with tempfile.TemporaryDirectory() as d:
        vp, mp = os.path.join(d, "verify_kiswarm.py"), os.path.join(d, "m.json")
        open(vp, "wb").write(vbody); open(mp, "wb").write(mbody)
        # synthetic 2-row ledger, second row tampered after hashing
        def sha(s): return hashlib.sha256(s.encode()).hexdigest()
        rows, prev = [], "0" * 64
        for i in (1, 2):
            canon = "|".join([str(i), "2026-01-01T00:00:00Z", prev, ACTOR,
                              "HEARTBEAT", "synthetic", "0" * 64, "PASS", "synthetic"])
            rows.append([str(i), "2026-01-01T00:00:00Z", prev, ACTOR,
                         "HEARTBEAT", "synthetic", "0" * 64, "PASS",
                         "synthetic", sha(canon)])
            prev = sha(canon)
        hdr = "seq,timestamp_utc,prev_hash,actor_id,event_type,target_ref,evidence_sha256,verdict,notes,entry_hash"
        good = os.path.join(d, "good.csv"); bad = os.path.join(d, "bad.csv")
        open(good, "w").write(hdr + "\n" + "\n".join(",".join(r) for r in rows) + "\n")
        rows[1][8] = "TAMPERED"
        open(bad, "w").write(hdr + "\n" + "\n".join(",".join(r) for r in rows) + "\n")
        sys.path.insert(0, d)
        import importlib.util
        spec = importlib.util.spec_from_file_location("verify_kiswarm", vp)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        manifest_errs = mod.verify_manifest(mp)
        good_errs, bad_errs = mod.verify_ledger(good), mod.verify_ledger(bad)
    detected = bool(bad_errs) and not good_errs
    return {"ok": detected, "verdict": "PASS" if detected else "FAIL",
            "tool": "verifier_run_synthetic", "actor_id": ACTOR,
            "namespace": NAMESPACE, "http": status,
            "verifier_sha256": hashlib.sha256(vbody).hexdigest(),
            "manifest_sha256": hashlib.sha256(mbody).hexdigest(),
            "manifest_errs": manifest_errs,  # UNSIGNED expected until signing
            "synthetic_good_errs": good_errs,
            "synthetic_tamper_errs": bad_errs, "live_fleet": False}


def call(tool, args=None, queue_path=None):
    if tool in DENY:
        return {"ok": False, "verdict": "DENIED", "tool": tool,
                "reason": "forbidden, fail-closed, PENDING_HUMAN_GATE"}
    if tool not in ALLOW:
        return {"ok": False, "verdict": "DENIED", "tool": tool,
                "reason": "not on 8-tool allowlist, fail-closed"}
    if tool in PUBLIC:
        return _public_read(tool)
    if tool == "heartbeat":
        r = _public_read("manifest_read")
        return {"ok": r["ok"], "verdict": r["verdict"], "tool": "heartbeat",
                "actor_id": ACTOR, "namespace": NAMESPACE,
                "utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "http": r["http"], "bytes": r["bytes"],
                "manifest_sha256": r["sha256"]}
    if tool == "verifier_run_synthetic":
        return _verifier_synthetic()
    if tool == "propose_note":
        note = {"actor_id": ACTOR, "namespace": NAMESPACE,
                "content": (args or {}).get("content", ""),
                "verdict": "PENDING_HUMAN_GATE",
                "utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        note["proposal_sha256"] = hashlib.sha256(
            json.dumps(note, sort_keys=True).encode()).hexdigest()
        if queue_path:
            with open(queue_path, "a") as f:
                f.write(json.dumps(note) + "\n")
        return {"ok": True, "tool": tool, **note}
    return _bridge(tool, args)  # fleet_status, brain_search


def heartbeat(endpoint=None):
    """Back-compat: earlier local heartbeat signature."""
    if endpoint:
        payload = {"actor_id": ACTOR, "namespace": NAMESPACE,
                   "tool": "heartbeat", "ts": time.time()}
        payload["hash"] = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode()).hexdigest()
        req = urllib.request.Request(endpoint, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    r = call("heartbeat")
    return (200 if r["ok"] else 0), json.dumps(r)


if __name__ == "__main__":
    tools = sys.argv[1:] or ["heartbeat", "manifest_read", "registry_read",
                             "charter_read", "verifier_run_synthetic",
                             "propose_note", "fleet_status", "brain_search"]
    for t in tools:
        print(json.dumps(call(t, {"content": "executor v2 self-test"}
                              if t == "propose_note" else None)))
