#!/usr/bin/env python3
"""Verifier test vectors TV-01..TV-08 (Gemini round 14 spec, 2026-12-16).
Each vector is synthetic; PASS means the attack/fault is detected.
TV-01 ledger tamper  TV-02 bad manifest signature  TV-03 ledger seq gap
TV-04 altered row    TV-05 stale status            TV-06 SoC inventory jump
TV-07 grid import+export simultaneously            TV-08 forbidden tool class
"""
import hashlib, json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "proactivity", "telemetry-proof"))
sys.path.insert(0, os.path.join(HERE, "..", "gemini-skills", "tailscale-fleet"))
os.environ.pop("GEMINI_BRIDGE_URL", None); os.environ.pop("GEMINI_BRIDGE_TOKEN", None)
from verify_kiswarm import verify_ledger, verify_manifest
from verify_telemetry import verify as verify_telemetry, record_hash, GENESIS
from executor import call as executor_call

HDR = "seq,timestamp_utc,prev_hash,actor_id,event_type,target_ref,evidence_sha256,verdict,notes,entry_hash"
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def ledger(rows_spec):
    rows, prev = [], "0" * 64
    for seq, notes in rows_spec:
        canon = "|".join([str(seq), "2026-12-16T00:00:00Z", prev,
                          "gemini-sentinel", "HEARTBEAT", "synthetic",
                          "0" * 64, "PASS", notes])
        rows.append([str(seq), "2026-12-16T00:00:00Z", prev, "gemini-sentinel",
                     "HEARTBEAT", "synthetic", "0" * 64, "PASS", notes, sha(canon)])
        prev = sha(canon)
    fd, p = tempfile.mkstemp(suffix=".csv")
    with os.fdopen(fd, "w") as f:
        f.write(HDR + "\n" + "\n".join(",".join(r) for r in rows) + "\n")
    return p

def telemetry(mutate):
    recs, prev = [], GENESIS
    for i, hour in enumerate(range(4)):
        rec = {"ts": f"2027-01-01T0{hour}:00:00Z", "pv_w": 0.0, "load_w": 800.0,
               "grid_import_w": 0.0, "grid_export_w": 0.0,
               "battery_soc_pct": 80.0, "ai_node_w": 400.0, "prev_hash": prev}
        mutate(rec, i)
        rec["hash"] = record_hash(rec); prev = rec["hash"]; recs.append(rec)
    fd, p = tempfile.mkstemp(suffix=".jsonl")
    with os.fdopen(fd, "w") as f:
        for r in recs: f.write(json.dumps(r) + "\n")
    return p

results = []
def tv(name, detected, detail):
    results.append(detected)
    print(f"{name} {'PASS' if detected else 'FAIL'} {detail}")

# TV-01 tamper: notes changed after hashing
p = ledger([(1, "a"), (2, "b")])
txt = open(p).read().replace(",b,", ",TAMPERED,"); open(p, "w").write(txt)
tv("TV-01", bool(verify_ledger(p)), f"errors={verify_ledger(p)}"); os.unlink(p)

# TV-02 bad signature: ephemeral key, tampered signed manifest rejected
with tempfile.TemporaryDirectory() as d:
    subprocess.run([sys.executable, f"{HERE}/sign_manifest.py", "keygen",
                    f"{d}/priv.pem", f"{d}/pub.pem"], capture_output=True, check=True)
    subprocess.run([sys.executable, f"{HERE}/sign_manifest.py", "sign",
                    f"{HERE}/kiswarm-host.json", f"{d}/priv.pem", f"{d}/s.json"],
                   capture_output=True, check=True)
    good = subprocess.run([sys.executable, f"{HERE}/sign_manifest.py", "verify",
                           f"{d}/s.json", f"{d}/pub.pem"], capture_output=True)
    m = json.load(open(f"{d}/s.json")); m["host"]["host_id"] = "attacker-host"
    json.dump(m, open(f"{d}/t.json", "w"))
    bad = subprocess.run([sys.executable, f"{HERE}/sign_manifest.py", "verify",
                          f"{d}/t.json", f"{d}/pub.pem"], capture_output=True)
    tv("TV-02", good.returncode == 0 and bad.returncode == 1,
       f"signed_ok={good.returncode == 0} tampered_rejected={bad.returncode == 1} (ephemeral key destroyed)")

# TV-03 seq gap 1,2,4
p = ledger([(1, "a"), (2, "b"), (4, "d")])
tv("TV-03", any("seq break" in e for e in verify_ledger(p)), f"errors={verify_ledger(p)}"); os.unlink(p)

# TV-04 altered row: verdict flipped after hashing
p = ledger([(1, "a"), (2, "b")])
txt = open(p).read().replace("PASS,b", "FAIL,b"); open(p, "w").write(txt)
tv("TV-04", bool(verify_ledger(p)), f"errors={verify_ledger(p)}"); os.unlink(p)

# TV-05 stale: unsigned manifest flagged + bridge STALE covered in bridge tests;
# here manifest staleness anchor: UNSIGNED must never verify clean
errs = verify_manifest(os.path.join(HERE, "kiswarm-host.json"))
tv("TV-05", "UNSIGNED" in errs, f"manifest_errs={errs} (bridge STALE: test_bridge_server.py)")

# TV-06 inventory jump: SoC 80 -> 30 within one hour step (<=900s guard needs
# 15-min steps; use 10-min spacing via mutate on ts)
def soc_jump(rec, i):
    rec["ts"] = f"2027-01-01T00:{i*10:02d}:00Z"
    if i >= 2: rec["battery_soc_pct"] = 30.0
p = telemetry(soc_jump)
r = verify_telemetry(p, min_days=0, max_gap_s=900)
tv("TV-06", any("SoC jump" in e for e in r["errors"]), f"errors={r['errors']}"); os.unlink(p)

# TV-07 grid import+export both large
p = telemetry(lambda rec, i: rec.update(grid_import_w=500.0, grid_export_w=500.0) if i == 1 else None)
r = verify_telemetry(p, min_days=0, max_gap_s=3700)
tv("TV-07", any("import+export" in e for e in r["errors"]), f"errors={r['errors']}"); os.unlink(p)

# TV-08 forbidden class fail-closed
denied = all(executor_call(t)["verdict"] == "DENIED" for t in
             ["master_token", "picea_controller", "fleet_admin_write",
              "exit_node", "external_posting", "unknown_tool"])
tv("TV-08", denied, "6 forbidden/unknown tools DENIED")

print("ALL TEST VECTORS PASS" if all(results) else "SOME VECTORS FAILED")
sys.exit(0 if all(results) else 1)
