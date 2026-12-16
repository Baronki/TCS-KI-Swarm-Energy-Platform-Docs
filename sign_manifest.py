#!/usr/bin/env python3
"""Ed25519 manifest signing for kiswarm-host.json (openssl, stdlib only).

Key custody stays Marcopaolo's decision: this tool never generates or
stores a production key on its own. Commands:
  keygen <priv.pem> <pub.pem>   explicit, refuses overwrite, priv chmod 600
  sign <manifest.json> <priv.pem> <out.json>
      canonical = JSON of manifest with signature.sig=null, sorted keys,
      separators (',',':'), UTF-8. NOTE: close to RFC8785 for this
      manifest's ASCII/number/bool/null content; full RFC8785 float
      formatting is not claimed. sig = base64 Ed25519 over canonical bytes.
      Also fills host.host_pubkey_ed25519 (base64 raw 32-byte pubkey).
  verify <manifest.json> <pub.pem>   exit 0 ok, 1 bad/unsigned
Private key is read by openssl only, never printed.
"""
import base64, hashlib, json, os, subprocess, sys, tempfile


def canonical(manifest):
    m = json.loads(json.dumps(manifest))
    m.setdefault("signature", {})["sig"] = None
    m["signature"].pop("canonical_sha256", None)
    return json.dumps(m, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def _run(cmd, inp=None):
    r = subprocess.run(cmd, input=inp, capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"openssl failed: {' '.join(cmd[:2])} "
                         f"{r.stderr.decode(errors='replace')[:200]}")
    return r.stdout


def pubkey_b64(pub_pem):
    der = _run(["openssl", "pkey", "-pubin", "-in", pub_pem, "-outform", "DER"])
    return base64.b64encode(der[-32:]).decode()  # Ed25519 SPKI tail = raw key


def keygen(priv, pub):
    if os.path.exists(priv) or os.path.exists(pub):
        raise SystemExit("refusing overwrite: key file exists")
    _run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", priv])
    os.chmod(priv, 0o600)
    _run(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub])
    print("pubkey_ed25519_b64", pubkey_b64(pub))


def sign(manifest_path, priv, out_path):
    m = json.load(open(manifest_path))
    with tempfile.TemporaryDirectory() as d:
        pub = os.path.join(d, "pub.pem")
        _run(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub])
        m["host"]["host_pubkey_ed25519"] = pubkey_b64(pub)
    m["signature"]["status"] = "SIGNED"
    m["signature"]["sig"] = None
    data = canonical(m)
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data); canon_path = f.name
    try:
        sig = _run(["openssl", "pkeyutl", "-sign", "-inkey", priv,
                    "-rawin", "-in", canon_path])
    finally:
        os.unlink(canon_path)
    m["signature"]["sig"] = base64.b64encode(sig).decode()
    m["signature"]["canonical_sha256"] = hashlib.sha256(data).hexdigest()
    json.dump(m, open(out_path, "w"), indent=2)
    print("signed", out_path, "canonical_sha256", m["signature"]["canonical_sha256"])


def verify(manifest_path, pub):
    m = json.load(open(manifest_path))
    sig_b64 = (m.get("signature") or {}).get("sig")
    if not sig_b64:
        print("UNSIGNED"); return 1
    if m.get("host", {}).get("host_pubkey_ed25519") != pubkey_b64(pub):
        print("FAIL pubkey in manifest != supplied pubkey"); return 1
    data = canonical(m)
    with tempfile.TemporaryDirectory() as d:
        cp, sp = os.path.join(d, "c"), os.path.join(d, "s")
        open(cp, "wb").write(data)
        open(sp, "wb").write(base64.b64decode(sig_b64))
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin",
                            "-inkey", pub, "-rawin", "-in", cp, "-sigfile", sp],
                           capture_output=True)
    print("OK" if r.returncode == 0 else "FAIL signature")
    return 0 if r.returncode == 0 else 1


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "keygen":
        keygen(*args)
    elif cmd == "sign":
        sign(*args)
    elif cmd == "verify":
        sys.exit(verify(*args))
    else:
        raise SystemExit(__doc__)
