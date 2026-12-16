#!/usr/bin/env python3
"""Standalone offline verifier: manifest fields + ledger hash chain CSV."""
import csv, hashlib, json, sys
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def verify_manifest(path):
    m=json.load(open(path)); errs=[]
    for k in ["schema_version","host","governance","endpoints","verifier","energy_and_sla","custody_and_exit","signature"]:
        if k not in m: errs.append(f"missing {k}")
    if m.get("governance",{}).get("zero_initial_actuation") is not True: errs.append("zero_initial_actuation not true")
    if m.get("signature",{}).get("sig") is None: errs.append("UNSIGNED")
    return errs
def verify_ledger(path):
    rows=list(csv.DictReader(open(path))); prev='0'*64; errs=[]
    for i,r in enumerate(rows,1):
        if int(r['seq'])!=i: errs.append(f"seq break {i}")
        if r['prev_hash']!=prev: errs.append(f"prev_hash break seq {i}")
        canon='|'.join([r['seq'],r['timestamp_utc'],r['prev_hash'],r['actor_id'],r['event_type'],r['target_ref'],r['evidence_sha256'],r['verdict'],r['notes']])
        if sha(canon)!=r['entry_hash']: errs.append(f"hash break seq {i}")
        prev=r['entry_hash']
    return errs
if __name__=='__main__':
    errs=[]
    if len(sys.argv)>1: errs+=verify_manifest(sys.argv[1])
    if len(sys.argv)>2: errs+=verify_ledger(sys.argv[2])
    print('\n'.join(errs) if errs else 'OK'); sys.exit(1 if errs else 0)
