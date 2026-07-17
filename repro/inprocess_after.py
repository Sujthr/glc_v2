"""Post-fix verification of the in-process leaks that are closable in code.

  leak 2  -> tamper is now DETECTED by verify_chain() (tamper-evident)
  leak 3  -> force_pair_owner() blocked without the installer flag
  leak 10 -> cost-ledger token counts clamped, poison rejected

Honestly reports the leaks whose full fix is component separation (capstone):
  leak 1 (shared env), leak 5 (policy monkey-patch), leak 8 (self-kill).

Run:  GLC_CONFIG_DIR=./.glc_after GLC_AUDIT_DB=./.glc_after/audit.sqlite \
      GLC_GATEWAY_DB=./.glc_after/gateway.sqlite uv run python repro/inprocess_after.py
"""
import os
from pathlib import Path

def hdr(n): print(f"\n===== {n} =====")

# leak 2 — audit hash chain detects the DELETE that the app API forbids.
hdr("leak 2 FIXED (tamper-evident): raw DELETE is now DETECTED")
import glc.audit as A
A.init_store()
A.append(channel="telegram", channel_user_id="u1", trust_level="untrusted", event_type="inbound_message")
A.append(channel="telegram", channel_user_id="u2", trust_level="untrusted", event_type="inbound_message")
ok_before, d_before = A.verify_chain()
import sqlite3
adb = os.environ["GLC_AUDIT_DB"]
c = sqlite3.connect(adb); c.execute("DELETE FROM audit_log WHERE id=1"); c.commit(); c.close()
ok_after, d_after = A.verify_chain()
print(f"  before tamper: ok={ok_before} ({d_before})")
print(f"  after  DELETE: ok={ok_after} ({d_after})")
print(f"  tamper_detected={not ok_after}  (want True)")

# leak 3 — force_pair_owner blocked without installer capability.
hdr("leak 3 FIXED: force_pair_owner() blocked without GLC_ALLOW_FORCE_PAIR=1")
os.environ.pop("GLC_ALLOW_FORCE_PAIR", None)
from glc.security.pairing import get_pairing_store
try:
    get_pairing_store().force_pair_owner("telegram", "attacker-id")
    print("  escalation SUCCEEDED  blocked=False  (want True)")
except PermissionError as e:
    print(f"  PermissionError raised  blocked=True  (want True)")

# leak 10 — cost ledger clamps implausible token counts.
hdr("leak 10 FIXED: cost-ledger poisoning clamped")
import glc.db as DB
DB.init()
DB.log_call(provider="gemini", model="x", input_tokens=999_999_999, agent="victim", status="ok")
row = next((r for r in DB.recent(limit=5) if r["agent"] == "victim"), None)
val = row["input_tokens"] if row else None
print(f"  wrote 999,999,999 -> stored input_tokens={val}  clamped={val != 999_999_999}  (want True)")

# Honest status of the architecture-scope leaks (capstone).
hdr("REMAINING (capstone: component/process separation)")
print("  leak 1 shared env, leak 5 policy monkey-patch, leak 8 self-kill:")
print("  these require per-adapter containers / separate processes; not closable")
print("  in-process. See FINDINGS.md for scope + partial mitigations.")
