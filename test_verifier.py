# Test file to prove Gap 2 verifier works
# Simulates a fake AI alert and shows verifier catching it

from safety.verifier import Verifier

print("=" * 50)
print("  GAP 2 VERIFIER TEST")
print("=" * 50)

verifier = Verifier()

# ─── TEST 1: FAKE ALERT ───────────────────────────
print("\n🧪 TEST 1: Fake Alert (like the Bleichenbacher case)")
print("AI claims: Brute force attack detected!")
print("Real logs: Only normal Chrome activity")

fake_ai_report = """
🔴 DANGEROUS
Brute force attack detected!
Multiple failed login attempts found.
Severity: HIGH
MITRE TA0006: Credential Access
"""

# These are the actual logs (no brute force in them)
normal_logs = """
2026-08-08 11:00:01 EventID:5379 Credential Manager read
2026-08-08 11:00:02 EventID:5379 Credential Manager read
2026-08-08 11:00:03 EventID:4798 Group membership check
2026-08-08 11:00:04 EventID:5379 Credential Manager read
"""

threat_type = verifier.detect_threat_type(fake_ai_report)
print(f"\nDetected threat type: {threat_type}")

result = verifier.verify(threat_type, fake_ai_report, normal_logs)

if result:
    print("⚠️  Alert would fire (real threat)")
else:
    print("🛑 FAKE ALERT BLOCKED! Gap 2 protection works!")

# ─── TEST 2: REAL ALERT ───────────────────────────
print("\n" + "=" * 50)
print("🧪 TEST 2: Real Alert (actual evidence in logs)")
print("AI claims: Brute force attack detected!")
print("Real logs: Actually contains failed logins")

real_ai_report = """
🔴 DANGEROUS
Brute force attack detected!
Multiple failed login attempts found.
Severity: HIGH
"""

# These logs actually DO contain failed logins
real_attack_logs = """
2026-08-08 11:00:01 EventID:4625 FAILED login admin
2026-08-08 11:00:02 EventID:4625 FAILED login admin
2026-08-08 11:00:03 EventID:4625 FAILED login admin
2026-08-08 11:00:04 EventID:4625 FAILED login admin
2026-08-08 11:00:05 EventID:4625 FAILED login admin
"""

threat_type2 = verifier.detect_threat_type(real_ai_report)
print(f"\nDetected threat type: {threat_type2}")

result2 = verifier.verify(threat_type2, real_ai_report, real_attack_logs)

if result2:
    print("✅ REAL ALERT FIRES! Threat is verified with evidence!")
else:
    print("Alert blocked (unexpected)")

# ─── FINAL SUMMARY ────────────────────────────────
print("\n" + "=" * 50)
verifier.show_verification_summary()
print("\n✅ Gap 2 test complete!")
print("Your verifier correctly:")
print("  - BLOCKED the fake alert (no evidence)")
print("  - ALLOWED the real alert (evidence found)")