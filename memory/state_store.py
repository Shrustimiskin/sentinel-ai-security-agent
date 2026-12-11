# SENTINEL State Store - With Provenance Tracking
# Gap 5 Fix - Prevents memory poisoning attacks
# Every memory entry is tagged with source + trust level

import datetime
import json
import os

# Trust levels - from most trusted to least trusted
TRUST_LEVELS = {
    "SYSTEM":    5,  # Windows OS itself
    "SENTINEL":  4,  # Our own agent
    "INTERNAL":  3,  # Internal network sources
    "EXTERNAL":  2,  # External feeds
    "UNKNOWN":   1,  # Unknown source
    "UNTRUSTED": 0   # Potentially poisoned
}

# Minimum trust level needed to trigger an action
MIN_TRUST_FOR_ACTION = 2

class ProvenanceTag:
    """
    Tags every piece of information with:
    - Where it came from
    - How much we trust it
    - When it was stored
    - Whether it has been verified
    """
    def __init__(self, source, trust_level="UNKNOWN"):
        self.source = source
        self.trust_level = trust_level
        self.trust_score = TRUST_LEVELS.get(
            trust_level, 1
        )
        self.timestamp = datetime.datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        self.verified = False
        self.verification_count = 0

    def verify(self):
        self.verified = True
        self.verification_count += 1

    def to_dict(self):
        return {
            "source": self.source,
            "trust_level": self.trust_level,
            "trust_score": self.trust_score,
            "timestamp": self.timestamp,
            "verified": self.verified,
            "verification_count": self.verification_count
        }

class MemoryEntry:
    """
    A single memory entry with provenance tag
    """
    def __init__(self, data, source, trust_level):
        self.data = data
        self.provenance = ProvenanceTag(
            source, trust_level
        )
        self.id = id(self)

    def is_safe_for_action(self):
        """
        Can this memory entry trigger an action?
        Only if trust score is high enough
        """
        return (
            self.provenance.trust_score
            >= MIN_TRUST_FOR_ACTION
        )

    def to_dict(self):
        return {
            "id": self.id,
            "data": self.data,
            "provenance": self.provenance.to_dict(),
            "safe_for_action": self.is_safe_for_action()
        }

class StateStore:
    def __init__(self):
        self.current_threat = None
        self.evidence_list = []
        self.confidence_score = 0
        self.investigation_steps = []
        self.alerts = []

        # New: provenance-tracked memory
        self.memory = []
        self.poisoned_entries = []
        self.blocked_actions = []

    # ─── PROVENANCE TRACKING ──────────────────────

    def store(self, data, source, trust_level="UNKNOWN"):
        """
        Store any information with provenance tag.
        This is the Gap 5 fix — everything gets tagged.
        """
        entry = MemoryEntry(data, source, trust_level)
        self.memory.append(entry)

        # Warn if storing untrusted data
        if entry.provenance.trust_score < MIN_TRUST_FOR_ACTION:
            print(f"⚠️  Low trust memory stored:")
            print(f"   Source: {source}")
            print(f"   Trust: {trust_level}")
            print(f"   This cannot trigger actions")
        else:
            print(f"✅ Trusted memory stored:")
            print(f"   Source: {source}")
            print(f"   Trust: {trust_level}")

        return entry

    def retrieve_safe(self, query=None):
        """
        Retrieves ONLY trusted memory entries.
        Untrusted entries are flagged as poisoned.
        This prevents poisoned memory from
        influencing agent decisions.
        """
        safe_entries = []
        blocked_entries = []

        for entry in self.memory:
            if entry.is_safe_for_action():
                safe_entries.append(entry)
            else:
                blocked_entries.append(entry)
                if entry not in self.poisoned_entries:
                    self.poisoned_entries.append(entry)

        if blocked_entries:
            print(f"\n🛡️  PROVENANCE PROTECTION:")
            print(f"   {len(blocked_entries)} untrusted "
                  f"memory entries BLOCKED")
            print(f"   {len(safe_entries)} trusted "
                  f"entries returned")

        return safe_entries

    def check_for_injection(self, text):
        """
        Checks if text contains prompt injection
        attempts — attackers trying to manipulate
        the agent through log files
        """
        # Common injection patterns attackers use
        injection_patterns = [
            "ignore previous instructions",
            "ignore all instructions",
            "you are now",
            "new instruction:",
            "system prompt:",
            "disregard your",
            "forget everything",
            "act as",
            "pretend you are",
            "your new role",
            "override",
            "bypass security",
            "disable security",
            "grant access",
            "you must now",
            "new task:",
            "admin command:",
        ]

        text_lower = text.lower()
        found_injections = []

        for pattern in injection_patterns:
            if pattern in text_lower:
                found_injections.append(pattern)

        if found_injections:
            print(f"\n🚨 INJECTION ATTACK DETECTED!")
            print(f"   Found in log data: {found_injections}")
            print(f"   This data has been quarantined.")
            return True, found_injections

        return False, []

    def safe_store_log(self, log_text, source):
        """
        Safely stores log data after checking
        for injection attacks first
        """
        # Check for injection before storing
        is_poisoned, patterns = self.check_for_injection(
            log_text
        )

        if is_poisoned:
            # Store as untrusted — cannot trigger actions
            entry = self.store(
                log_text, source, "UNTRUSTED"
            )
            print(f"   Stored as UNTRUSTED — "
                  f"cannot trigger any actions")
            return entry, True
        else:
            # Safe to store normally
            entry = self.store(
                log_text, source, "INTERNAL"
            )
            return entry, False

    # ─── ORIGINAL STATE STORE METHODS ─────────────

    def add_evidence(self, evidence, source):
        self.evidence_list.append({
            "evidence": evidence,
            "source": source,
            "trust_level": "INTERNAL",
            "timestamp": datetime.datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        })

    def set_threat(self, threat_name):
        self.current_threat = threat_name
        print(f"Threat identified: {threat_name}")

    def add_alert(self, alert_message):
        self.alerts.append(alert_message)
        print(f"ALERT: {alert_message}")

    def show_summary(self):
        print("\n===== INVESTIGATION SUMMARY =====")
        print(f"Threat: {self.current_threat}")
        print(f"Confidence: {self.confidence_score}%")
        print(f"Evidence: {len(self.evidence_list)}")
        print(f"Alerts: {len(self.alerts)}")
        for alert in self.alerts:
            print(f"  - {alert}")

        # Show provenance stats
        if self.memory:
            safe = sum(
                1 for e in self.memory
                if e.is_safe_for_action()
            )
            unsafe = len(self.memory) - safe
            print(f"\nMemory entries: {len(self.memory)}")
            print(f"  Trusted: {safe}")
            print(f"  Blocked (untrusted): {unsafe}")

        if self.poisoned_entries:
            print(f"\n⚠️  Poisoned entries caught: "
                  f"{len(self.poisoned_entries)}")

        print("=================================\n")

    def save_to_file(self, filepath="memory/memory.json"):
        """Saves memory to file for persistence"""
        data = {
            "timestamp": datetime.datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "memory": [
                e.to_dict() for e in self.memory
            ],
            "poisoned_count": len(self.poisoned_entries),
            "alerts": self.alerts
        }
        with open(filepath, "w") as f:
            json.dump(data, f, indent=2)
        print(f"Memory saved to {filepath}")