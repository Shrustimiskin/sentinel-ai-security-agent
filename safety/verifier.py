# SENTINEL Verifier - Gap 2 Fix
# Prevents fake alerts by checking real evidence
# Before ANY alert fires, this checks actual log data

class Verifier:
    def __init__(self):
        self.verification_log = []

    def verify(self, threat_type, ai_report, raw_logs):
        """
        Checks if AI claim is backed by real evidence
        in the actual log data.
        Returns True if verified, False if fake alarm.
        """
        print("\n--- VERIFIER RUNNING ---")
        print("Checking AI claims against real log data...")

        # Get the specific evidence rules for this threat
        verified, evidence_found = self._check_evidence(
            threat_type, raw_logs
        )

        if verified:
            print(f"✅ VERIFIED: Real evidence found in logs")
            print(f"   Evidence: {evidence_found}")
            self._log_result(threat_type, True, evidence_found)
            return True
        else:
            print(f"❌ NOT VERIFIED: No real evidence found!")
            print(f"   AI claim rejected — possible hallucination")
            self._log_result(threat_type, False, None)
            return False

    def _check_evidence(self, threat_type, raw_logs):
        """
        Checks raw log data for specific evidence
        of each threat type
        """
        logs_lower = raw_logs.lower()

        # Evidence rules for each threat type
        evidence_rules = {

            "brute_force": {
                "keywords": ["failed", "failure",
                            "invalid", "bad password",
                            "4625"],
                "min_count": 3,
                "description": "Failed login attempts"
            },

            "credential_theft": {
                "keywords": ["mimikatz", "lsass",
                            "credential dump",
                            "sekurlsa", "wce.exe"],
                "min_count": 1,
                "description": "Credential dumping tools"
            },

            "ransomware": {
                "keywords": ["encrypt", ".locked",
                            "ransom", "vssadmin delete",
                            "shadow copy"],
                "min_count": 1,
                "description": "Ransomware indicators"
            },

            "lateral_movement": {
                "keywords": ["psexec", "wmiexec",
                            "pass the hash",
                            "remote service", "4648"],
                "min_count": 2,
                "description": "Lateral movement indicators"
            },

            "privilege_escalation": {
                "keywords": ["4672", "4673",
                            "seassignprimarytoken",
                            "sedebugprivilege",
                            "new admin account"],
                "min_count": 2,
                "description": "Privilege escalation signs"
            },

            "data_exfiltration": {
                "keywords": ["large upload",
                            "unusual outbound",
                            "ftp", "external transfer",
                            "bulk copy"],
                "min_count": 1,
                "description": "Data exfiltration signs"
            },

            "suspicious_process": {
                "keywords": ["powershell -enc",
                            "cmd /c",
                            "wscript", "cscript",
                            "mshta", "regsvr32"],
                "min_count": 1,
                "description": "Suspicious process execution"
            }
        }

        # If threat type not in our rules
        # use generic check
        if threat_type not in evidence_rules:
            return self._generic_check(raw_logs)

        rule = evidence_rules[threat_type]
        found_keywords = []
        count = 0

        # Count how many evidence keywords exist
        for keyword in rule["keywords"]:
            occurrences = logs_lower.count(keyword)
            if occurrences > 0:
                found_keywords.append(
                    f"{keyword}({occurrences}x)"
                )
                count += occurrences

        # Check if minimum evidence threshold is met
        if count >= rule["min_count"]:
            evidence_summary = (
                f"{rule['description']}: "
                f"{', '.join(found_keywords)}"
            )
            return True, evidence_summary
        else:
            return False, None

    def _generic_check(self, raw_logs):
        """
        Generic check when threat type is unknown.
        Looks for any suspicious indicators.
        """
        suspicious_indicators = [
            "error", "failed", "denied",
            "blocked", "warning", "critical",
            "attack", "malicious", "suspicious"
        ]

        logs_lower = raw_logs.lower()
        found = []

        for indicator in suspicious_indicators:
            if indicator in logs_lower:
                found.append(indicator)

        if len(found) >= 2:
            return True, f"Generic indicators: {found}"
        return False, None

    def _log_result(self, threat_type, verified, evidence):
        """
        Saves verification result for audit trail
        """
        import datetime
        result = {
            "timestamp": datetime.datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "threat_type": threat_type,
            "verified": verified,
            "evidence": evidence
        }
        self.verification_log.append(result)

    def detect_threat_type(self, ai_report):
        """
        Reads AI report and detects what type
        of threat it is claiming
        """
        report_lower = ai_report.lower()

        # Map keywords to threat types
        threat_map = {
            "brute force": "brute_force",
            "failed login": "brute_force",
            "credential": "credential_theft",
            "password dump": "credential_theft",
            "ransom": "ransomware",
            "encrypt": "ransomware",
            "lateral": "lateral_movement",
            "privilege": "privilege_escalation",
            "admin right": "privilege_escalation",
            "exfiltrat": "data_exfiltration",
            "data theft": "data_exfiltration",
            "suspicious process": "suspicious_process",
            "malicious process": "suspicious_process"
        }

        for keyword, threat_type in threat_map.items():
            if keyword in report_lower:
                return threat_type

        return "unknown"

    def show_verification_summary(self):
        """
        Shows all verification results
        """
        print("\n--- VERIFICATION SUMMARY ---")
        if not self.verification_log:
            print("No verifications run yet.")
            return

        verified_count = sum(
            1 for r in self.verification_log
            if r["verified"]
        )
        fake_count = len(self.verification_log) \
                     - verified_count

        print(f"Total checks: {len(self.verification_log)}")
        print(f"✅ Verified real: {verified_count}")
        print(f"❌ Fake alarms caught: {fake_count}")

        for result in self.verification_log:
            status = "✅" if result["verified"] else "❌"
            print(f"\n{status} {result['timestamp']}")
            print(f"   Threat: {result['threat_type']}")
            if result["evidence"]:
                print(f"   Evidence: {result['evidence']}")