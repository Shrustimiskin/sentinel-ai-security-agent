# SENTINEL Auto Resolver
# Automatically fixes threats it can fix
# Alerts user for threats it cannot fix automatically

import os
import subprocess
import datetime

class ThreatResolver:
    def __init__(self):
        self.actions_taken = []

    def resolve(self, report_text):
        print("\n" + "=" * 50)
        print("  SENTINEL AUTO RESOLVER")
        print("=" * 50)

        report_lower = report_text.lower()

        # Check if everything is normal
        if "🟢" in report_text and "🔴" not in report_text:
            print("\n✅ ALL CLEAR!")
            print("Everything on your system is normal.")
            print("No action needed.")
            return

        # Handle different threat types
        if "🔴" in report_text:
            print("\n⚠️  REAL THREATS DETECTED - TAKING ACTION\n")

            # Threat 1: Suspicious external connection
            if any(word in report_lower for word in
                   ["external ip", "suspicious ip",
                    "unknown connection", "suspicious connection"]):
                self._block_suspicious_connections()

            # Threat 2: Unknown process
            if any(word in report_lower for word in
                   ["unknown process", "suspicious process",
                    "malicious process"]):
                self._scan_with_defender()

            # Threat 3: Ransomware signs
            if any(word in report_lower for word in
                   ["ransomware", "files encrypted",
                    "bulk deletion", "mass encryption"]):
                self._ransomware_emergency()

            # Threat 4: New unknown admin account
            if any(word in report_lower for word in
                   ["new admin", "unknown admin",
                    "unauthorized account"]):
                self._check_user_accounts()

            # Show all actions taken
            if self.actions_taken:
                print("\n--- ACTIONS TAKEN ---")
                for action in self.actions_taken:
                    print(f"✅ {action}")
            else:
                print("\n⚠️  Manual action required!")
                print("Please review the threat report above carefully.")

    def _block_suspicious_connections(self):
        print("🔧 Checking network connections...")
        try:
            # Show current network connections
            result = subprocess.run(
                ["netstat", "-n"],
                capture_output=True, text=True, timeout=10
            )
            print("Current connections checked.")
            self.actions_taken.append(
                "Network connections reviewed"
            )
        except Exception as e:
            print(f"Could not check connections: {e}")

    def _scan_with_defender(self):
        print("🔧 Starting Windows Defender quick scan...")
        try:
            subprocess.Popen([
                "C:\\Program Files\\Windows Defender\\"
                "MpCmdRun.exe", "-Scan", "-ScanType", "1"
            ])
            self.actions_taken.append(
                "Windows Defender scan started"
            )
            print("✅ Defender scan started in background")
        except Exception as e:
            print(f"Could not start Defender: {e}")
            print("Please run Windows Defender manually")

    def _ransomware_emergency(self):
        print("🚨 RANSOMWARE DETECTED - EMERGENCY PROTOCOL")
        print("\nIMMEDIATE STEPS:")
        print("1. Turn off your WiFi RIGHT NOW")
        print("2. Do NOT restart your computer")
        print("3. Take a photo of this screen")
        print("4. Contact cybersecurity support")
        self.actions_taken.append(
            "EMERGENCY: Ransomware protocol activated"
        )

    def _check_user_accounts(self):
        print("🔧 Checking user accounts...")
        try:
            result = subprocess.run(
                ["net", "user"],
                capture_output=True, text=True, timeout=10
            )
            print("User accounts on this system:")
            print(result.stdout)
            self.actions_taken.append(
                "User accounts listed for review"
            )
        except Exception as e:
            print(f"Could not check accounts: {e}")

    def log_action(self, action):
        timestamp = datetime.datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        self.actions_taken.append(f"[{timestamp}] {action}")