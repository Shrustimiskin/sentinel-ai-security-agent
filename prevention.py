# SENTINEL Prevention Layer
# Takes real action when the Verifier confirms a threat is REAL
# (never fires on an unverified AI claim alone)
#
# Three actions:
#   1. Lock the attacked account      - asks for manual confirmation first
#   2. Block the source IP            - fully automatic (Windows Firewall)
#   3. Send a loud alert (email)      - fully automatic

import re
import subprocess
import smtplib
from email.mime.text import MIMEText


class PreventionLayer:
    def __init__(self, email_config=None):
        """
        email_config (optional dict) enables the email alert action:
            {
                "smtp_server": "smtp.gmail.com",
                "smtp_port": 587,
                "sender_email": "youraccount@gmail.com",
                "sender_password": "your_app_password",
                "recipient_email": "youraccount@gmail.com",
            }
        If not provided, the email action is skipped (desktop notifier
        from notifier.py is still used elsewhere in the pipeline).
        """
        self.email_config = email_config
        self.actions_taken = []
        self.pending_confirmations = []

    # ------------------------------------------------------------------
    # MAIN ENTRY POINT
    # ------------------------------------------------------------------
    def respond_to_verified_threat(self, threat_type, raw_logs, severity="medium"):
        """
        Call this ONLY after verifier.verify() returns True.
        threat_type: string from verifier.detect_threat_type(), e.g. "brute_force"
        raw_logs: the raw log text (used to extract account name / source IP)
        severity: "low" | "medium" | "high" - affects how loud the alert is
        """
        print("\n" + "=" * 50)
        print("  SENTINEL PREVENTION LAYER - VERIFIED THREAT")
        print("=" * 50)

        account = self._extract_account_name(raw_logs)
        source_ip = self._extract_source_ip(raw_logs)

        print(f"Threat type   : {threat_type}")
        print(f"Account       : {account or 'unknown'}")
        print(f"Source IP     : {source_ip or 'not available in logs'}")
        print(f"Severity      : {severity}")

        # Action 1 - account lock (requires manual confirmation)
        if account:
            self._prepare_account_lock(account, threat_type)
        else:
            print("No account name found in logs - skipping lock action.")

        # Action 2 - block source IP (automatic)
        if source_ip and source_ip not in ("127.0.0.1", "-", "::1", "local"):
            self._block_ip(source_ip, threat_type)
        else:
            print(
                "Source IP is local or unavailable - skipping firewall block. "
                "(Local attacks, like a same-machine brute force test, will not "
                "have a meaningful external IP to block.)"
            )

        # Action 3 - loud alert (automatic)
        self._send_loud_alert(threat_type, account, source_ip, severity)

        return {
            "account": account,
            "source_ip": source_ip,
            "actions_taken": self.actions_taken,
            "pending_confirmations": self.pending_confirmations,
        }

    # ------------------------------------------------------------------
    # ACTION 1: ACCOUNT LOCK (confirmation required)
    # ------------------------------------------------------------------
    def _prepare_account_lock(self, account, threat_type):
        """
        Does NOT lock automatically. Queues the action and asks the
        calling code (monitor.py / dashboard.py) to confirm with the
        user before actually running net user /active:no.
        """
        print(f"\nPREVENTION ACTION QUEUED: Lock account '{account}'")
        print("This action requires manual confirmation before it runs.")
        self.pending_confirmations.append({
            "action": "lock_account",
            "account": account,
            "reason": threat_type,
        })

    def confirm_and_lock_account(self, account):
        """
        Call this ONLY after the user has explicitly confirmed
        (e.g. clicked 'Yes, lock this account' in the dashboard,
        or typed 'y' at a terminal prompt).
        """
        try:
            result = subprocess.run(
                ["net", "user", account, "/active:no"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                print(f"Account '{account}' has been disabled.")
                self.actions_taken.append(f"Locked account: {account}")
                return True
            else:
                print(f"Could not lock account: {result.stderr}")
                return False
        except Exception as e:
            print(f"Error locking account: {e}")
            return False

    def unlock_account(self, account):
        """Re-enable an account after testing (manual, run when YOU want to)."""
        try:
            subprocess.run(
                ["net", "user", account, "/active:yes"],
                capture_output=True, text=True, timeout=10
            )
            print(f"Account '{account}' has been re-enabled.")
            return True
        except Exception as e:
            print(f"Error unlocking account: {e}")
            return False

    # ------------------------------------------------------------------
    # ACTION 2: BLOCK SOURCE IP (automatic, no confirmation needed)
    # ------------------------------------------------------------------
    def _block_ip(self, ip, threat_type):
        print(f"\nBlocking source IP via Windows Firewall: {ip}")
        rule_name = f"SENTINEL_Block_{ip.replace('.', '_')}"
        try:
            # PowerShell command run via subprocess so this works
            # from a plain Python process without needing to be
            # inside a PowerShell session already.
            ps_command = (
                f"New-NetFirewallRule -DisplayName '{rule_name}' "
                f"-Direction Inbound -RemoteAddress {ip} -Action Block "
                f"-ErrorAction SilentlyContinue"
            )
            result = subprocess.run(
                ["powershell", "-Command", ps_command],
                capture_output=True, text=True, timeout=15
            )
            if result.returncode == 0:
                print(f"Firewall rule created: {rule_name}")
                self.actions_taken.append(f"Blocked IP via firewall: {ip}")
            else:
                print(f"Could not create firewall rule: {result.stderr}")
        except Exception as e:
            print(f"Error blocking IP: {e}")

    def unblock_ip(self, ip):
        """Remove a previously created block rule (manual cleanup)."""
        rule_name = f"SENTINEL_Block_{ip.replace('.', '_')}"
        try:
            subprocess.run(
                ["powershell", "-Command",
                 f"Remove-NetFirewallRule -DisplayName '{rule_name}' "
                 f"-ErrorAction SilentlyContinue"],
                capture_output=True, text=True, timeout=15
            )
            print(f"Firewall rule removed: {rule_name}")
        except Exception as e:
            print(f"Error removing firewall rule: {e}")

    # ------------------------------------------------------------------
    # ACTION 3: LOUD ALERT (automatic)
    # ------------------------------------------------------------------
    def _send_loud_alert(self, threat_type, account, source_ip, severity):
        subject = f"SENTINEL ALERT: Verified {severity.upper()} threat ({threat_type})"
        body = (
            f"SENTINEL has CONFIRMED a real security threat on your system.\n\n"
            f"Threat type : {threat_type}\n"
            f"Account     : {account or 'unknown'}\n"
            f"Source IP   : {source_ip or 'not available (likely local)'}\n"
            f"Severity    : {severity}\n\n"
            f"This was independently verified against raw log evidence "
            f"before this alert was sent - it is not a raw AI claim.\n"
        )

        print(f"\n{subject}")
        print(body)

        if not self.email_config:
            print("No email_config provided - alert was only printed/logged, "
                  "not emailed. Desktop popup still handled separately by notifier.py.")
            self.actions_taken.append("Alert logged (email not configured)")
            return

        try:
            msg = MIMEText(body)
            msg["Subject"] = subject
            msg["From"] = self.email_config["sender_email"]
            msg["To"] = self.email_config["recipient_email"]

            with smtplib.SMTP(
                self.email_config["smtp_server"],
                self.email_config["smtp_port"]
            ) as server:
                server.starttls()
                server.login(
                    self.email_config["sender_email"],
                    self.email_config["sender_password"]
                )
                server.send_message(msg)

            print("Email alert sent successfully.")
            self.actions_taken.append("Email alert sent")
        except Exception as e:
            print(f"Could not send email alert: {e}")
            self.actions_taken.append(f"Email alert failed: {e}")

    # ------------------------------------------------------------------
    # LOG PARSING HELPERS
    # ------------------------------------------------------------------
    def _extract_account_name(self, raw_logs):
        """
        Looks for 'Account Name:' entries in Windows event text.
        Returns the first non-system account name found, preferring
        ones that are not SYSTEM / the local machine account.
        """
        matches = re.findall(r"Account Name:\s*([^\s\r\n]+)", raw_logs)
        for m in matches:
            if m.upper() not in ("SYSTEM", "-") and not m.endswith("$"):
                return m
        return matches[0] if matches else None

    def _extract_source_ip(self, raw_logs):
        """
        Looks for 'Source Network Address:' entries, which Windows
        includes on 4625 (failed logon) events. Returns None if the
        field is absent, blank, or a loopback/local marker - exactly
        what happens with same-machine test attacks.
        """
        matches = re.findall(
            r"Source Network Address:\s*([0-9a-fA-F:.]+)", raw_logs
        )
        for m in matches:
            if m not in ("-", "", "127.0.0.1", "::1"):
                return m
        return None
