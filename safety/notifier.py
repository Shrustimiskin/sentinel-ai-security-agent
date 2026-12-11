# SENTINEL Desktop Notifier
# Sends popup alerts to your screen

from plyer import notification
import datetime

class Notifier:

    def send(self, title, message, urgent=False):
        # Choose icon based on urgency
        if urgent:
            full_title = f"🚨 SENTINEL ALERT: {title}"
        else:
            full_title = f"✅ SENTINEL: {title}"

        # Send the popup notification
        notification.notify(
            title=full_title,
            message=message,
            app_name="SENTINEL Security Agent",
            timeout=10  # popup stays for 10 seconds
        )

        # Also print in terminal
        print(f"\n🔔 NOTIFICATION SENT: {title}")

    def notify_scan_started(self):
        self.send(
            title="Scan Started",
            message="SENTINEL is scanning your system for threats...",
            urgent=False
        )

    def notify_all_clear(self):
        self.send(
            title="All Clear!",
            message="Your system is safe. No real threats found.",
            urgent=False
        )

    def notify_normal_activity(self, activity):
        self.send(
            title="Normal Activity Detected",
            message=f"Don't worry! This is normal: {activity}",
            urgent=False
        )

    def notify_threat_found(self, threat_name, severity):
        if severity == "high":
            self.send(
                title="HIGH THREAT DETECTED!",
                message=f"SERIOUS: {threat_name} — "
                        f"Check SENTINEL immediately!",
                urgent=True
            )
        elif severity == "medium":
            self.send(
                title="Medium Threat Found",
                message=f"Review needed: {threat_name}",
                urgent=False
            )
        else:
            self.send(
                title="Low Risk Finding",
                message=f"Minor finding: {threat_name}",
                urgent=False
            )

    def notify_action_taken(self, action):
        self.send(
            title="Auto Fix Applied",
            message=f"SENTINEL fixed it: {action}",
            urgent=False
        )

    def notify_scan_complete(self, scan_number, findings):
        self.send(
            title=f"Scan #{scan_number} Complete",
            message=f"Found {findings} items. "
                    f"Check terminal for details.",
            urgent=False
        )