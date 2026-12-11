# SENTINEL Monitor - With popup notifications

import time
import os
import datetime
from dotenv import load_dotenv
from agents.windows_log_reader import WindowsLogReader
from agents.claude_agent import ClaudeAgent
from safety.resolver import ThreatResolver
from safety.verifier import Verifier
from agents.egats import EGATS
from safety.notifier import Notifier
from prevention import PreventionLayer

load_dotenv()

# Create one notifier used everywhere
notifier = Notifier()

# Create one prevention layer used everywhere
# Add email_config={...} here once you have real SMTP credentials
# to enable actual email alerts instead of console-only logging.
prevention = PreventionLayer()

def save_report(report_text, scan_number):
    if not os.path.exists("reports"):
        os.makedirs("reports")

    timestamp = datetime.datetime.now().strftime(
        "%Y-%m-%d_%H-%M-%S"
    )
    filename = f"reports/scan_{scan_number}_{timestamp}.txt"

    with open(filename, "w", encoding="utf-8") as f:
        f.write("SENTINEL SECURITY REPORT\n")
        f.write(f"Scan #: {scan_number}\n")
        f.write(f"Time: {timestamp}\n")
        f.write("=" * 50 + "\n\n")
        f.write(report_text)

    print(f"\n📄 Report saved: {filename}")
    return filename

def check_severity(report_text):
    # Check what level of threat was found
    report_lower = report_text.lower()

    if "🔴" in report_text:
        if "high" in report_lower:
            return "high"
        elif "medium" in report_lower:
            return "medium"
        else:
            return "low"
    else:
        return "none"

def count_findings(report_text):
    high = report_text.lower().count("high")
    medium = report_text.lower().count("medium")
    low = report_text.lower().count("low")
    return high + medium + low

def run_single_scan(scan_number=1):
    print("\n" + "=" * 50)
    print(f"SCAN #{scan_number} STARTED: "
          f"{datetime.datetime.now().strftime('%H:%M:%S')}")
    print("=" * 50)

    # Notify: scan started
    notifier.notify_scan_started()

    # Step 1: Read real Windows logs
    reader = WindowsLogReader()
    real_logs = reader.read_security_logs(max_logs=50)
    if real_logs is None:
        print("Could not read logs. Run as Administrator.")
        return

    
    # Step 2: EGATS scores difficulty first
    egats = EGATS()
    score, reasons = egats.score_logs(real_logs)
    strategy = egats.get_strategy(score)

    # Apply strategy to logs before sending to AI
    prepared_logs = egats.apply_strategy(
        real_logs, strategy
    )

    # Add strategy instruction to AI prompt
    print(f"\n📊 Task complexity: "
          f"{strategy['level']} ({score}/100)")
    print(f"   Approach: {strategy['instruction']}")

    # Step 3: Send prepared logs to AI
    claude = ClaudeAgent()
    report = claude.analyse_logs(prepared_logs)

    # Step 3: Print report
    print("\n--- SENTINEL THREAT REPORT ---")
    print(report)

    # Step 4: Check severity and send popup
# Step 4: Check severity
    severity = check_severity(report)
    findings = count_findings(report)

    if severity == "none":
        # Everything normal - reassure user
        notifier.notify_all_clear()

    else:
        # AI found something - RUN VERIFIER FIRST
        print("\n⚡ AI detected something suspicious...")
        print("Running verifier before raising alert...")

        verifier = Verifier()

        # Detect what type of threat AI is claiming
        threat_type = verifier.detect_threat_type(report)
        print(f"Claimed threat type: {threat_type}")

        # Verify against real log data
        is_real = verifier.verify(
            threat_type, report, real_logs
        )

        if is_real:
            # Evidence found - raise real alert
            print("✅ Verified! Raising real alert.")

            if severity == "high":
                notifier.notify_threat_found(
                    threat_name="Verified serious threat!",
                    severity="high"
                )
            elif severity == "medium":
                notifier.notify_threat_found(
                    threat_name="Verified suspicious activity",
                    severity="medium"
                )
            else:
                notifier.notify_threat_found(
                    threat_name="Minor verified finding",
                    severity="low"
                )

            # Step 4b: PREVENTION LAYER
            # Only runs here, after the Verifier has confirmed
            # this is a real threat - never on an unverified claim.
            result = prevention.respond_to_verified_threat(
                threat_type, real_logs, severity
            )

            # Step 4c: ASK FOR PERMISSION before taking the
            # account-lock action. IP block and alert already ran
            # automatically inside respond_to_verified_threat above;
            # only the lock action waits here for your decision.
            for pending in result.get("pending_confirmations", []):
                if pending["action"] == "lock_account":
                    account = pending["account"]
                    print("\n" + "!" * 50)
                    print(f"  ATTACK DETECTED AND VERIFIED: {threat_type}")
                    print(f"  Affected account: {account}")
                    print("!" * 50)
                    answer = input(
                        f"\nDo you want SENTINEL to lock account "
                        f"'{account}' now? (y/n): "
                    ).strip().lower()

                    if answer == "y":
                        prevention.confirm_and_lock_account(account)
                        notifier.send(
                            title="Account Locked",
                            message=f"SENTINEL locked account "
                                    f"'{account}' with your permission.",
                            urgent=True
                        )
                    else:
                        print(f"Lock skipped - account '{account}' "
                              f"left unchanged, as you chose.")
                        notifier.send(
                            title="Lock Skipped",
                            message=f"You chose not to lock "
                                    f"'{account}'. No action taken.",
                            urgent=False
                        )
        else:
            # No evidence - block fake alert
            print("🛑 FAKE ALERT BLOCKED!")
            print("   AI claimed a threat but no real")
            print("   evidence found in logs.")
            print("   Gap 2 protection working! ✅")
            notifier.send(
                title="False Alarm Blocked",
                message="AI raised an alert but verifier "
                        "found no real evidence. "
                        "Fake alarm prevented!",
                urgent=False
            )

        # Show verification summary
        verifier.show_verification_summary()

    # Step 5: Auto resolve threats
    resolver = ThreatResolver()
    resolver.resolve(report)

    # Notify if actions were taken
    if resolver.actions_taken:
        for action in resolver.actions_taken:
            notifier.notify_action_taken(action)

    # Step 6: Scan complete notification
    notifier.notify_scan_complete(scan_number, findings)

    # Step 7: Save report
    save_report(report, scan_number)

    print("\n" + "=" * 50)
    print("SCAN COMPLETE")
    print("=" * 50)

def run_continuous_monitor(interval_minutes=5):
    print("\n" + "=" * 50)
    print("  SENTINEL CONTINUOUS MONITOR")
    print(f"  Scanning every {interval_minutes} minutes")
    print("  Press Ctrl+C to stop")
    print("=" * 50)

    # Startup notification
    notifier.send(
        title="SENTINEL Started",
        message=f"Monitoring your system every "
                f"{interval_minutes} minutes. "
                f"You will get alerts if anything is found.",
        urgent=False
    )

    scan_count = 0

    while True:
        try:
            scan_count += 1
            run_single_scan(scan_count)

            print(f"\n⏰ Next scan in {interval_minutes} "
                  f"minutes...")
            time.sleep(interval_minutes * 60)

        except KeyboardInterrupt:
            print(f"\n\nMonitoring stopped.")
            print(f"Total scans: {scan_count}")
            notifier.send(
                title="SENTINEL Stopped",
                message=f"Monitoring stopped after "
                        f"{scan_count} scans.",
                urgent=False
            )
            break
