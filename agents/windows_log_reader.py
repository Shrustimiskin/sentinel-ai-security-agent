# This reads REAL Windows logs from your computer

import win32evtlog
import win32evtlogutil
import win32con
import datetime

class WindowsLogReader:
    def __init__(self):
        self.logs = []

    def read_security_logs(self, max_logs=50):
        print("Reading real Windows security logs...")
        print("Please wait...\n")

        try:
            # Open Windows Security Event Log
            hand = win32evtlog.OpenEventLog(None, "Security")
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | \
                    win32evtlog.EVENTLOG_SEQUENTIAL_READ

            total_read = 0
            log_text = ""

            while total_read < max_logs:
                events = win32evtlog.ReadEventLog(hand, flags, 0)

                if not events:
                    break

                for event in events:
                    if total_read >= max_logs:
                        break

                    # Get event details
                    time = event.TimeGenerated.Format()
                    event_id = event.EventID & 0xFFFF
                    source = event.SourceName

                    # Get event description
                    try:
                        msg = win32evtlogutil.SafeFormatMessage(
                            event, "Security"
                        )
                        msg = msg[:200]  # Keep first 200 chars
                    except:
                        msg = "Could not read message"

                    # Format as log line
                    log_line = (
                        f"{time} | EventID:{event_id} "
                        f"| Source:{source} | {msg}\n"
                    )
                    log_text += log_line
                    total_read += 1

            win32evtlog.CloseEventLog(hand)
            print(f"Successfully read {total_read} real Windows events!")
            return log_text

        except Exception as e:
            print(f"Error reading logs: {e}")
            print("Tip: Try running VS Code as Administrator")
            return None

    def read_system_logs(self, max_logs=30):
        print("Reading real Windows system logs...")

        try:
            hand = win32evtlog.OpenEventLog(None, "System")
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | \
                    win32evtlog.EVENTLOG_SEQUENTIAL_READ

            total_read = 0
            log_text = ""

            while total_read < max_logs:
                events = win32evtlog.ReadEventLog(hand, flags, 0)

                if not events:
                    break

                for event in events:
                    if total_read >= max_logs:
                        break

                    time = event.TimeGenerated.Format()
                    event_id = event.EventID & 0xFFFF
                    source = event.SourceName

                    try:
                        msg = win32evtlogutil.SafeFormatMessage(
                            event, "System"
                        )
                        msg = msg[:200]
                    except:
                        msg = "Could not read message"

                    log_line = (
                        f"{time} | EventID:{event_id} "
                        f"| Source:{source} | {msg}\n"
                    )
                    log_text += log_line
                    total_read += 1

            win32evtlog.CloseEventLog(hand)
            print(f"Successfully read {total_read} system events!")
            return log_text

        except Exception as e:
            print(f"Error: {e}")
            return None