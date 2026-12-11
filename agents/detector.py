# This is your security detector agent
# It reads logs and finds suspicious activity

class DetectorAgent:
    def __init__(self, state_store):
        self.state = state_store
        self.log_lines = []

    def read_logs(self, filepath):
        print("Reading log file...")
        with open(filepath, "r") as file:
            self.log_lines = file.readlines()
        print(f"Total lines read: {len(self.log_lines)}")

    def analyse_logs(self):
        print("\nAnalysing logs...\n")

        failed_count = 0
        sensitive_files = ["passwords.txt", "salaries.xlsx", 
                          "server_config.txt"]
        sensitive_access = []

        for line in self.log_lines:

            # Check for brute force attack
            if "FAILED" in line:
                failed_count += 1
                self.state.add_evidence(line.strip(), "sample_log.txt")

            # Check for sensitive file access
            for filename in sensitive_files:
                if filename in line:
                    sensitive_access.append(line.strip())
                    self.state.add_evidence(line.strip(), "sample_log.txt")

        # Decision: is it a brute force attack?
        if failed_count >= 3:
            self.state.set_threat("Brute Force Attack")
            self.state.confidence_score = 90
            self.state.add_alert(
                f"Brute force detected! {failed_count} failed logins found."
            )

        # Decision: is it an insider threat?
        if len(sensitive_access) >= 2:
            self.state.set_threat("Insider Threat")
            self.state.confidence_score = 75
            self.state.add_alert(
                f"Insider threat detected! "
                f"{len(sensitive_access)} sensitive files accessed."
            )