# EGATS - Explicit Goal and Task Scoring
# Gap 3 Fix - Prevents agent from getting stuck
# Scores task difficulty and adjusts agent behaviour

class EGATS:
    def __init__(self):
        self.difficulty_log = []
        self.current_score = 0

    def score_logs(self, raw_logs):
        """
        Scores how complex/difficult the logs are
        Returns a score from 0 to 100
        0-30  = Simple (agent handles normally)
        31-60 = Medium (agent simplifies approach)
        61-100 = Complex (agent breaks into steps)
        """
        print("\n--- EGATS DIFFICULTY SCORER ---")

        score = 0
        reasons = []

        # Factor 1: Volume of logs
        line_count = len(raw_logs.split("\n"))
        if line_count > 100:
            score += 30
            reasons.append(
                f"High volume: {line_count} log lines"
            )
        elif line_count > 50:
            score += 15
            reasons.append(
                f"Medium volume: {line_count} log lines"
            )
        else:
            score += 5
            reasons.append(
                f"Low volume: {line_count} log lines"
            )

        # Factor 2: Number of unique event types
        event_ids = []
        for line in raw_logs.split("\n"):
            if "eventid:" in line.lower():
                # Extract event ID
                parts = line.lower().split("eventid:")
                if len(parts) > 1:
                    eid = parts[1].split()[0].strip()
                    if eid not in event_ids:
                        event_ids.append(eid)

        unique_events = len(event_ids)
        if unique_events > 10:
            score += 25
            reasons.append(
                f"Many event types: {unique_events} unique"
            )
        elif unique_events > 5:
            score += 15
            reasons.append(
                f"Some event types: {unique_events} unique"
            )
        else:
            score += 5
            reasons.append(
                f"Few event types: {unique_events} unique"
            )

        # Factor 3: Multiple threat indicators present
        threat_keywords = [
            "failed", "error", "denied", "blocked",
            "attack", "suspicious", "warning",
            "critical", "malicious", "unauthorized"
        ]
        logs_lower = raw_logs.lower()
        found_threats = []
        for keyword in threat_keywords:
            if keyword in logs_lower:
                found_threats.append(keyword)

        threat_count = len(found_threats)
        if threat_count > 5:
            score += 25
            reasons.append(
                f"Many threat indicators: {found_threats}"
            )
        elif threat_count > 2:
            score += 15
            reasons.append(
                f"Some threat indicators: {found_threats}"
            )
        else:
            score += 5
            reasons.append(
                f"Few threat indicators: {found_threats}"
            )

        # Factor 4: Multiple user accounts involved
        users = []
        for line in raw_logs.split("\n"):
            line_lower = line.lower()
            if "account name:" in line_lower:
                parts = line_lower.split("account name:")
                if len(parts) > 1:
                    user = parts[1].strip().split()[0]
                    if user not in users:
                        users.append(user)

        user_count = len(users)
        if user_count > 5:
            score += 20
            reasons.append(
                f"Many users involved: {user_count}"
            )
        elif user_count > 2:
            score += 10
            reasons.append(
                f"Some users involved: {user_count}"
            )

        # Cap score at 100
        score = min(score, 100)
        self.current_score = score

        # Log this assessment
        import datetime
        self.difficulty_log.append({
            "timestamp": datetime.datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "score": score,
            "reasons": reasons
        })

        # Print assessment
        print(f"Difficulty Score: {score}/100")
        for reason in reasons:
            print(f"  → {reason}")

        return score, reasons

    def get_strategy(self, score):
        """
        Based on difficulty score,
        tells the agent what strategy to use
        """
        if score <= 30:
            strategy = {
                "level": "SIMPLE",
                "approach": "normal",
                "instruction": (
                    "Analyse all logs together "
                    "in one pass. Normal approach."
                ),
                "max_logs": 50,
                "chunks": 1
            }
            print("\n✅ Strategy: SIMPLE")
            print("   Analyse all at once — easy task")

        elif score <= 60:
            strategy = {
                "level": "MEDIUM",
                "approach": "focused",
                "instruction": (
                    "Focus only on suspicious events. "
                    "Ignore routine system events. "
                    "Group similar events together."
                ),
                "max_logs": 30,
                "chunks": 2
            }
            print("\n⚡ Strategy: MEDIUM")
            print("   Focus on suspicious events only")

        else:
            strategy = {
                "level": "COMPLEX",
                "approach": "step_by_step",
                "instruction": (
                    "This is complex. Break into steps: "
                    "Step 1: Find failed logins only. "
                    "Step 2: Find file access events. "
                    "Step 3: Find network events. "
                    "Analyse each group separately."
                ),
                "max_logs": 20,
                "chunks": 3
            }
            print("\n🔴 Strategy: COMPLEX")
            print("   Breaking into smaller steps")
            print("   Preventing agent from getting stuck")

        return strategy

    def apply_strategy(self, raw_logs, strategy):
        """
        Applies the strategy to the logs
        Filters and prepares logs based on difficulty
        """
        lines = raw_logs.split("\n")
        max_logs = strategy["max_logs"]

        if strategy["approach"] == "normal":
            # Return all logs as is
            return raw_logs

        elif strategy["approach"] == "focused":
            # Keep only suspicious events
            suspicious_keywords = [
                "failed", "error", "denied",
                "warning", "blocked", "attack"
            ]
            filtered = []
            for line in lines:
                line_lower = line.lower()
                for keyword in suspicious_keywords:
                    if keyword in line_lower:
                        filtered.append(line)
                        break

            # If nothing suspicious found keep all
            if not filtered:
                filtered = lines

            result = "\n".join(filtered[:max_logs])
            print(f"\n   Focused: kept "
                  f"{len(filtered[:max_logs])} "
                  f"relevant lines")
            return result

        elif strategy["approach"] == "step_by_step":
            # Break into chunks
            chunk_size = max_logs
            chunk = lines[:chunk_size]
            result = "\n".join(chunk)
            print(f"\n   Step-by-step: analysing "
                  f"first {chunk_size} lines")
            return result

    def show_summary(self):
        """Shows all difficulty assessments"""
        print("\n--- EGATS SUMMARY ---")
        if not self.difficulty_log:
            print("No assessments yet.")
            return

        total = len(self.difficulty_log)
        avg_score = sum(
            d["score"] for d in self.difficulty_log
        ) / total

        print(f"Total assessments: {total}")
        print(f"Average difficulty: {avg_score:.1f}/100")

        for entry in self.difficulty_log:
            print(f"\n📊 {entry['timestamp']}")
            print(f"   Score: {entry['score']}/100")