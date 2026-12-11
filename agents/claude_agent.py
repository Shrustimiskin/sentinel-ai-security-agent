# SENTINEL AI Agent - Smart threat classifier
# Tells you what is real vs normal, and fixes real threats

import os
from groq import Groq
from dotenv import load_dotenv

load_dotenv()

# These are known NORMAL Windows/Chrome/System activities
KNOWN_NORMAL_EVENTS = [
    "Credential Manager credentials were read",
    "chrome",
    "browser",
    "A member was added to a security-enabled local group",
    "local group membership was enumerated",
    "Special privileges assigned to new logon",
    "Microsoft-Windows",
    "Windows Security",
    "SYSTEM account",
    "SeAssignPrimaryTokenPrivilege",
    "SeLockMemoryPrivilege",
    "Task Scheduler",
    "Windows Update",
    "Antivirus",
    "defender",
]

class ClaudeAgent:
    def __init__(self):
        self.client = Groq(
            api_key=os.getenv("GROQ_API_KEY")
        )
        print("Groq AI connected successfully!")

    def is_likely_normal(self, log_text):
        # Quick check - is this mostly normal activity?
        normal_count = 0
        for pattern in KNOWN_NORMAL_EVENTS:
            if pattern.lower() in log_text.lower():
                normal_count += 1
        return normal_count

    def analyse_logs(self, log_text):
        print("\nSending logs to Groq AI for analysis...")

        # Check how many normal patterns exist
        normal_score = self.is_likely_normal(log_text)

        response = self.client.chat.completions.create(
            model="qwen/qwen3.8-27b",
            messages=[
                {
                    "role": "system",
                    "content": """You are a friendly cybersecurity analyst 
assistant for a personal laptop. Your job is to:
1. Tell the user if something is NORMAL (from Windows, Chrome, 
   system processes) or GENUINELY DANGEROUS
2. Use simple language - not technical jargon
3. Be reassuring for normal events
4. Be clear and urgent for real threats
5. Suggest automatic fixes when possible

Known NORMAL activities you should recognise:
- Credential Manager reads = Chrome/apps reading saved passwords (NORMAL)
- Special privileges to SYSTEM = Windows doing its job (NORMAL)  
- Group membership enumeration = Windows checking users (NORMAL)
- Windows Security Auditing = normal system logging (NORMAL)
- Task Scheduler events = normal background tasks (NORMAL)
- Windows Update events = normal updates (NORMAL)

GENUINELY DANGEROUS activities:
- Unknown programs reading credentials
- Login attempts from unknown IPs
- Files being deleted or encrypted in bulk
- Unknown processes getting admin rights
- Connections to suspicious external IPs
- New admin accounts being created
- Antivirus being disabled"""
                },
                {
                    "role": "user",
                    "content": f"""Analyse these Windows security logs 
from my personal laptop.

For EACH finding tell me:
1. 🟢 NORMAL or 🔴 DANGEROUS
2. What caused it in simple words
   (example: "This is Chrome reading your saved passwords")
3. Should I worry? YES or NO
4. If dangerous: what exact action to take to fix it

Be friendly and clear. If everything is normal, 
reassure me. If something is dangerous, be specific
about what to do.

Here are the logs:
{log_text}"""
                }
            ]
        )

        return response.choices[0].message.content

    def resolve_threat(self, threat_type):
        # This tells the user exactly how to fix a real threat
        resolutions = {
            "unknown_login": [
                "1. Press Windows + R, type 'netplwiz', press Enter",
                "2. Check all user accounts listed",
                "3. Remove any account you don't recognise",
                "4. Change your Windows password immediately"
            ],
            "suspicious_process": [
                "1. Press Ctrl + Shift + Esc to open Task Manager",
                "2. Click 'Details' tab",
                "3. Find the suspicious process",
                "4. Right click → End Task",
                "5. Run Windows Defender full scan"
            ],
            "credential_theft": [
                "1. Open Windows Security",
                "2. Run Full Scan immediately",
                "3. Change all important passwords",
                "4. Enable two factor authentication"
            ],
            "ransomware": [
                "1. IMMEDIATELY disconnect from internet",
                "2. Unplug network cable or turn off WiFi",
                "3. Do NOT turn off computer",
                "4. Call cybersecurity help immediately"
            ]
        }
        return resolutions.get(threat_type, ["No automatic fix available"])