# SENTINEL Agent - Main Entry Point

import sys
from monitor import run_single_scan, run_continuous_monitor

print("=" * 50)
print("   SENTINEL AI SECURITY AGENT")
print("=" * 50)
print("\nWhat do you want to do?")
print("1 - Run ONE scan now")
print("2 - Start CONTINUOUS monitoring (every 5 min)")
print()

choice = input("Enter 1 or 2: ").strip()

if choice == "1":
    run_single_scan()

elif choice == "2":
    run_continuous_monitor(interval_minutes=5)

else:
    print("Invalid choice. Running single scan...")
    run_single_scan()