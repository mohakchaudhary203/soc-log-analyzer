import re
from collections import Counter
import os

FAILED_ATTEMPT_THRESHOLD = 3

def analyze_log(file_path):
    if not os.path.exists(file_path):
        print("❌ File not found.")
        return

    pattern = re.compile(r'Failed .* from (\d+\.\d+\.\d+\.\d+)')
    failed_ips = []
    timestamps = []

    with open(file_path, 'r', errors='ignore') as file:
        for line in file:
            match = pattern.search(line)
            if match:
                ip = match.group(1)
                failed_ips.append(ip)

                # Extract timestamp
                timestamp = " ".join(line.split()[:3])
                timestamps.append((ip, timestamp))

    if not failed_ips:
        print("✅ No failed login attempts found.")
        return

    ip_counts = Counter(failed_ips)

    # 🔥 NEW: Summary Stats
    print(f"\n📊 Total Failed Attempts: {len(failed_ips)}")
    print(f"🌐 Unique IPs: {len(ip_counts)}")

    print("\n🔍 Top 5 Failed IPs:")
    for ip, count in ip_counts.most_common(5):
        print(f"{ip} → {count} attempts")

    print("\n🚨 Suspicious IPs:")

    suspicious_ips = {
        ip: count for ip, count in ip_counts.items()
        if count >= FAILED_ATTEMPT_THRESHOLD
    }

    if suspicious_ips:
        for ip, count in suspicious_ips.items():
            # 🔥 NEW: Severity Logic
            if count >= 5:
                severity = "HIGH"
            else:
                severity = "MEDIUM"

            print(f"{ip} → {count} attempts | Severity: {severity}")

        # 🔥 NEW: Save to file
        with open("suspicious_ips.txt", "w") as f:
            for ip, count in suspicious_ips.items():
                f.write(f"{ip} → {count}\n")

        print("\n📁 Saved suspicious IPs to suspicious_ips.txt")

    else:
        print("No suspicious activity detected.")

    print("\n🕒 Sample Timestamps:")
    for ip, ts in timestamps[:5]:
        print(f"{ip} at {ts}")


if __name__ == "__main__":
    log_path = input("Enter log file path: ").strip()
    analyze_log(log_path)