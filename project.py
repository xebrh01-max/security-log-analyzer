from collections import Counter


def analyze_logs(file_path="logs.txt"):
    total_attempts = 0
    successful_attempts = 0
    failed_attempts = 0

    ip_counts = Counter()
    failed_user_counts = Counter()
    unique_ips = set()

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue

            parts = [part.strip() for part in line.split(",")]
            if len(parts) != 4:
                continue

            _date, username, ip_address, status = parts
            total_attempts += 1
            ip_counts[ip_address] += 1
            unique_ips.add(ip_address)

            if status == "SUCCESS":
                successful_attempts += 1
            elif status == "FAIL":
                failed_attempts += 1
                failed_user_counts[username] += 1

    most_repeated_ip = ip_counts.most_common(1)[0][0] if ip_counts else "None"
    suspicious_users = [
        user for user, count in failed_user_counts.items() if count >= 3
    ]
    suspicious_users_display = (
        ", ".join(suspicious_users) if suspicious_users else "None"
    )

    print(f"Total Attempts: {total_attempts}")
    print(f"Successful Attempts: {successful_attempts}")
    print(f"Failed Attempts: {failed_attempts}")
    print(f"Most Repeated IP: {most_repeated_ip}")
    print(f"Suspicious Users: {suspicious_users_display}")
    print(f"Unique IP Addresses: {len(unique_ips)}")


if __name__ == "__main__":
    analyze_logs()