import os
from collections import defaultdict
from datetime import datetime

class SecurityLogAnalyzer:
    def __init__(self):
        self.failed_attempts = defaultdict(int)
        self.successful_attempts = defaultdict(int)
        self.suspicious_ips = []

    def analyze_log(self, filename):
        try:
            with open(filename, "r") as file:
                for line in file:
                    line = line.strip()

                    if "FAILED LOGIN FROM" in line:
                        ip = line.split()[-1]
                        self.failed_attempts[ip] += 1

                    elif "SUCCESS LOGIN FROM" in line:
                        ip = line.split()[-1]
                        self.successful_attempts[ip] += 1

            self.detect_suspicious_activity()

        except FileNotFoundError:
            print("Log file not found.")
            return False

        return True

    def detect_suspicious_activity(self):
        for ip, count in self.failed_attempts.items():
            if count >= 3:
                self.suspicious_ips.append(ip)

    def generate_report(self):
        print("\n" + "=" * 50)
        print("      CYBER SECURITY LOG ANALYSIS REPORT")
        print("=" * 50)

        print(f"\nReport Generated: {datetime.now()}")

        total_failed = sum(self.failed_attempts.values())
        total_success = sum(self.successful_attempts.values())

        print(f"\nTotal Failed Logins   : {total_failed}")
        print(f"Total Successful Logins: {total_success}")

        print("\nFAILED LOGIN DETAILS")
        print("-" * 30)

        if self.failed_attempts:
            for ip, count in self.failed_attempts.items():
                print(f"{ip} --> {count} failed attempts")
        else:
            print("No failed login attempts found.")

        print("\nSUSPICIOUS IP ADDRESSES")
        print("-" * 30)

        if self.suspicious_ips:
            for ip in self.suspicious_ips:
                print(f"⚠ ALERT: {ip} may be performing a brute-force attack")
        else:
            print("No suspicious activity detected.")

        print("\nSUCCESSFUL LOGIN DETAILS")
        print("-" * 30)

        if self.successful_attempts:
            for ip, count in self.successful_attempts.items():
                print(f"{ip} --> {count} successful logins")
        else:
            print("No successful logins found.")

        print("\nAnalysis Completed.")
        print("=" * 50)

    def save_report(self, filename="security_report.txt"):
        with open(filename, "w") as report:
            report.write("CYBER SECURITY LOG ANALYSIS REPORT\n")
            report.write("=" * 50 + "\n\n")

            report.write(f"Generated: {datetime.now()}\n\n")

            report.write("FAILED LOGIN ATTEMPTS\n")
            report.write("-" * 30 + "\n")

            for ip, count in self.failed_attempts.items():
                report.write(f"{ip} --> {count}\n")

            report.write("\nSUSPICIOUS IPS\n")
            report.write("-" * 30 + "\n")

            for ip in self.suspicious_ips:
                report.write(f"{ip}\n")

        print(f"\nReport saved as '{filename}'")


def create_sample_log():
    sample_data = """FAILED LOGIN FROM 192.168.1.10
FAILED LOGIN FROM 192.168.1.10
FAILED LOGIN FROM 192.168.1.10
FAILED LOGIN FROM 10.0.0.5
SUCCESS LOGIN FROM 172.16.0.2
SUCCESS LOGIN FROM 172.16.0.2
FAILED LOGIN FROM 10.0.0.5
FAILED LOGIN FROM 203.45.67.89
FAILED LOGIN FROM 203.45.67.89
FAILED LOGIN FROM 203.45.67.89
FAILED LOGIN FROM 203.45.67.89
"""

    with open("server_log.txt", "w") as file:
        file.write(sample_data)

    print("Sample log file created: server_log.txt")


def main():
    print("=" * 50)
    print("CYBER SECURITY LOG ANALYZER")
    print("=" * 50)

    if not os.path.exists("server_log.txt"):
        create_sample_log()

    analyzer = SecurityLogAnalyzer()

    if analyzer.analyze_log("server_log.txt"):
        analyzer.generate_report()
        analyzer.save_report()


if __name__ == "__main__":
    main()