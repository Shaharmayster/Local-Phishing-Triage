import sys

from phishing_engine import read_email_text, scan_email_text


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 phishing_detector.py <email_file.txt>")
        sys.exit(1)

    email_file = sys.argv[1]
    text = read_email_text(email_file)
    result = scan_email_text(text, filename=email_file)

    print("===== PHISHING SCAN SUMMARY =====")
    print(f"Likely phishing: {result.verdict}")
    print(f"Risk score: {result.score}/100")
    print(f"Severity: {result.severity}")
    print()
    print(result.executive_summary)
    print()

    active_findings = [finding for finding in result.findings if not finding.suppressed]
    suppressed_findings = [finding for finding in result.findings if finding.suppressed]

    if active_findings:
        print("Active findings:")
        for finding in active_findings:
            print(f"- [{finding.weight}] {finding.title}: {finding.evidence}")
    else:
        print("No active phishing indicators found.")

    if suppressed_findings:
        print()
        print("Suppressed by policy:")
        for finding in suppressed_findings:
            print(f"- {finding.title}: {finding.evidence}")


if __name__ == "__main__":
    main()
