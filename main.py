from analyzer.email_parser import (
    parse_email,
    check_reply_to_mismatch,
    extract_urls,
)

from analyzer.url_analyzer import analyze_url
from analyzer.risk_analyzer import calculate_email_risk
from analyzer.analyst_report import generate_analyst_report


def analyze_email(email_file):
    """
    Run the complete phishing email analysis pipeline.

    Returns:
        dict containing email data, URL analysis,
        and risk assessment.
    """

    # --------------------------------
    # Email Parsing
    # --------------------------------

    result = parse_email(email_file)

    # --------------------------------
    # URL Analysis
    # --------------------------------

    urls = extract_urls(result["body"])

    url_analyses = []

    for url in urls:

        analysis = analyze_url(url)

        url_analyses.append(analysis)

    # --------------------------------
    # Overall Risk Analysis
    # --------------------------------

    risk_result = calculate_email_risk(
        result,
        url_analyses
    )

    # --------------------------------
    # Analyst Report
    # --------------------------------

    generate_analyst_report(
        result,
        risk_result,
        url_analyses
    )

    return {
        "email": result,
        "urls": url_analyses,
        "risk": risk_result,
    }


def main():

    email_file = "samples/test_email.eml"

    analysis = analyze_email(email_file)

    result = analysis["email"]
    risk_result = analysis["risk"]
    url_analyses = analysis["urls"]

    print("===================================")
    print("       PHISHING EMAIL ANALYZER")
    print("===================================")

    print(f"From:      {result['from']}")
    print(f"To:        {result['to']}")
    print(f"Subject:   {result['subject']}")
    print(f"Date:      {result['date']}")
    print(f"Reply-To:  {result['reply_to']}")

    # --------------------------------
    # Security Analysis
    # --------------------------------

    print("\n--- Security Analysis ---")

    if check_reply_to_mismatch(result):

        print(
            "[!] WARNING: Sender and Reply-To "
            "addresses do not match."
        )

    else:

        print(
            "[+] Sender and Reply-To addresses match."
        )

    # --------------------------------
    # URL Analysis
    # --------------------------------

    print("\n--- URLs Detected ---")

    if url_analyses:

        for analysis in url_analyses:

            print(f"\n[!] URL: {analysis['url']}")
            print(f"Domain: {analysis['domain']}")
            print(
                f"Risk Score: "
                f"{analysis['risk_score']}/100"
            )

            if analysis["findings"]:

                print("Findings:")

                for finding in analysis["findings"]:
                    print(f"- {finding}")

            else:

                print(
                    "[+] No suspicious characteristics detected."
                )

    else:

        print("[+] No URLs detected.")

    # --------------------------------
    # Overall Risk
    # --------------------------------

    print("\n===================================")
    print("       OVERALL RISK ASSESSMENT")
    print("===================================")

    print(
        f"Risk Score: "
        f"{risk_result['risk_score']}/100"
    )

    print(
        f"Severity:   "
        f"{risk_result['severity']}"
    )

    print(
        f"Verdict:    "
        f"{risk_result['verdict']}"
    )

    # --------------------------------
    # Suspicious Indicators
    # --------------------------------

    print("\n--- Suspicious Indicators ---")

    if risk_result["indicators"]:

        for indicator in risk_result["indicators"]:
            print(f"[!] {indicator}")

    else:

        print(
            "[+] No significant suspicious indicators detected."
        )


if __name__ == "__main__":
    main()