def generate_analyst_report(email_data, risk_result, url_analyses):
    """
    Generate a professional SOC analyst report.

    Returns:
        str: Complete analyst report as text.
    """

    lines = []

    lines.append("")
    lines.append("=" * 70)
    lines.append("                    SOC ANALYST REPORT")
    lines.append("=" * 70)

    # --------------------------------
    # Email Information
    # --------------------------------

    lines.append("")
    lines.append("EMAIL INFORMATION")
    lines.append("-" * 70)

    lines.append(f"From:       {email_data.get('from', '')}")
    lines.append(f"To:         {email_data.get('to', '')}")
    lines.append(f"Subject:    {email_data.get('subject', '')}")
    lines.append(f"Date:       {email_data.get('date', '')}")
    lines.append(f"Reply-To:   {email_data.get('reply_to', '')}")

    # --------------------------------
    # Risk Assessment
    # --------------------------------

    lines.append("")
    lines.append("RISK ASSESSMENT")
    lines.append("-" * 70)

    lines.append(
        f"Risk Score: {risk_result['risk_score']}/100"
    )

    lines.append(
        f"Severity:   {risk_result['severity']}"
    )

    lines.append(
        f"Verdict:    {risk_result['verdict']}"
    )

    # --------------------------------
    # Suspicious Indicators
    # --------------------------------

    lines.append("")
    lines.append("SUSPICIOUS INDICATORS")
    lines.append("-" * 70)

    if risk_result["indicators"]:

        for indicator in risk_result["indicators"]:
            lines.append(f"[!] {indicator}")

    else:

        lines.append(
            "[+] No significant suspicious indicators detected."
        )

    # --------------------------------
    # URL Findings
    # --------------------------------

    lines.append("")
    lines.append("URL ANALYSIS")
    lines.append("-" * 70)

    if url_analyses:

        for index, analysis in enumerate(
            url_analyses,
            start=1
        ):

            lines.append("")
            lines.append(f"URL #{index}")
            lines.append(
                f"URL:         {analysis['url']}"
            )
            lines.append(
                f"Domain:      {analysis['domain']}"
            )
            lines.append(
                f"Risk Score:  {analysis['risk_score']}/100"
            )

            if analysis["findings"]:

                for finding in analysis["findings"]:
                    lines.append(
                        f"  - {finding}"
                    )

            else:

                lines.append(
                    "  [+] No suspicious characteristics detected."
                )

    else:

        lines.append("[+] No URLs detected.")

    # --------------------------------
    # Recommended Actions
    # --------------------------------

    lines.append("")
    lines.append("RECOMMENDED ACTIONS")
    lines.append("-" * 70)

    if risk_result["risk_score"] >= 70:

        lines.append(
            "[!] Do not click any links in the email."
        )
        lines.append(
            "[!] Do not provide credentials or sensitive information."
        )
        lines.append(
            "[!] Quarantine the email."
        )
        lines.append(
            "[!] Report the email to the security team."
        )
        lines.append(
            "[!] Investigate the sender and URLs further."
        )

    elif risk_result["risk_score"] >= 40:

        lines.append(
            "[!] Treat the email as suspicious."
        )
        lines.append(
            "[!] Avoid clicking links or opening attachments."
        )
        lines.append(
            "[!] Verify the sender through a trusted channel."
        )
        lines.append(
            "[!] Consider escalating to the security team."
        )

    elif risk_result["risk_score"] >= 20:

        lines.append(
            "[!] Exercise caution with this email."
        )
        lines.append(
            "[!] Verify unexpected requests before responding."
        )

    else:

        lines.append(
            "[+] No immediate phishing response required."
        )
        lines.append(
            "[+] Continue normal email security procedures."
        )

    # --------------------------------
    # Final Conclusion
    # --------------------------------

    lines.append("")
    lines.append("ANALYST CONCLUSION")
    lines.append("-" * 70)

    if risk_result["risk_score"] >= 70:

        lines.append(
            "This email contains multiple indicators associated "
            "with phishing activity and should be treated as a "
            "high-priority security incident."
        )

    elif risk_result["risk_score"] >= 40:

        lines.append(
            "This email contains suspicious characteristics and "
            "requires further investigation before being trusted."
        )

    else:

        lines.append(
            "The analysis did not identify significant phishing "
            "indicators in this email."
        )

    lines.append("")
    lines.append("=" * 70)
    lines.append("                 END OF SOC ANALYST REPORT")
    lines.append("=" * 70)

    return "\n".join(lines)