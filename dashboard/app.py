from flask import Flask, render_template, request, redirect, url_for, send_file
from pathlib import Path
from datetime import datetime
import json
import sys


# --------------------------------------------------
# PROJECT PATH
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from main import analyze_email


# --------------------------------------------------
# FLASK
# --------------------------------------------------

app = Flask(__name__)

REPORTS_DIR = BASE_DIR / "reports"
SAMPLES_DIR = BASE_DIR / "samples"

REPORTS_DIR.mkdir(exist_ok=True)
SAMPLES_DIR.mkdir(exist_ok=True)


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def get_report_files():
    """
    Return all JSON analyst reports, newest first.
    """

    reports = []

    for file in REPORTS_DIR.glob("report_*.json"):

        try:

            with open(file, "r", encoding="utf-8") as f:
                data = json.load(f)

            # ------------------------------------------
            # Support the structured report format
            # ------------------------------------------

            report_data = data.get("data", {})

            # If an older report does not contain "data",
            # fall back to the original top-level structure.
            if not report_data:
                report_data = {
                    "email": data.get("email", {}),
                    "risk": data.get("risk", {}),
                    "urls": data.get("urls", []),
                }

            risk = report_data.get("risk", {})
            email = report_data.get("email", {})
            urls = report_data.get("urls", [])

            reports.append({

                # --------------------------------------
                # Basic file information
                # --------------------------------------

                "name": file.name,

                "size": file.stat().st_size,

                "modified": datetime.fromtimestamp(
                    file.stat().st_mtime
                ).strftime("%Y-%m-%d %H:%M"),

                # --------------------------------------
                # COMPLETE NESTED REPORT
                # --------------------------------------

                "data": {
                    "email": email,
                    "risk": risk,
                    "urls": urls,
                },

                # --------------------------------------
                # Convenience values
                # --------------------------------------

                "risk": risk,

                "email": email,

                "urls": urls,

                "risk_score": risk.get(
                    "risk_score",
                    0
                ),

                "severity": risk.get(
                    "severity",
                    "INFO"
                ),

                "verdict": risk.get(
                    "verdict",
                    "NO SIGNIFICANT PHISHING INDICATORS"
                ),

                "subject": email.get(
                    "subject",
                    ""
                ),

                "sender": email.get(
                    "from",
                    ""
                ),
            })

        except (json.JSONDecodeError, OSError):

            continue

    reports.sort(
        key=lambda x: x["modified"],
        reverse=True
    )

    return reports


# --------------------------------------------------
# DASHBOARD STATISTICS
# --------------------------------------------------

def get_dashboard_statistics(reports):
    """
    Calculate real dashboard statistics from saved reports.
    """

    email_count = len(reports)

    # ----------------------------------------------
    # Threat count
    # ----------------------------------------------

    threat_count = sum(
        1
        for report in reports
        if report["risk_score"] >= 40
    )

    # ----------------------------------------------
    # Malicious URL count
    # ----------------------------------------------

    malicious_urls = 0

    for report in reports:

        urls = report.get("urls", [])

        malicious_urls += sum(
            1
            for url in urls
            if url.get("risk_score", 0) >= 20
        )

    # ----------------------------------------------
    # Average risk
    # ----------------------------------------------

    if email_count:

        average_risk = round(
            sum(
                report["risk_score"]
                for report in reports
            )
            / email_count
        )

    else:

        average_risk = 0

    # ----------------------------------------------
    # Latest report
    # ----------------------------------------------

    latest = reports[0] if reports else None

    return {
        "email_count": email_count,
        "threat_count": threat_count,
        "malicious_urls": malicious_urls,
        "average_risk": average_risk,
        "latest": latest,
    }


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/")
def dashboard():

    reports = get_report_files()

    stats = get_dashboard_statistics(
        reports
    )

    return render_template(
        "dashboard.html",

        email_count=stats["email_count"],

        threat_count=stats["threat_count"],

        malicious_urls=stats["malicious_urls"],

        average_risk=stats["average_risk"],

        latest=stats["latest"],

        reports=reports[:10]
    )


# --------------------------------------------------
# REPORTS
# --------------------------------------------------

@app.route("/reports")
def reports():

    report_files = get_report_files()

    return render_template(
        "report.html",
        reports=report_files
    )


# --------------------------------------------------
# VIEW REPORT
# --------------------------------------------------

@app.route("/reports/<filename>")
def view_report(filename):

    safe_filename = Path(filename).name

    report_path = REPORTS_DIR / safe_filename

    if not report_path.exists():
        return "Report not found", 404

    if report_path.suffix.lower() != ".json":
        return "Invalid report", 400

    try:

        with open(
            report_path,
            "r",
            encoding="utf-8"
        ) as f:

            report = json.load(f)

    except (json.JSONDecodeError, OSError):

        return "Unable to read report", 500

    return render_template(
        "report_detail.html",

        report=report,

        filename=safe_filename
    )


# --------------------------------------------------
# DOWNLOAD REPORT
# --------------------------------------------------

@app.route("/reports/<filename>/download")
def download_report(filename):

    safe_filename = Path(filename).name

    report_path = REPORTS_DIR / safe_filename

    if not report_path.exists():
        return "Report not found", 404

    return send_file(
        report_path,

        as_attachment=True,

        download_name=safe_filename
    )


# --------------------------------------------------
# ANALYZE EMAIL
# --------------------------------------------------

@app.route("/analyze", methods=["POST"])
def analyze():

    uploaded_file = request.files.get(
        "email_file"
    )

    if not uploaded_file:

        return redirect(
            url_for("dashboard")
        )

    if uploaded_file.filename == "":

        return redirect(
            url_for("dashboard")
        )

    filename = Path(
        uploaded_file.filename
    ).name

    # ----------------------------------------------
    # Only allow .eml files
    # ----------------------------------------------

    if not filename.lower().endswith(".eml"):

        return redirect(
            url_for("dashboard")
        )

    # ----------------------------------------------
    # Save uploaded email
    # ----------------------------------------------

    destination = SAMPLES_DIR / filename

    uploaded_file.save(destination)

    try:

        # ------------------------------------------
        # RUN COMPLETE ANALYSIS
        # ------------------------------------------

        analysis = analyze_email(
            destination
        )

        # ------------------------------------------
        # Extract results
        # ------------------------------------------

        email_data = analysis["email"]

        risk_result = analysis["risk"]

        url_analyses = analysis["urls"]

        # ------------------------------------------
        # Create unique report ID
        # ------------------------------------------

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S_%f"
        )

        report_name = (
            f"report_{timestamp}"
        )

        json_path = (
            REPORTS_DIR
            / f"{report_name}.json"
        )

        txt_path = (
            REPORTS_DIR
            / f"{report_name}.txt"
        )

        # ------------------------------------------
        # JSON REPORT
        # ------------------------------------------

        report_data = {

            # --------------------------------------
            # Report metadata
            # --------------------------------------

            "report_id": report_name,

            "created_at": datetime.now().isoformat(),

            # --------------------------------------
            # STRUCTURED DATA
            #
            # This is what dashboard.html expects:
            #
            # report.data.email
            # report.data.risk
            # report.data.urls
            # --------------------------------------

            "data": {

                "email": email_data,

                "risk": risk_result,

                "urls": url_analyses,
            },

            # --------------------------------------
            # Keep these top-level fields too
            #
            # This preserves compatibility with
            # existing code/templates.
            # --------------------------------------

            "email": email_data,

            "risk": risk_result,

            "urls": url_analyses,

            # --------------------------------------
            # Summary
            # --------------------------------------

            "analysis_summary": {

                "phishing":
                    risk_result["risk_score"] >= 40,

                "risk_score":
                    risk_result["risk_score"],

                "severity":
                    risk_result["severity"],

                "verdict":
                    risk_result["verdict"],

                "url_count":
                    len(url_analyses),

                "indicator_count":
                    len(
                        risk_result.get(
                            "indicators",
                            []
                        )
                    ),
            }
        }

        # ------------------------------------------
        # Save JSON
        # ------------------------------------------

        with open(
            json_path,
            "w",
            encoding="utf-8"
        ) as f:

            json.dump(
                report_data,

                f,

                indent=4,

                ensure_ascii=False
            )

        # ------------------------------------------
        # TXT REPORT
        # ------------------------------------------

        with open(
            txt_path,
            "w",
            encoding="utf-8"
        ) as f:

            f.write(
                "=" * 70 + "\n"
            )

            f.write(
                "              PHISHGUARD SOC ANALYST REPORT\n"
            )

            f.write(
                "=" * 70 + "\n\n"
            )

            # --------------------------------------
            # Email information
            # --------------------------------------

            f.write(
                "EMAIL INFORMATION\n"
            )

            f.write(
                "-" * 70 + "\n"
            )

            f.write(
                f"From:       "
                f"{email_data.get('from', '')}\n"
            )

            f.write(
                f"To:         "
                f"{email_data.get('to', '')}\n"
            )

            f.write(
                f"Subject:    "
                f"{email_data.get('subject', '')}\n"
            )

            f.write(
                f"Date:       "
                f"{email_data.get('date', '')}\n"
            )

            f.write(
                f"Reply-To:   "
                f"{email_data.get('reply_to', '')}\n"
            )

            f.write("\n")

            # --------------------------------------
            # Risk assessment
            # --------------------------------------

            f.write(
                "RISK ASSESSMENT\n"
            )

            f.write(
                "-" * 70 + "\n"
            )

            f.write(
                f"Risk Score: "
                f"{risk_result['risk_score']}/100\n"
            )

            f.write(
                f"Severity:   "
                f"{risk_result['severity']}\n"
            )

            f.write(
                f"Verdict:    "
                f"{risk_result['verdict']}\n"
            )

            f.write("\n")

            # --------------------------------------
            # Suspicious indicators
            # --------------------------------------

            f.write(
                "SUSPICIOUS INDICATORS\n"
            )

            f.write(
                "-" * 70 + "\n"
            )

            indicators = risk_result.get(
                "indicators",
                []
            )

            if indicators:

                for indicator in indicators:

                    f.write(
                        f"- {indicator}\n"
                    )

            else:

                f.write(
                    "No significant suspicious "
                    "indicators detected.\n"
                )

            f.write("\n")

            # --------------------------------------
            # URL analysis
            # --------------------------------------

            f.write(
                "URL ANALYSIS\n"
            )

            f.write(
                "-" * 70 + "\n"
            )

            if url_analyses:

                for index, url in enumerate(
                    url_analyses,
                    start=1
                ):

                    f.write(
                        f"\nURL #{index}\n"
                    )

                    f.write(
                        f"URL:         "
                        f"{url['url']}\n"
                    )

                    f.write(
                        f"Domain:      "
                        f"{url['domain']}\n"
                    )

                    f.write(
                        f"Risk Score:  "
                        f"{url['risk_score']}/100\n"
                    )

                    for finding in url.get(
                        "findings",
                        []
                    ):

                        f.write(
                            f"Finding:     "
                            f"{finding}\n"
                        )

            else:

                f.write(
                    "No URLs detected.\n"
                )

            f.write("\n")

            # --------------------------------------
            # Recommended actions
            # --------------------------------------

            f.write(
                "RECOMMENDED ACTIONS\n"
            )

            f.write(
                "-" * 70 + "\n"
            )

            score = risk_result[
                "risk_score"
            ]

            if score >= 70:

                f.write(
                    "- Do not click any links.\n"
                )

                f.write(
                    "- Do not provide credentials.\n"
                )

                f.write(
                    "- Quarantine the email.\n"
                )

                f.write(
                    "- Report the email to the "
                    "security team.\n"
                )

                f.write(
                    "- Investigate the sender "
                    "and URLs.\n"
                )

            elif score >= 40:

                f.write(
                    "- Treat the email as suspicious.\n"
                )

                f.write(
                    "- Avoid links and attachments.\n"
                )

                f.write(
                    "- Verify the sender through "
                    "a trusted channel.\n"
                )

                f.write(
                    "- Consider escalation to "
                    "the security team.\n"
                )

            elif score >= 20:

                f.write(
                    "- Exercise caution.\n"
                )

                f.write(
                    "- Verify unexpected requests.\n"
                )

            else:

                f.write(
                    "- No immediate phishing "
                    "response required.\n"
                )

            f.write("\n")

            f.write(
                "=" * 70 + "\n"
            )

        # ------------------------------------------
        # REDIRECT TO ACTUAL REPORT
        # ------------------------------------------

        return redirect(
            url_for(
                "view_report",
                filename=json_path.name
            )
        )

    except Exception as error:

        print("\nANALYSIS ERROR:")

        print(error)

        return (
            f"""
            <h1>Analysis Error</h1>

            <p>{error}</p>

            <p>
                <a href="/">
                    Return to dashboard
                </a>
            </p>
            """,
            500
        )


# --------------------------------------------------
# RUN
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )