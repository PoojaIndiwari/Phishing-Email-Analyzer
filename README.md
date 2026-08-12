# 🛡️ Phishing Email Analyzer  [ PHISHGUARD ]

**Phishing Email Analyzer** is a cybersecurity project built with **Python and Flask** to help identify whether an email may be a phishing attempt.

The tool allows a user to upload an `.eml` email file and automatically checks it for suspicious signs such as unusual sender information, misleading links, IP-based URLs, shortened URLs, urgent messages and requests for account or credential information.

After analyzing the email, the system provides a **risk score, severity level, and clear explanation of the suspicious indicators found**. A simple Flask web dashboard is included to make the analysis and results easy to review.

This project was developed to demonstrate a practical **SOC style email investigation and phishing detection workflow**.

## What Does It Check?

The analyzer looks for common signs that may indicate a phishing email, including:

* 📧 Suspicious email headers and sender information
* 🔄 Differences between the Sender and Reply-To addresses
* 🔗 Suspicious or misleading links
* 🌐 Links that use IP addresses instead of domain names
* 🔀 URL shortening services
* 🔑 Login, password, credential, and account-verification requests
* ⚠️ Urgent or threatening language
* 🕵️ Other suspicious patterns in the email content

The findings are combined to produce a **risk score from 0–100**, along with a severity level and overall verdict.

For example:

```text
Risk Score: 100/100
Severity:   CRITICAL
Verdict:    LIKELY PHISHING
```

## How It Works

```text
Upload .EML File
       ↓
Read Email Information
       ↓
Check Sender & Headers
       ↓
Find & Analyze Links
       ↓
Check Suspicious Content
       ↓
Calculate Risk
       ↓
Generate Report
       ↓
View Results in Dashboard
```

## 🖥️ Web Dashboard

The project includes a **dashboard** where users can upload an email and view the analysis results.

The dashboard displays:

* Email information
* Detected URLs
* Suspicious indicators
* Risk score
* Severity
* Final verdict
* Analyst findings

## Example

If an email contains an urgent account-verification message with a shortened link and a suspicious IP-based URL, the analyzer may identify several warning signs:

```text
Sender and Reply-To addresses do not match
IP-based URL detected
URL shortener detected
Account verification language detected
Urgency detected
```
* ⭕ **Spam Identification** 📬— The analyzer can identify emails that show spam characteristics and classify them as **SPAM** when appropriate insted of just saying not a phishing mail only.

The system combines these indicators to determine the overall risk of the email.

## 🛠️ Technologies used 

* **Python**
* **Flask**
* **HTML / CSS**
* **JavaScript**
* **Jinja2**
* **Email Parsing**
* **URL Analysis**
* **Heuristic-Based Detection**

## 📁 Project Structure

```text
phishing-email-analyzer/
│
├── analyzer/
│   ├── analyst_report.py
│   ├── email_parser.py
│   ├── risk_analyzer.py
│   └── url_analyzer.py
│
├── dashboard/
│   ├── app.py
│   ├── static/
│   └── templates/
│
├── reports/
├── samples/
├── main.py
├── README.md
└── .gitignore
```

## ⭐ Why I Built This

As my first cybersecurity related project, and I wanted to start with something practical and closely connected to real world security problems.
Phishing is something we hear about quite often in everyday life, whether it's fake emails, suspicious links, account verification messages or messages trying to trick people into giving away their information. This made me interested in understanding how phishing emails can be identified and investigated.

Through this project, I wanted to get experience with email analysis, phishing detection, Python and SOC style security investigations, while building something that reflects a real cybersecurity use case.
I have learned about - 
* Email investigation
* Phishing detection
* Security-focused Python development
* URL analysis
* Risk assessment
* SOC style security workflows
* Building a security analysis dashboard

## ⚠️ Disclaimer

This project is created for **educational and defensive cybersecurity purposes** as part of my cybersecurity practice.


The detection is based on predefined indicators and heuristic rules, so the results should be treated as an initial assessment rather than a definitive determination that an email is malicious.
(The analyzer uses basic rules and indicators to identify potentially suspicious emails, so the results are not guaranteed to be accurate in every situation)
Only analyze emails that you are authorized to investigate.

## 👤 Author

**Pooja Gangodawila**

Cybersecurity Undergraduate
