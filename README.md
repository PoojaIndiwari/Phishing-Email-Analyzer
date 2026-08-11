\# 🛡️ Phishing Email Analyzer



A \*\*Python + Flask cybersecurity project\*\* designed to help SOC analysts quickly investigate suspicious `.eml` emails and identify common phishing indicators.



\## 🔍 What It Does



The analyzer examines:



\* 📧 Email headers and metadata

\* 🔄 Sender / Reply-To mismatches

\* 🔗 URLs found inside emails

\* 🌐 IP-based URLs

\* 🔀 URL shorteners

\* 🔑 Credential and account-verification language

\* ⚠️ Urgency and suspicious wording

\* 📊 Overall phishing risk



It then produces a \*\*0–100 risk score\*\*, severity level, verdict, and analyst findings.



\## 🚨 Example Result



```text

Risk Score: 100/100

Severity:   CRITICAL

Verdict:    LIKELY PHISHING

```



Example indicators:



```text

\[!] Sender and Reply-To addresses do not match

\[!] URL uses an IP address instead of a domain name

\[!] URL uses a known URL shortening service

\[!] Credential-related language combined with a suspicious URL

\[!] Urgency combined with account verification language

```



\## 🖥️ Dashboard



The project includes a \*\*Flask web dashboard\*\* for uploading and reviewing email analysis results.



```text

.EML File

&#x20;  ↓

📧 Email Parser

&#x20;  ↓

🔗 URL Analyzer

&#x20;  ↓

🕵️ Risk Analyzer

&#x20;  ↓

📊 Analyst Report

&#x20;  ↓

🖥️ Flask Dashboard

```



\## 🛠️ Tech Stack



\* 🐍 Python

\* 🌐 Flask

\* 🎨 HTML / CSS

\* ⚡ JavaScript

\* 📩 Email parsing

\* 🔗 URL analysis

\* 📊 Heuristic risk scoring



\## 📁 Project Structure



```text

phishing-email-analyzer/

│

├── analyzer/

│   ├── analyst\_report.py

│   ├── email\_parser.py

│   ├── risk\_analyzer.py

│   └── url\_analyzer.py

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



\## 🧪 Testing



Tested with:



🟢 \*\*Legitimate emails\*\* — low risk

🟡 \*\*Spam / marketing emails\*\* — evaluated separately from phishing

🔴 \*\*Phishing emails\*\* — suspicious indicators and high-risk classifications



\## 🎯 SOC Analyst Use Case



This project demonstrates a practical email-triage workflow:



\*\*Collect → Analyze → Detect → Score → Report\*\*



It is designed as an \*\*educational SOC analyst portfolio project\*\* and is not intended to replace enterprise email-security platforms.



\## 🚀 Future Improvements



\* 🦠 Attachment analysis

\* 🌐 Threat-intelligence integration

\* 🔎 Domain reputation checks

\* 🛡️ SPF / DKIM / DMARC analysis

\* 🤖 Machine-learning classification

\* 📄 PDF report generation

\* 📡 SIEM integration



\## 👤 Author



\*\*Pooja gangodawila\*\*



\*Cybersecurity / SOC Analyst Portfolio Project\*



\# Phishing Email Analyzer



A Python-based cybersecurity analysis tool that analyzes `.eml` email files and identifies indicators commonly associated with phishing and suspicious email activity.



The project is designed as a practical \*\*SOC analyst-style email investigation tool\*\*, combining email parsing, URL analysis, security indicators, risk scoring, and an analyst-focused Flask dashboard.



\---



\## Project Overview



Phishing emails are one of the most common initial access techniques used by attackers.



This project provides an automated workflow for investigating suspicious emails by examining:



\* Sender information

\* Reply-To mismatches

\* Email content

\* Suspicious URLs

\* IP-based URLs

\* URL shorteners

\* Credential-related language

\* Urgency and pressure language

\* User-action requests

\* Other suspicious characteristics



The analyzer combines these findings into an overall risk score and severity classification.



\---



\## Features



\### Email Analysis



The analyzer extracts important email metadata including:



\* From

\* To

\* Subject

\* Date

\* Reply-To

\* Email body



\### Header Analysis



The project checks for suspicious sender behavior, including:



\* Sender / Reply-To mismatch

\* Suspicious sender characteristics

\* Authentication-related information when available



\### URL Analysis



Detected URLs are analyzed for suspicious characteristics such as:



\* IP addresses used instead of domain names

\* URL shortening services

\* Suspicious keywords

\* Credential-related paths

\* Login or verification-related URLs



\### Risk Scoring



The analyzer calculates an overall risk score from:



```text

0 - 100

```



Severity levels include:



|  Score | Severity |

| -----: | -------- |

|    0–9 | INFO     |

|  10–29 | LOW      |

|  30–49 | MEDIUM   |

|  50–69 | HIGH     |

| 70–100 | CRITICAL |



The system also generates an analyst-oriented verdict such as:



\* NO SIGNIFICANT PHISHING INDICATORS

\* POTENTIALLY SUSPICIOUS

\* SUSPICIOUS - REQUIRES INVESTIGATION

\* LIKELY PHISHING



\---



\## Architecture



```text

&#x20;                   ┌─────────────────────┐

&#x20;                   │      .EML File      │

&#x20;                   └──────────┬──────────┘

&#x20;                              │

&#x20;                              ▼

&#x20;                   ┌─────────────────────┐

&#x20;                   │    Email Parser     │

&#x20;                   │                     │

&#x20;                   │ Headers + Body      │

&#x20;                   └──────────┬──────────┘

&#x20;                              │

&#x20;               ┌──────────────┴──────────────┐

&#x20;               │                             │

&#x20;               ▼                             ▼

&#x20;      ┌─────────────────┐          ┌─────────────────┐

&#x20;      │  Header Checks  │          │  URL Analyzer   │

&#x20;      │                 │          │                 │

&#x20;      │ Reply-To        │          │ IP URLs         │

&#x20;      │ Sender          │          │ Shorteners      │

&#x20;      └────────┬────────┘          │ Keywords        │

&#x20;               │                   └────────┬────────┘

&#x20;               │                            │

&#x20;               └─────────────┬──────────────┘

&#x20;                             ▼

&#x20;                   ┌─────────────────────┐

&#x20;                   │   Risk Analyzer     │

&#x20;                   │                     │

&#x20;                   │ Score + Severity    │

&#x20;                   │ Indicators + Verdict│

&#x20;                   └──────────┬──────────┘

&#x20;                              │

&#x20;                              ▼

&#x20;                   ┌─────────────────────┐

&#x20;                   │  Analyst Report     │

&#x20;                   └──────────┬──────────┘

&#x20;                              │

&#x20;                              ▼

&#x20;                   ┌─────────────────────┐

&#x20;                   │   Flask Dashboard   │

&#x20;                   └─────────────────────┘

```



\---



\## Project Structure



```text

phishing-email-analyzer/

│

├── analyzer/

│   ├── analyst\_report.py

│   ├── email\_parser.py

│   ├── risk\_analyzer.py

│   └── url\_analyzer.py

│

├── dashboard/

│   ├── app.py

│   │

│   ├── static/

│   │   └── script.js

│   │

│   └── templates/

│       ├── dashboard.html

│       ├── report.html

│       └── report\_detail.html

│

├── reports/

│   └── .gitkeep

│

├── samples/

│   └── test\_email.eml

│

├── main.py

├── README.md

├── .gitignore

└── venv/                 # Local development only

```



\---



\## Technologies Used



\* \*\*Python\*\*

\* \*\*Flask\*\*

\* \*\*Jinja2\*\*

\* \*\*HTML5\*\*

\* \*\*CSS3\*\*

\* \*\*JavaScript\*\*

\* Python email parsing libraries

\* URL analysis and heuristic detection



\---



\## How It Works



\### 1. Upload an Email



The analyst provides an `.eml` file for investigation.



\### 2. Parse the Email



The system extracts the email headers and message body.



\### 3. Analyze Security Indicators



The analyzer checks sender information, Reply-To behavior, URLs, and suspicious language patterns.



\### 4. Analyze URLs



URLs found inside the message are individually analyzed.



Each URL receives its own risk score and findings.



\### 5. Calculate Overall Risk



The findings are combined into an overall risk score from 0–100.



\### 6. Generate Analyst Report



The system generates a report containing:



\* Email information

\* Detected URLs

\* Security findings

\* Risk score

\* Severity

\* Analyst verdict

\* Suspicious indicators



\### 7. Review Through Flask Dashboard



The Flask web interface provides a more practical interface for reviewing analyzed emails and reports.



\---



\## Example Investigation



A simulated phishing email containing:



```text

From:

security@microsoft-security-alert.example



Reply-To:

verify-account@support.example



Subject:

Urgent Account Verification Required

```



with suspicious URLs such as:



```text

https://192.168.10.25/login/verify

https://bit.ly/account-verification

```



was identified with multiple phishing indicators.



Example result:



```text

Risk Score: 100/100

Severity:   CRITICAL

Verdict:    LIKELY PHISHING

```



Detected indicators included:



\* Sender / Reply-To mismatch

\* IP-based URL

\* Suspicious login/verification keywords

\* URL shortener

\* Account verification language

\* Urgency language

\* Credential-related language

\* User action request



\---



\## Testing



The analyzer was tested against different categories of email:



\### Legitimate Email



Expected behavior:



```text

Low risk / INFO

```



\### Spam / Marketing Email



Expected behavior:



```text

Low or moderate risk depending on indicators

```



Spam should not automatically be classified as phishing.



\### Phishing Email



Expected behavior:



```text

HIGH / CRITICAL

LIKELY PHISHING

```



The testing demonstrates that the system evaluates multiple indicators instead of relying on a single characteristic.



\---



\## SOC Analyst Use Case



This project demonstrates a simplified workflow that can be used during email security investigations.



A SOC analyst can use the tool to quickly:



1\. Inspect suspicious email metadata.

2\. Identify Reply-To anomalies.

3\. Extract URLs.

4\. Investigate suspicious URL characteristics.

5\. Review detected phishing indicators.

6\. Assign an initial risk level.

7\. Review the investigation through a dashboard.

8\. Produce an analyst-oriented report.



The project is intended as a \*\*security analysis and triage tool\*\*, not as a replacement for enterprise email security systems.



\---



\## Limitations



This project uses heuristic analysis and therefore cannot guarantee that an email is malicious or legitimate.



For example:



\* Legitimate emails can contain suspicious looking URLs.

\* Spam does not necessarily mean phishing.

\* Attackers can use legitimate services and domains.

\* Authentication results alone do not prove that an email is safe.

\* Advanced phishing attacks may evade simple heuristics.



For production use, the system could be extended with threat-intelligence APIs, reputation services, sandboxing, attachment analysis, domain age analysis, WHOIS information, DNS analysis, machine-learning models and SIEM integration.



\---



\## Disclaimer



This project is intended for educational, defensive security, and cybersecurity portfolio purposes.



Only analyze emails that you are authorized to investigate.



\---



\## Author



\*\*Pooja Gangodawila\*\*

