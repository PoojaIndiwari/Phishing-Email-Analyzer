def calculate_email_risk(email_data, url_analyses):
    """
    Calculate the overall email security risk score.

    The analyzer considers:
    - Sender / Reply-To mismatch
    - Suspicious URLs
    - Urgency language
    - Financial / prize-related language
    - Credential / account language
    - Promotional / unsolicited content
    - Suspicious sender characteristics
    - Email structure and content indicators

    Returns:
        dict containing:
        - risk_score
        - severity
        - verdict
        - threat_type
        - indicators
    """

    risk_score = 0
    indicators = []

    # ==================================================
    # EMAIL DATA
    # ==================================================

    sender = email_data.get("from", "").strip().lower()
    reply_to = email_data.get("reply_to", "").strip().lower()
    subject = email_data.get("subject", "").strip()
    body = email_data.get("body", "").strip()

    subject_lower = subject.lower()
    body_lower = body.lower()

    full_text = f"{subject_lower}\n{body_lower}"

    # ==================================================
    # 1. SENDER / REPLY-TO MISMATCH
    # ==================================================

    if reply_to and sender and reply_to != sender:

        risk_score += 25

        indicators.append(
            "Sender and Reply-To addresses do not match"
        )

    # ==================================================
    # 2. URL ANALYSIS
    # ==================================================

    suspicious_url_found = False

    for analysis in url_analyses:

        url_score = analysis.get("risk_score", 0)

        risk_score += url_score

        if url_score >= 20:
            suspicious_url_found = True

        for finding in analysis.get("findings", []):

            if finding not in indicators:
                indicators.append(finding)

    # ==================================================
    # 3. URGENCY / PRESSURE LANGUAGE
    # ==================================================

    urgency_keywords = [
        "urgent",
        "immediately",
        "act now",
        "limited time",
        "expires",
        "deadline",
        "last chance",
        "final notice",
        "respond now",
        "don't wait",
        "do not wait",
        "within 24 hours",
        "within 48 hours",
        "as soon as possible",
    ]

    urgency_matches = [
        word
        for word in urgency_keywords
        if word in full_text
    ]

    if urgency_matches:

        risk_score += min(len(urgency_matches) * 5, 15)

        indicators.append(
            "Urgency or pressure language detected"
        )

    # ==================================================
    # 4. CREDENTIAL / ACCOUNT REQUESTS
    # ==================================================

    credential_keywords = [
        "password",
        "username",
        "login",
        "log in",
        "sign in",
        "verify your account",
        "verify account",
        "confirm your account",
        "account verification",
        "security verification",
        "credentials",
        "authentication",
        "reset your password",
        "unlock your account",
    ]

    credential_matches = [
        word
        for word in credential_keywords
        if word in full_text
    ]

    if credential_matches:

        risk_score += min(len(credential_matches) * 8, 25)

        indicators.append(
            "Credential or account verification language detected"
        )

    # ==================================================
    # 5. FINANCIAL / PAYMENT LANGUAGE
    # ==================================================

    financial_keywords = [
        "payment",
        "invoice",
        "refund",
        "bank account",
        "credit card",
        "debit card",
        "wire transfer",
        "transaction",
        "billing",
        "money",
        "cash",
        "payment required",
        "pay now",
    ]

    financial_matches = [
        word
        for word in financial_keywords
        if word in full_text
    ]

    if financial_matches:

        risk_score += min(len(financial_matches) * 5, 20)

        indicators.append(
            "Financial or payment-related language detected"
        )

    # ==================================================
    # 6. PRIZE / REWARD / MONEY LANGUAGE
    # ==================================================

    prize_keywords = [
        "you won",
        "winner",
        "congratulations",
        "prize",
        "reward",
        "cash prize",
        "free money",
        "claim your",
        "claim now",
        "gift",
        "bonus",
        "jackpot",
    ]

    prize_matches = [
        word
        for word in prize_keywords
        if word in full_text
    ]

    if prize_matches:

        risk_score += min(len(prize_matches) * 5, 20)

        indicators.append(
            "Prize, reward, or promotional incentive language detected"
        )

    # ==================================================
    # 7. SUSPICIOUS ACTION REQUESTS
    # ==================================================

    action_keywords = [
        "click here",
        "click the link",
        "open the link",
        "download",
        "install",
        "enable",
        "confirm",
        "verify",
        "submit",
        "claim",
        "register now",
        "sign up",
    ]

    action_matches = [
        word
        for word in action_keywords
        if word in full_text
    ]

    if action_matches:

        risk_score += min(len(action_matches) * 3, 15)

        indicators.append(
            "User action request detected"
        )

    # ==================================================
    # 8. SUSPICIOUS PHISHING LANGUAGE
    # ==================================================

    phishing_keywords = [
        "suspended",
        "suspension",
        "unauthorized",
        "unusual activity",
        "suspicious activity",
        "security alert",
        "security warning",
        "account compromised",
        "account locked",
        "account will be closed",
        "immediate action required",
        "verify identity",
        "confirm identity",
    ]

    phishing_matches = [
        word
        for word in phishing_keywords
        if word in full_text
    ]

    if phishing_matches:

        risk_score += min(len(phishing_matches) * 8, 30)

        indicators.append(
            "Phishing-style security or account language detected"
        )

    # ==================================================
    # 9. PROMOTIONAL / MARKETING LANGUAGE
    # ==================================================

    promotional_keywords = [
        "game jam",
        "challenge",
        "competition",
        "creator challenge",
        "join us",
        "register",
        "featured",
        "limited",
        "special offer",
        "offer",
        "promotion",
        "event",
        "community",
        "contest",
        "submit",
        "entries close",
        "prize pool",
        "credits",
        "launch",
    ]

    promotional_matches = [
        word
        for word in promotional_keywords
        if word in full_text
    ]

    if promotional_matches:

        risk_score += min(len(promotional_matches) * 2, 12)

        indicators.append(
            "Promotional or unsolicited marketing language detected"
        )

    # ==================================================
    # 10. MASS-MARKETING / NEWSLETTER CHARACTERISTICS
    # ==================================================

    newsletter_keywords = [
        "unsubscribe",
        "you're receiving this because",
        "you are receiving this because",
        "featured creator",
        "special categories",
        "best,",
        "team",
    ]

    newsletter_matches = [
        word
        for word in newsletter_keywords
        if word in full_text
    ]

    newsletter_detected = bool(newsletter_matches)

    if newsletter_detected:

        indicators.append(
            "Bulk marketing or newsletter characteristics detected"
        )

    # ==================================================
    # 11. MULTIPLE EXTERNAL LINKS
    # ==================================================

    url_count = len(url_analyses)

    if url_count >= 3:

        risk_score += 8

        indicators.append(
            "Multiple external URLs detected"
        )

    elif url_count >= 1 and (
        promotional_matches
        or prize_matches
        or action_matches
    ):

        risk_score += 3

        indicators.append(
            "External URL combined with promotional or action-oriented content"
        )

    # ==================================================
    # 12. SUSPICIOUS FREE / MONEY / PRIZE COMBINATION
    # ==================================================

    money_prize_combination = (
        bool(prize_matches)
        and (
            "usd" in full_text
            or "$" in full_text
            or "money" in full_text
            or "cash" in full_text
        )
    )

    if money_prize_combination:

        risk_score += 8

        indicators.append(
            "Prize or monetary incentive combined with external content"
        )

    # ==================================================
    # 13. HIGH-RISK COMBINATION
    # ==================================================

    # Credential request + suspicious URL is much more
    # concerning than either indicator alone.

    if credential_matches and suspicious_url_found:

        risk_score += 20

        indicators.append(
            "Credential-related language combined with a suspicious URL"
        )

    # Urgency + credential request is also a strong
    # phishing pattern.

    if urgency_matches and credential_matches:

        risk_score += 15

        indicators.append(
            "Urgency combined with credential or account verification language"
        )

    # ==================================================
    # REMOVE DUPLICATE INDICATORS
    # ==================================================

    indicators = list(dict.fromkeys(indicators))

    # ==================================================
    # LIMIT SCORE
    # ==================================================

    risk_score = min(risk_score, 100)

    # ==================================================
    # DETERMINE THREAT TYPE
    # ==================================================

    
    # Strong phishing conditions
    

    strong_phishing = (
        suspicious_url_found
        and (
            bool(credential_matches)
            or bool(phishing_matches)
            or bool(urgency_matches)
        )
    )

    if strong_phishing or risk_score >= 70:

        threat_type = "PHISHING"

        verdict = "LIKELY PHISHING"

    
    # Spam / unsolicited promotional email
    

    elif (
        promotional_matches
        and newsletter_detected
        and not credential_matches
        and not phishing_matches
        and not suspicious_url_found
    ):

        threat_type = "SPAM"

        verdict = "LIKELY SPAM / UNSOLICITED EMAIL"

    
    # Suspicious email
    

    elif risk_score >= 40:

        threat_type = "SUSPICIOUS"

        verdict = "SUSPICIOUS - REQUIRES INVESTIGATION"

    
    # Potentially suspicious
    

    elif risk_score >= 20:

        threat_type = "POTENTIALLY SUSPICIOUS"

        verdict = "POTENTIALLY SUSPICIOUS"

    
    # Low-risk email
    

    elif risk_score >= 10:

        threat_type = "LOW RISK"

        verdict = "LOW RISK - MINOR INDICATORS DETECTED"

    # --------------------------------------------------
    # Clean
    # --------------------------------------------------

    else:

        threat_type = "LEGITIMATE"

        verdict = "NO SIGNIFICANT PHISHING INDICATORS"

    # ==================================================
    # DETERMINE SEVERITY
    # ==================================================

    if threat_type == "PHISHING":

        if risk_score >= 70:
            severity = "CRITICAL"
        else:
            severity = "HIGH"

    elif threat_type == "SPAM":

        # Spam is not automatically equivalent to phishing.
        # Keep the severity lower unless other strong
        # indicators exist.

        if risk_score >= 50:
            severity = "MEDIUM"   
        else:
            severity = "LOW"

    elif risk_score >= 70:

        severity = "CRITICAL"

    elif risk_score >= 50:

        severity = "HIGH"

    elif risk_score >= 30:

        severity = "MEDIUM"

    elif risk_score >= 10:

        severity = "LOW"

    else:

        severity = "INFO"

    # ==================================================
    # ADD THREAT CLASSIFICATION INDICATOR
    # ==================================================

    if threat_type == "SPAM":

        indicators.insert(
            0,
            "Email classified as unsolicited/promotional spam rather than confirmed phishing"
        )

    elif threat_type == "PHISHING":

        indicators.insert(
            0,
            "Email contains characteristics consistent with phishing"
        )

    # Remove duplicates one final time
    indicators = list(dict.fromkeys(indicators))

    # ==================================================
    # RETURN RESULT
    # ==================================================

    return {
        "risk_score": risk_score,
        "severity": severity,
        "verdict": verdict,
        "threat_type": threat_type,
        "indicators": indicators,
    }