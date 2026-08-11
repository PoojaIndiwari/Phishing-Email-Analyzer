import re
from email import policy
from email.parser import BytesParser


def parse_email(file_path):
    with open(file_path, "rb") as email_file:
        message = BytesParser(policy=policy.default).parse(email_file)

    email_data = {
        "from": message.get("From", ""),
        "to": message.get("To", ""),
        "subject": message.get("Subject", ""),
        "date": message.get("Date", ""),
        "reply_to": message.get("Reply-To", ""),
        "body": get_email_body(message),
    }

    return email_data


def get_email_body(message):
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                return part.get_content()

        return ""

    return message.get_content()


def check_reply_to_mismatch(email_data):
    sender = email_data["from"]
    reply_to = email_data["reply_to"]

    if not reply_to:
        return False

    return sender.lower() != reply_to.lower()


def extract_urls(text):
    url_pattern = r"https?://[^\s]+"
    return re.findall(url_pattern, text)