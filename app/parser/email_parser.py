"""
Email Parsing Module
Extracts subject, body, and sender from raw email text or .eml files.
Uses Python's built-in email library.
"""
import email
from email import policy
from email.parser import BytesParser, Parser
import re


def parse_raw_text(raw_text: str) -> dict:
    """
    Parse raw pasted email text.
    Since pasted text doesn't have email headers, we treat the entire input as the body.
    We attempt to extract a subject line if the user includes one like 'Subject: ...'
    """
    result = {
        "subject": "",
        "sender": "",
        "body": raw_text.strip(),
        "raw": raw_text.strip(),
    }

    # Try to extract Subject: line from the text
    subject_match = re.search(r"^Subject:\s*(.+)$", raw_text, re.MULTILINE | re.IGNORECASE)
    if subject_match:
        result["subject"] = subject_match.group(1).strip()

    # Try to extract From: line from the text
    from_match = re.search(r"^From:\s*(.+)$", raw_text, re.MULTILINE | re.IGNORECASE)
    if from_match:
        result["sender"] = from_match.group(1).strip()

    return result


def parse_eml_file(file_bytes: bytes) -> dict:
    """
    Parse a .eml file and extract subject, sender, and body.
    """
    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)

    subject = msg.get("subject", "")
    sender = msg.get("from", "")

    # Extract body
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            if content_type == "text/plain":
                body = part.get_content()
                break
            elif content_type == "text/html" and not body:
                body = part.get_content()
    else:
        body = msg.get_content()

    # Clean HTML tags if body came from HTML part
    if body and "<" in body:
        body = re.sub(r"<[^>]+>", " ", body)
        body = re.sub(r"\s+", " ", body).strip()

    return {
        "subject": subject or "",
        "sender": sender or "",
        "body": body or "",
        "raw": body or "",
    }


def parse_email_input(text: str = None, file_bytes: bytes = None) -> dict:
    """
    Main entry point for email parsing.
    Accepts either raw text or .eml file bytes.
    """
    if file_bytes:
        return parse_eml_file(file_bytes)
    elif text:
        return parse_raw_text(text)
    else:
        return {"subject": "", "sender": "", "body": "", "raw": ""}
