"""
Feature Engineering Module
Converts parsed email data and observables into a numeric feature vector
for the ML model.
"""
import re
import numpy as np

# Suspicious words commonly found in phishing emails
SUSPICIOUS_WORDS = [
    "urgent", "verify", "login", "bank", "update", "password", "account",
    "suspend", "confirm", "click", "immediately", "expire", "security",
    "alert", "unauthorized", "limited", "risk", "locked", "validate",
    "credentials", "ssn", "social security", "wire transfer", "bitcoin",
    "prize", "winner", "congratulations", "inheritance", "lottery",
]

# Feature names in order — must match training feature order
FEATURE_NAMES = [
    "number_of_urls",
    "avg_url_length",
    "max_url_length",
    "presence_of_ip_in_url",
    "number_of_suspicious_words",
    "number_of_special_characters",
    "email_length",
    "number_of_digits",
    "has_html_tags",
    "number_of_exclamation_marks",
    "number_of_uppercase_words",
    "sender_domain_mismatch",
    "subject_has_re_or_fwd",
    "url_to_text_ratio",
]


def count_suspicious_words(text: str) -> int:
    """Count occurrences of suspicious/phishing-related words."""
    text_lower = text.lower()
    count = 0
    for word in SUSPICIOUS_WORDS:
        count += len(re.findall(r'\b' + re.escape(word) + r'\b', text_lower))
    return count


def get_suspicious_words_found(text: str) -> list:
    """Return which suspicious words were found."""
    text_lower = text.lower()
    found = []
    for word in SUSPICIOUS_WORDS:
        if re.search(r'\b' + re.escape(word) + r'\b', text_lower):
            found.append(word)
    return found


def check_sender_domain_mismatch(sender: str, body: str) -> int:
    """
    Check if sender's domain appears suspicious or doesn't match
    domains mentioned in the email body.
    """
    if not sender:
        return 0

    # Extract sender domain
    sender_match = re.search(r'@([a-zA-Z0-9.-]+)', sender)
    if not sender_match:
        return 0
    sender_domain = sender_match.group(1).lower()

    # Check for free email providers used in phishing
    free_providers = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com"]
    # If sender claims to be from a company but uses free email
    company_words = ["bank", "paypal", "amazon", "microsoft", "apple", "support", "admin"]
    sender_lower = sender.lower()
    if sender_domain in free_providers:
        for word in company_words:
            if word in sender_lower:
                return 1

    return 0


def extract_features(parsed_email: dict, observables: dict) -> dict:
    """
    Generate the full feature vector from parsed email and observables.
    Returns a dict with feature names and values, plus the numpy array.
    """
    body = parsed_email.get("body", "")
    sender = parsed_email.get("sender", "")
    subject = parsed_email.get("subject", "")
    urls = observables.get("urls", [])

    # --- Compute features ---
    number_of_urls = len(urls)

    url_lengths = [len(u) for u in urls] if urls else [0]
    avg_url_length = round(np.mean(url_lengths), 2)
    max_url_length = max(url_lengths) if urls else 0

    presence_of_ip_in_url = 1 if observables.get("ip_in_url", False) else 0

    number_of_suspicious_words = count_suspicious_words(body + " " + subject)

    number_of_special_characters = len(re.findall(r'[!@#$%^&*()_+=\[\]{};:\'",.<>?/\\|`~-]', body))

    email_length = len(body)

    number_of_digits = len(re.findall(r'\d', body))

    has_html_tags = 1 if re.search(r'<[a-zA-Z][^>]*>', body) else 0

    number_of_exclamation_marks = body.count("!")

    number_of_uppercase_words = len(re.findall(r'\b[A-Z]{2,}\b', body))

    sender_domain_mismatch = check_sender_domain_mismatch(sender, body)

    subject_has_re_or_fwd = 1 if re.search(r'\b(re|fwd|fw):\s', subject, re.IGNORECASE) else 0

    url_to_text_ratio = round(number_of_urls / max(len(body.split()), 1), 4)

    # Build feature vector in order
    feature_vector = np.array([
        number_of_urls,
        avg_url_length,
        max_url_length,
        presence_of_ip_in_url,
        number_of_suspicious_words,
        number_of_special_characters,
        email_length,
        number_of_digits,
        has_html_tags,
        number_of_exclamation_marks,
        number_of_uppercase_words,
        sender_domain_mismatch,
        subject_has_re_or_fwd,
        url_to_text_ratio,
    ]).reshape(1, -1)

    # Feature breakdown for explanation
    feature_details = {
        "number_of_urls": number_of_urls,
        "avg_url_length": avg_url_length,
        "max_url_length": max_url_length,
        "presence_of_ip_in_url": bool(presence_of_ip_in_url),
        "number_of_suspicious_words": number_of_suspicious_words,
        "suspicious_words_found": get_suspicious_words_found(body + " " + subject),
        "number_of_special_characters": number_of_special_characters,
        "email_length": email_length,
        "number_of_digits": number_of_digits,
        "has_html_tags": bool(has_html_tags),
        "number_of_exclamation_marks": number_of_exclamation_marks,
        "number_of_uppercase_words": number_of_uppercase_words,
        "sender_domain_mismatch": bool(sender_domain_mismatch),
        "subject_has_re_or_fwd": bool(subject_has_re_or_fwd),
        "url_to_text_ratio": url_to_text_ratio,
    }

    return {
        "vector": feature_vector,
        "details": feature_details,
        "feature_names": FEATURE_NAMES,
    }


def extract_features_from_text(text: str) -> np.ndarray:
    """
    Simplified feature extraction from just text (used during model training).
    Returns a 1D numpy array of features.
    """
    urls_found = re.findall(r'https?://[^\s<>"\')\]},;]+|www\.[^\s<>"\')\]},;]+', text, re.IGNORECASE)
    url_lengths = [len(u) for u in urls_found] if urls_found else [0]

    ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    ip_in_url = 0
    for url in urls_found:
        if ip_pattern.search(url):
            ip_in_url = 1
            break

    return np.array([
        len(urls_found),                                                        # number_of_urls
        round(np.mean(url_lengths), 2),                                         # avg_url_length
        max(url_lengths) if urls_found else 0,                                  # max_url_length
        ip_in_url,                                                              # presence_of_ip_in_url
        count_suspicious_words(text),                                           # number_of_suspicious_words
        len(re.findall(r'[!@#$%^&*()_+=\[\]{};:\'",.<>?/\\|`~-]', text)),      # number_of_special_characters
        len(text),                                                              # email_length
        len(re.findall(r'\d', text)),                                           # number_of_digits
        1 if re.search(r'<[a-zA-Z][^>]*>', text) else 0,                       # has_html_tags
        text.count("!"),                                                        # number_of_exclamation_marks
        len(re.findall(r'\b[A-Z]{2,}\b', text)),                               # number_of_uppercase_words
        0,                                                                      # sender_domain_mismatch (not available for training)
        0,                                                                      # subject_has_re_or_fwd (not available for training)
        round(len(urls_found) / max(len(text.split()), 1), 4),                  # url_to_text_ratio
    ])
