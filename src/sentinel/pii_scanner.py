import re
from copy import deepcopy
from typing import Any

DOB_KEY = re.compile(r"(dob|birth_?date)", re.I)
ADDRESS_KEY = re.compile(r"(address|street|postcode)", re.I)
EMAIL_KEY = re.compile(r"(email|e_mail)", re.I)
PHONE_KEY = re.compile(r"(phone|mobile|telephone)", re.I)
ACCOUNT_KEY = re.compile(r"(loyalty_id|member_?no)", re.I)
DOB_VALUE = re.compile(r"\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{4})\b")
AU_ADDRESS = re.compile(r"\b\d{1,5}\s+[A-Za-z][A-Za-z '\-]+(?:St|Street|Rd|Road|Ave|Avenue|Dr|Drive)\b", re.I)
EMAIL_VALUE = re.compile(r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_VALUE = re.compile(r"(?<!\d)(?:\+61|0)4\d{8}|(?:\+61|0)[2378]\d{8}(?!\d)")
ACCOUNT_VALUE = re.compile(r"^\d{10,14}$")


def _walk(payload: Any, findings: list[str], redacted: dict[str, str]) -> Any:
    if isinstance(payload, dict):
        cleaned = {}
        for key, value in payload.items():
            text = str(value)
            key_match = None
            if DOB_KEY.search(key):
                key_match = "DOB"
            elif ADDRESS_KEY.search(key):
                key_match = "ADDRESS"
            elif EMAIL_KEY.search(key):
                key_match = "EMAIL"
            elif PHONE_KEY.search(key):
                key_match = "PHONE"
            elif ACCOUNT_KEY.search(key):
                key_match = "ACCOUNT_ID"

            if not key_match:
                if EMAIL_VALUE.search(text):
                    key_match = "EMAIL"
                elif PHONE_VALUE.search(text):
                    key_match = "PHONE"
                elif DOB_VALUE.search(text):
                    key_match = "DOB"
                elif AU_ADDRESS.search(text):
                    key_match = "ADDRESS"

            if key_match:
                findings.append(key_match)
                if key_match == "DOB":
                    cleaned[key] = "[REDACTED_DOB]"
                    redacted[key] = "[REDACTED_DOB]"
                elif key_match == "ADDRESS":
                    cleaned[key] = None
                    redacted[key] = "[REDACTED_ADDRESS]"
                elif key_match == "EMAIL":
                    cleaned[key] = _mask_email(text)
                    redacted[key] = cleaned[key]
                elif key_match == "PHONE":
                    cleaned[key] = "[REDACTED_PHONE]"
                    redacted[key] = cleaned[key]
                elif key_match == "ACCOUNT_ID":
                    cleaned[key] = _hash_account(text)
                    redacted[key] = cleaned[key]
            else:
                cleaned[key] = _walk(value, findings, redacted)
        return cleaned
    if isinstance(payload, list):
        return [_walk(item, findings, redacted) for item in payload]
    return payload


def _mask_email(email: str) -> str:
    match = EMAIL_VALUE.search(email)
    if not match:
        return "[REDACTED_EMAIL]"
    local, domain = match.group(0).rsplit("@", 1)
    return f"{local[:1]}***@{domain}"


def _hash_account(value: str) -> str:
    import hashlib
    if ACCOUNT_VALUE.match(value):
        return hashlib.sha256(value.encode()).hexdigest()
    return "[REDACTED_ACCOUNT]"


def scan_and_redact(payload: dict) -> tuple[dict, dict[str, str], list[str]]:
    findings: list[str] = []
    redacted: dict[str, str] = {}
    return _walk(deepcopy(payload), findings, redacted), redacted, findings
