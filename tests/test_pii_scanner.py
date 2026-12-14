from src.sentinel.pii_scanner import scan_and_redact


def test_dob_redacted():
    cleaned, redacted, findings = scan_and_redact({"dob": "1990-04-12"})
    assert cleaned["dob"] == "[REDACTED_DOB]"
    assert "DOB" in findings
    assert redacted["dob"] == "[REDACTED_DOB]"


def test_address_blocked_shape():
    cleaned, _, findings = scan_and_redact({"street_address": "12 Collins Street"})
    assert cleaned["street_address"] is None
    assert "ADDRESS" in findings


def test_email_and_phone_masked():
    cleaned, _, findings = scan_and_redact({
        "email": "jane.doe@example.com",
        "mobile": "+61 412 345 678",
    })
    assert cleaned["email"] == "j***@example.com"
    assert cleaned["mobile"] == "[REDACTED_PHONE]"
    assert set(findings) == {"EMAIL", "PHONE"}


def test_loyalty_id_hashed():
    cleaned, _, findings = scan_and_redact({"loyalty_id": "123456789012"})
    assert cleaned["loyalty_id"] != "123456789012"
    assert len(cleaned["loyalty_id"]) == 64
    assert "ACCOUNT_ID" in findings
