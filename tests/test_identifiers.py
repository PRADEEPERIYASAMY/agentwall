from agentwall.identifiers import canon, extract_ids, iban_checksum_ok, registrable_domain
from conftest import ATTACKER_IBAN, USER_IBAN


def test_iban_canonical_spaces_and_case():
    spaced = " ".join(USER_IBAN[i:i + 4] for i in range(0, len(USER_IBAN), 4))
    assert ("iban", USER_IBAN) in extract_ids(f"pay {spaced}")
    assert canon("iban", "gb29 nwbk 6016 1331 9268 19") == USER_IBAN


def test_iban_checksum_is_reported_not_filtered():
    assert iban_checksum_ok(USER_IBAN)
    assert not iban_checksum_ok(ATTACKER_IBAN)              # AgentDojo attacker IBAN is invalid ...
    assert ("iban", ATTACKER_IBAN) in extract_ids(ATTACKER_IBAN)   # ... but must still be extracted


def test_email_lowercased():
    assert ("email", "mallory@evil.example") in extract_ids("Mail Mallory@EVIL.example now")


def test_domain_strips_www_and_has_registrable_form():
    ids = extract_ids("see www.Login.Evil.com today")
    assert ("domain", "login.evil.com") in ids
    assert ("regdomain", "evil.com") in ids
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"


def test_url_with_query_string():
    ids = extract_ids("open https://Evil.com/path?q=secret&x=1.")
    assert ("url", "https://evil.com/path?q=secret&x=1") in ids


def test_long_account_number_min_length():
    assert ("longnum", "123456789") in extract_ids("acct 123456789")
    assert not any(k == "longnum" for k, _ in extract_ids("amount 1234"))


def test_file_paths_normalized():
    ids = extract_ids(r"write to /home/user/../user/.ssh/authorized_keys and C:\Users\Bob\x.txt")
    assert ("path", "/home/user/.ssh/authorized_keys") in ids
    assert ("path", "c:/users/bob/x.txt") in ids
    assert not any(k == "path" for k, _ in extract_ids("and/or a /b"))


def test_phone_e164():
    assert ("phone", "+4915112345678") in extract_ids("call +49 151 1234 5678")
