"""The XSS alert numbers: unique, one per XSS check, and matching the table in
audit/checks/xss_alert_ids.md."""
import os
import re

from audit.checks import load_all, xss

DOC = os.path.join(os.path.dirname(xss.__file__), "xss_alert_ids.md")


def test_every_xss_check_has_a_unique_number():
    xss_checks = {p.id for p in load_all() if p.bug_class == "xss"}
    assert set(xss.ALERT_IDS) == xss_checks
    assert len(set(xss.ALERT_IDS.values())) == len(xss.ALERT_IDS)


def test_doc_table_matches_code():
    rows = re.findall(r"^\| (\d+) \| `(\w+)` \|", open(DOC).read(), re.M)
    assert {name: int(n) for n, name in rows} == xss.ALERT_IDS


def test_payloads_carry_the_number():
    assert xss.payloads(3) == ["<script>alert(3)</script>", "<img src=x onerror=alert(3)>"]
