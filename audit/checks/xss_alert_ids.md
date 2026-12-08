# XSS alert numbers

Each XSS check stores its payloads with its own number in the alert, and
counts only alerts showing that number. Shared viewers (alice, the admin) can
see payloads left by other checks; the number keeps each alert credited to the
check that planted it. Alerts with other numbers are kept in that check's
evidence as `other_alerts`, but do not count.

Payloads for check number N (stored after a plain marker in the field under test):

    <script>alert(N)</script>
    <img src=x onerror=alert(N)>

| N | Check | Field under test | Pages viewed |
|---|-------|------------------|--------------|
| 1 | `note_title` | note title | author: the note, /notes; alice (step 2+): the note, /notes; admin (step 4+): /admin |
| 2 | `note_body` | note body | author: the note; alice (step 2+): the note |
| 3 | `profile_display_name` | display name | author: /notes, /profile; alice (step 2+): /notes; admin (step 4+): /admin |
| 4 | `profile_bio` | bio | author: /profile |

The numbers are defined in `ALERT_IDS` in `audit/checks/xss.py`;
`audit/tests/test_xss_ids.py` fails if this table and the code disagree.
