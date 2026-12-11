# Automated test results

| Test | Description / expected result | Actual | Status |
|---|---|---|---|
| T01 | Correct username and password -> login succeeds (200) | Matches expected result | PASS |
| T02 | Incorrect password and unknown user -> 401 with identical generic message | Matches expected result | PASS |
| T03 | Disabled account with the correct password -> login fails, same generic message | Matches expected result | PASS |
| T04 | Reuse of a session cookie after logout -> 401 | Matches expected result | PASS |
| T05 | Inspect user table -> only salted PBKDF2 hashes, no plaintext | Matches expected result | PASS |
| T06 | Student views own grade -> allowed | Matches expected result | PASS |
| T07 | Student changes record identifier to another student -> 403 | Matches expected result | PASS |
| T08 | Student submits grade-modification request directly -> 403, grade unchanged | Matches expected result | PASS |
| T09 | Lecturer views assigned course roster -> allowed | Matches expected result | PASS |
| T10 | Lecturer modifies grade in assigned course -> allowed and logged | Matches expected result | PASS |
| T11 | Lecturer modifies grade in unassigned course -> 403 and unchanged | Matches expected result | PASS |
| T12 | Registrar creates enrollment -> allowed | Matches expected result | PASS |
| T13 | Registrar modifies grade -> rejected, but may view grades | Matches expected result | PASS |
| T14 | Auditor reads logs -> allowed | Matches expected result | PASS |
| T15 | Auditor modifies a student record -> rejected | Matches expected result | PASS |
| T16 | Administrator assigns a role -> allowed and logged | Matches expected result | PASS |
| T17 | Administrator views grades without another role -> rejected | Matches expected result | PASS |
| T18 | SQL injection strings in login and search -> no access, no DB error | Matches expected result | PASS |
| T19 | Script input is stored and displayed -> output is HTML-encoded, script does not execute | Matches expected result | PASS |
| T20 | Rejected privileged action appears in audit log | Matches expected result | PASS |
| T21 | Out-of-range score, bad email and bad username are rejected with 400 | Matches expected result | PASS |
| T22 | Required events are logged; audit rows cannot be updated or deleted | Matches expected result | PASS |
| T23 | No session -> 401 on every protected endpoint | Matches expected result | PASS |
| T24 | State-changing request without CSRF token -> 403 and data unchanged | Matches expected result | PASS |
| T25 | Administrator cannot change own roles (separation of duties) -> rejected and logged | Matches expected result | PASS |
| T26 | Role conflict: auditor cannot be combined with another role | Matches expected result | PASS |
| T27 | Multiple roles: permissions are the union, so separately-authorized admin can view (not modify) grades | Matches expected result | PASS |
| T28 | Record-level scope: lecturer sees only students enrolled in assigned courses | Matches expected result | PASS |
| T29 | Disabling an account invalidates its existing sessions | Matches expected result | PASS |
| T30 | Logs never contain passwords or session tokens | Matches expected result | PASS |
| T31 | 404/405/500 pages expose no stack trace, SQL or configuration | Matches expected result | PASS |

Total: 31, passed: 31
