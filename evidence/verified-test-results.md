# Verified automated test results

11 December 2026 | Windows | Python 3.15.2 | pytest 9.2.0 | Flask 3.1.3

Command: `python -m pytest tests -v` from project root. 37 passed in 16.67 seconds. Each test uses a fresh seeded database via the ctx fixture. Actual results below are transcribed from the supplied terminal screenshots, not a new execution.

| ID | Role / precondition and action (test function) | Expected | Actual | Status | Evidence |
|---|---|---|---|---|---|
| T01 | test_T01_login_success | Correct username and password -> login succeeds (200) | Assertions passed | PASS | 02-security-tests-results.webp |
| T02 | test_T02_wrong_password_generic_message | Incorrect password and unknown user -> 401 with identical generic message | Assertions passed | PASS | 02-security-tests-results.webp |
| T03 | test_T03_disabled_account_rejected | Disabled account with the correct password -> login fails, same generic message | Assertions passed | PASS | 02-security-tests-results.webp |
| T04 | test_T04_session_invalid_after_logout | Reuse of a session cookie after logout -> 401 | Assertions passed | PASS | 02-security-tests-results.webp |
| T05 | test_T05_no_plaintext_passwords | Inspect user table -> only salted PBKDF2 hashes, no plaintext | Assertions passed | PASS | 02-security-tests-results.webp |
| T06 | test_T06_student_views_own_grade | Student views own grade -> allowed | Assertions passed | PASS | 02-security-tests-results.webp |
| T07 | test_T07_student_idor_rejected | Student changes record identifier to another student -> 403 | Assertions passed | PASS | 02-security-tests-results.webp |
| T08 | test_T08_student_cannot_modify_grade | Student submits grade-modification request directly -> 403, grade unchanged | Assertions passed | PASS | 02-security-tests-results.webp |
| T09 | test_T09_lecturer_views_assigned_roster | Lecturer views assigned course roster -> allowed | Assertions passed | PASS | 02-security-tests-results.webp |
| T10 | test_T10_lecturer_modifies_assigned_grade_logged | Lecturer modifies grade in assigned course -> allowed and logged | Assertions passed | PASS | 02-security-tests-results.webp |
| T11 | test_T11_lecturer_unassigned_course_rejected | Lecturer modifies grade in unassigned course -> 403 and unchanged | Assertions passed | PASS | 02-security-tests-results.webp |
| T12 | test_T12_registrar_creates_enrollment | Registrar creates enrollment -> allowed | Assertions passed | PASS | 02-security-tests-results.webp |
| T13 | test_T13_registrar_cannot_modify_grade | Registrar modifies grade -> rejected, but may view grades | Assertions passed | PASS | 02-security-tests-results.webp |
| T14 | test_T14_auditor_reads_logs | Auditor reads logs -> allowed | Assertions passed | PASS | 02-security-tests-results.webp |
| T15 | test_T15_auditor_cannot_modify_student | Auditor modifies a student record -> rejected | Assertions passed | PASS | 02-security-tests-results.webp |
| T16 | test_T16_admin_assigns_role_logged | Administrator assigns a role -> allowed and logged | Assertions passed | PASS | 02-security-tests-results.webp |
| T17 | test_T17_admin_cannot_view_grades | Administrator views grades without another role -> rejected | Assertions passed | PASS | 02-security-tests-results.webp |
| T18 | test_T18_sql_injection_login_and_search | SQL injection strings in login and search -> no access, no DB error | Assertions passed | PASS | 02-security-tests-results.webp |
| T19 | test_T19_stored_xss_is_encoded | Script input is stored and displayed -> output is HTML-encoded, script does not execute | Assertions passed | PASS | 02-security-tests-results.webp |
| T20 | test_T20_rejected_action_in_audit_log | Rejected privileged action appears in audit log | Assertions passed | PASS | 02-security-tests-results.webp |
| T21 | test_T21_input_validation_rejects_bad_data | Out-of-range score, bad email and bad username are rejected with 400 | Assertions passed | PASS | 02-security-tests-results.webp |
| T22 | test_T22_audit_log_complete_and_append_only | Required events are logged; audit rows cannot be updated or deleted | Assertions passed | PASS | 02-security-tests-results.webp |
| T23 | test_T23_unauthenticated_requests_rejected | No session -> 401 on every protected endpoint | Assertions passed | PASS | 02-security-tests-results.webp |
| T24 | test_T24_csrf_token_required | State-changing request without CSRF token -> 403 and data unchanged | Assertions passed | PASS | 02-security-tests-results.webp |
| T25 | test_T25_admin_cannot_self_escalate | Administrator cannot change own roles (separation of duties) -> rejected and logged | Assertions passed | PASS | 02-security-tests-results.webp |
| T26 | test_T26_auditor_role_is_exclusive | Role conflict: auditor cannot be combined with another role | Assertions passed | PASS | 02-security-tests-results.webp |
| T27 | test_T27_admin_with_registrar_role_can_view_grades | Multiple roles: permissions are the union, so separately-authorized admin can view (not modify) grades | Assertions passed | PASS | 02-security-tests-results.webp |
| T28 | test_T28_lecturer_cannot_view_non_enrolled_student | Record-level scope: lecturer sees only students enrolled in assigned courses | Assertions passed | PASS | 02-security-tests-results.webp |
| T29 | test_T29_disabling_user_kills_live_session | Disabling an account invalidates its existing sessions | Assertions passed | PASS | 02-security-tests-results.webp |
| T30 | test_T30_audit_log_has_no_secrets | Logs never contain passwords or session tokens | Assertions passed | PASS | 02-security-tests-results.webp |
| T31 | test_T31_errors_do_not_leak_internals | 404/405/500 pages expose no stack trace, SQL or configuration | Assertions passed | PASS | 02-security-tests-results.webp |
| T32 | test_T32_enrollment_scope | Student sees own enrollments but not another student's. | Assertions passed | PASS | 02-security-tests-results.webp |
| T33 | test_T33_registrar_update | Registrar can update profile; student cannot use registrar endpoint. | Assertions passed | PASS | 02-security-tests-results.webp |
| T34 | test_T34_malformed_json | Non-object JSON and nested roles are handled without server error. | Assertions passed | PASS | 02-security-tests-results.webp |
| T35 | test_T35_grade_rejection_logged | Invalid grade and missing CSRF token both generate rejection events. | Assertions passed | PASS | 02-security-tests-results.webp |
| T36 | test_T36_unenroll_preserves_grades | Registrar cannot delete enrollment with an existing grade. | Assertions passed | PASS | 02-security-tests-results.webp |
| T37 | test_T37_lecturer_grade_scope | Lecturer cannot request grades of a student outside assigned courses. | Assertions passed | PASS | 02-security-tests-results.webp |
