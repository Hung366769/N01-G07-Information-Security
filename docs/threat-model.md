# Task 1 - Threat model

## Assets
User credentials/password hashes; session tokens; grades (integrity + confidentiality); student personal data; role assignments; audit log; DB file/credentials.

## Users and trust boundaries
Actors: student, lecturer, registrar, auditor, administrator, anonymous attacker.
Boundaries: (1) browser/client -> web app (untrusted input); (2) web app -> database; (3) application -> audit log (append-only); (4) source repository / deployment environment (secrets).

## Data-flow diagram
```mermaid
flowchart LR
  U[User / Attacker<br/>browser] -- "HTTP demo / HTTPS deployment, cookie + CSRF token" --> A
  subgraph TB1[Trust boundary: application server]
    A[Flask app<br/>authN, RBAC, validation, encoding]
    A -- audit event --> L[(audit_logs<br/>append-only)]
  end
  A -- "parameterized SQL<br/>SQLite file permissions; proposed PostgreSQL account" --> D[(Database<br/>users, grades, sessions...)]
  AU[Auditor] -- authenticated read-only request --> A
  E[Environment variables<br/>DB path, secrets] --> A
```

## Threats
| # | Threat | Impact | Control | Where |
|---|---|---|---|---|
| 1 | Account compromise (guessing, stolen password) | Access to another user's data | PBKDF2 hashing, generic login error, strong password rule, sessions killed on disable; (lockout/MFA = remaining risk) | `login`, `create_user` |
| 2 | Privilege escalation (self-assigning roles) | Full control of records | Only administrators assign roles, admins cannot change own roles, auditor exclusive, default-deny | `role_change` |
| 3 | Insecure direct object reference (changing IDs) | Disclosure of other students' records | Record-level checks (ownership / enrolment / assigned course) on every object, rejection logged | `can_view_student`, `get_grades` |
| 4 | SQL injection | Data theft/modification | Parameterized queries only, LIKE wildcards escaped, input validated | all queries |
| 5 | Cross-site scripting | Session theft, defacement | Jinja2 autoescape, CSP `default-src 'none'`, HttpOnly cookie | `student.html` |
| 6 | Unauthorized grade modification | Academic fraud | Lecturer-of-course check on server, CSRF token, DB CHECK constraint, audit of success and rejection | `put_grade` |
| 7 | Audit-log tampering | Loss of accountability | DB triggers reject UPDATE/DELETE, proposed PostgreSQL account has INSERT/SELECT only, auditors read-only | `schema.sql` |
| 8 | Leakage of credentials / sensitive records | Credential reuse, privacy breach | Secrets via env vars, `.gitignore`, no secrets in logs, tokens stored hashed, generic error pages | `audit`, `e500` |
| 9 | CSRF on state-changing requests | Actions performed as victim | SameSite=Strict cookie + per-session X-CSRF-Token | `protected` |
| 10 | Session theft / fixation / replay | Account takeover | Random 256-bit token, new session per login, server-side expiry (30 min), invalidated on logout | `login`, `logout` |
