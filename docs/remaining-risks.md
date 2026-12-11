# Task 5 - Remaining risks
| # | Limitation | Likelihood | Impact | Risk | Recommended improvement | Implemented? |
|---|---|---|---|---|---|---|
| 1 | No account lockout / rate limiting on login (online guessing) | Medium | High | High | Throttle per IP+user, temporary lockout, alerting on repeated failures | No |
| 2 | No multi-factor authentication for privileged roles | Medium | High | High | TOTP/WebAuthn for administrator, lecturer, registrar | No |
| 3 | Audit log is tamper-resistant only via DB triggers; a DB owner could drop triggers | Low | High | Medium | Hash-chain entries or ship logs to external write-once storage | No |
| 4 | SQLite demo has no separate DB account; relies on file permissions | Medium | Medium | Medium | Deploy on PostgreSQL with `grants-postgres.sql` account | No (illustrative script only) |
| 5 | HTTP only in demo; no TLS, no password reset flow | Medium | Medium | Medium | Terminate TLS, set `COOKIE_SECURE=1`, add token-based reset | No (flag implemented) |
| 6 | CSRF | Medium | Medium | Low | SameSite=Strict + per-session token | Yes |

| 7 | Concurrent role or course changes may race authorization checks | Low | High | Medium | Transactional authorization checks and concurrency tests | No |
| 8 | Local demo credentials are public | High if deployed | High | High | Use unique credentials and exclude demo seed from production | No |
