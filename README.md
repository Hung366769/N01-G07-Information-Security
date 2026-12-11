# Secure University Records System

Class: N01 | Group: G07

- Member A: Phạm Lê Anh Khôi - 523K0010 — Threat modeling and access-control design
- Member B: Nguyễn Huy Hùng - 523K0007 — Authentication, authorization and implementation
- Member C: Ngô Thượng Tông - 523K0028 — Database security, testing and audit logging

Flask + SQLite implementation of role-based access control for the IS group assignment 2026-2027.

## Run
```bash
pip install -r source/requirements.txt
cd source
python init_db.py            # builds records.db from ../database/schema.sql + seed-data.sql
python app.py                # http://127.0.0.1:5000
```
Configuration comes from environment variables (only public demo credentials are included):
`RECORDS_DB` (database path), `COOKIE_SECURE=1` (set when served over HTTPS).

## Demo accounts (demo data only; change before any real use)
| User | Role | Password |
|---|---|---|
| admin1 | administrator | Admin-Demo-2026! |
| lect1 / lect2 | lecturer (CS101 / CS102) | Lect1-Demo-2026! / Lect2-Demo-2026! |
| reg1 | registrar | Reg1-Demo-2026! |
| aud1 | auditor | Aud1-Demo-2026! |
| stu1, stu2, stu3 | student | Stu1/2/3-Demo-2026! |
| disabled1 | disabled student | Dis1-Demo-2026! |

Regenerate seed hashes with `python tools/make_seed.py`.

## Try it
```bash
curl -c jar -X POST localhost:5000/login -H 'Content-Type: application/json' \
     -d '{"username":"lect1","password":"Lect1-Demo-2026!"}'      # returns csrf_token
curl -b jar -X PUT localhost:5000/courses/1/grades/1 -H 'Content-Type: application/json' \
     -H 'X-CSRF-Token: <token>' -d '{"score": 9}'
```

## Tests
```bash
python -m pytest tests -v     # 37 tests; writes evidence/test-results.md
```
T01-T20 are the mandatory tests; T21-T31 are original tests; T32-T37 are new regression tests. Verified on Windows on 11 December 2026: 37 passed in 16.67 seconds (Python 3.15.2, Flask 3.1.3, pytest 9.2.0). Original evidence is preserved separately. See evidence/verified-test-results.md.

## Layout
`source/` app - `database/` schema, seed, least-privilege grants example - `tests/` - `evidence/` - `docs/` threat model, access-control policy, remaining risks.

## Revised endpoints
- GET /students/{id}/enrollments (own student or registrar)
- PATCH /students/{id} (registrar; full_name, student_code, email, phone)
- DELETE /enrollments/{student_id}/{course_id} (registrar; only if no grade exists)

Initialization refuses to overwrite an existing database. Back up or choose a new path before resetting. SQLite is a local demo; PostgreSQL grants are illustrative and require migration.

## Browser demo
Open http://127.0.0.1:5000/ after starting the server. Use the request console to enter an API path, method and JSON body. Login first; the console attaches the CSRF token. Do not expose this demo to the internet.
