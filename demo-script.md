# Demonstration script (7 minutes 40 seconds)

Class: N01 | Group: G07

- Member A: Phạm Lê Anh Khôi - 523K0010 — Threat modeling and access-control design
- Member B: Nguyễn Huy Hùng - 523K0007 — Authentication, authorization and implementation
- Member C: Ngô Thượng Tông - 523K0028 — Database security, testing and audit logging
Use a fresh demo database and the browser console at http://127.0.0.1:5000/. Demo credentials are in README. Logout between roles. Do not show passwords or tokens in evidence.

| Time | Speaker | Action and narration |
|---|---|---|
| 0:00–0:45 | A | Introduce group, five roles and trust boundaries. |
| 0:45–1:30 | B | Login as stu1; GET /students/1/grades. Explain ownership. |
| 1:30–2:10 | B | GET /students/2/grades (403); PUT /courses/1/grades/1 with {"score":10} (403). |
| 2:10–3:00 | B | Logout; login lect1. PUT /courses/1/grades/1 with {"score":9} (200); GET /students/1/grades confirms change. |
| 3:00–3:45 | B | PUT /courses/2/grades/3 with {"score":10} (403). Explain course scope. |
| 3:45–4:30 | C | PUT /courses/1/grades/1 with {"score":11} (400). Explain validation. |
| 4:30–5:20 | C | Logout; login aud1; GET /audit-logs. Show successful and rejected grade events. |
| 5:20–6:30 | C | Show actual pytest output and hashed password records (mask most of each hash); explain SQLite limitation. |
| 6:30–7:40 | All | Each member states actual contribution; summarize remaining risks. |

All 37 automated tests passed locally. Rehearse the video steps before recording; the unassigned-course and invalid-score browser steps have not been manually evidenced in this session. Use a separate fresh demo database, not the existing evidence database.
