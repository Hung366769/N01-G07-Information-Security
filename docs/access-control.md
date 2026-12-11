# Task 2 - Access-control policy

## Matrix (A = allow, D = deny, S = scope-restricted)
| Resource / operation | Student | Lecturer | Registrar | Auditor | Administrator |
|---|---|---|---|---|---|
| View own profile / enrolment / grades | A | N/A | N/A | N/A | N/A |
| Update own contact info | A (own only) | D | A | D | D |
| View another student's profile | D | S: enrolled in an assigned course | A | D | D |
| View another student's grades | D | S: assigned courses only | A | D | D |
| Create / update student record | D | D | A | D | D |
| Manage enrolment | D | D | A | D | D |
| View course roster | D | S: assigned course | A | D | D |
| Create / modify grade | **D** | S: assigned course only | **D** | D | D |
| Read audit logs / ACL configuration | D | D | D | A (read-only) | D |
| Modify audit logs | D | D | D | D | D (append-only by design) |
| Create / disable users | D | D | D | D | A |
| Assign / remove roles | D | D | D | D | A (not for self) |

Prohibited explicitly: registrar-only or admin-only users writing grades; auditor writing anything; student reading other students' records; admin reading academic data without a separately granted role.

## Explanation (max. 2 pages)
**Default deny.** Roles map to named permissions (`ROLE_PERMS` in `app.py`). Each endpoint requires a permission; anything not granted returns 401/403 and is changed nowhere. Unknown roles grant nothing.

**Least privilege.** Each role has the minimum permissions for its duties. SQLite uses OS file permissions and triggers, not database accounts. The PostgreSQL grants example is a proposed migration, not an enforced control.

**Separation of duties.** The person who maintains enrolment (registrar) cannot change grades; the person who changes grades (lecturer) cannot create users; the administrator who assigns roles cannot read grades and cannot change their own roles; the auditor who reads logs cannot change data.

**Role conflicts.** `auditor` is exclusive: it cannot be combined with any other role, so the reviewer cannot simultaneously hold operational roles (rejected with 409 and logged).

**Multiple roles.** A user's effective permissions are the union of their roles' permissions (checked per request from the DB). "Separately authorized" administrators are those who also hold an academic role; scope restrictions of each role still apply.

**Ownership and assignment checks.** Ownership: the `students.user_id` of the session user must equal the requested student. Assignment: `courses.lecturer_user_id` must equal the session user for roster/grade operations, and lecturer student access additionally requires an enrolment row in one of their courses. Checks run on the server for every object ID; failures write a `*_rejected` audit event.
