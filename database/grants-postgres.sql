-- Least-privilege DB account for PostgreSQL/MySQL deployments (the demo uses SQLite,
-- which has no accounts; there the file is protected by OS permissions + triggers).
CREATE ROLE records_app LOGIN PASSWORD :'app_password';   -- supply at deploy time, never commit
GRANT SELECT, INSERT, UPDATE ON users, students, grades, user_roles, enrollments, sessions TO records_app;
GRANT DELETE ON user_roles, sessions TO records_app;
GRANT SELECT ON courses, roles TO records_app;
GRANT SELECT, INSERT ON audit_logs TO records_app;        -- no UPDATE/DELETE: append-only
REVOKE ALL ON SCHEMA public FROM PUBLIC;                  -- no DDL rights
