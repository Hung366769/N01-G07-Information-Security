"""Security test-suite. Run from the project root:  pytest tests -v"""
import sqlite3
import pytest
from conftest import PASSWORDS

GENERIC = "Invalid username or password"


# ---------------- Authentication (T01-T05) ----------------
def test_T01_login_success(ctx):
    """Correct username and password -> login succeeds (200)"""
    r = ctx.client().post("/login", json={"username": "stu1", "password": PASSWORDS["stu1"]})
    assert r.status_code == 200 and "csrf_token" in r.get_json()

def test_T02_wrong_password_generic_message(ctx):
    """Incorrect password and unknown user -> 401 with identical generic message"""
    c = ctx.client()
    r1 = c.post("/login", json={"username": "stu1", "password": "wrong-password"})
    r2 = c.post("/login", json={"username": "no_such_user", "password": "wrong-password"})
    assert r1.status_code == r2.status_code == 401
    assert r1.get_json() == r2.get_json() == {"error": GENERIC}

def test_T03_disabled_account_rejected(ctx):
    """Disabled account with the correct password -> login fails, same generic message"""
    r = ctx.client().post("/login", json={"username": "disabled1", "password": PASSWORDS["disabled1"]})
    assert r.status_code == 401 and r.get_json()["error"] == GENERIC

def test_T04_session_invalid_after_logout(ctx):
    """Reuse of a session cookie after logout -> 401"""
    c = ctx.client("stu1")
    old = c.get_cookie("sid").value
    assert c.post("/logout", headers=ctx.h(c)).status_code == 200
    c2 = ctx.app.test_client()
    c2.set_cookie("sid", old)
    assert c2.get("/me").status_code == 401

def test_T05_no_plaintext_passwords(ctx):
    """Inspect user table -> only salted PBKDF2 hashes, no plaintext"""
    rows = ctx.sql("SELECT username, password_hash FROM users")
    assert rows
    for user, h in rows:
        assert h.startswith("pbkdf2:sha256:")
        assert PASSWORDS[user] not in h

# ---------------- Authorization (T06-T17) ----------------
def test_T06_student_views_own_grade(ctx):
    """Student views own grade -> allowed"""
    c = ctx.client("stu1")
    r = c.get("/students/1/grades")
    assert r.status_code == 200 and r.get_json()[0]["score"] == 8.5

def test_T07_student_idor_rejected(ctx):
    """Student changes record identifier to another student -> 403"""
    c = ctx.client("stu1")
    assert c.get("/students/2/grades").status_code == 403
    assert c.get("/students/2").status_code == 403
    assert c.get("/students/2/page").status_code == 403
    assert c.patch("/students/2/contact", json={"email": "x@y.zz", "phone": "1"}, headers=ctx.h(c)).status_code == 403

def test_T08_student_cannot_modify_grade(ctx):
    """Student submits grade-modification request directly -> 403, grade unchanged"""
    c = ctx.client("stu1")
    assert c.put("/courses/1/grades/1", json={"score": 10}, headers=ctx.h(c)).status_code == 403
    assert ctx.sql("SELECT score FROM grades WHERE student_id=1 AND course_id=1") == [(8.5,)]

def test_T09_lecturer_views_assigned_roster(ctx):
    """Lecturer views assigned course roster -> allowed"""
    c = ctx.client("lect1")
    r = c.get("/courses/1/roster")
    assert r.status_code == 200 and {s["id"] for s in r.get_json()} == {1, 2}

def test_T10_lecturer_modifies_assigned_grade_logged(ctx):
    """Lecturer modifies grade in assigned course -> allowed and logged"""
    c = ctx.client("lect1")
    assert c.put("/courses/1/grades/1", json={"score": 9.0}, headers=ctx.h(c)).status_code == 200
    assert ctx.sql("SELECT score FROM grades WHERE student_id=1 AND course_id=1") == [(9.0,)]
    assert ("grade_modify", "course:1/student:1", "success") in ctx.log_events()

def test_T11_lecturer_unassigned_course_rejected(ctx):
    """Lecturer modifies grade in unassigned course -> 403 and unchanged"""
    c = ctx.client("lect1")
    assert c.put("/courses/2/grades/3", json={"score": 10}, headers=ctx.h(c)).status_code == 403
    assert ctx.sql("SELECT score FROM grades WHERE student_id=3 AND course_id=2") == [(6.5,)]
    assert c.get("/courses/2/roster").status_code == 403

def test_T12_registrar_creates_enrollment(ctx):
    """Registrar creates enrollment -> allowed"""
    c = ctx.client("reg1")
    assert c.post("/enrollments", json={"student_id": 1, "course_id": 2}, headers=ctx.h(c)).status_code == 201

def test_T13_registrar_cannot_modify_grade(ctx):
    """Registrar modifies grade -> rejected, but may view grades"""
    c = ctx.client("reg1")
    assert c.get("/students/1/grades").status_code == 200
    assert c.put("/courses/1/grades/1", json={"score": 10}, headers=ctx.h(c)).status_code == 403
    assert ctx.sql("SELECT score FROM grades WHERE student_id=1 AND course_id=1") == [(8.5,)]

def test_T14_auditor_reads_logs(ctx):
    """Auditor reads logs -> allowed"""
    c = ctx.client("aud1")
    r = c.get("/audit-logs")
    assert r.status_code == 200 and any(e["event_type"] == "login" for e in r.get_json())
    assert c.get("/access-control").status_code == 200

def test_T15_auditor_cannot_modify_student(ctx):
    """Auditor modifies a student record -> rejected"""
    c = ctx.client("aud1")
    assert c.patch("/students/1/contact", json={"email": "a@b.cc", "phone": "1"}, headers=ctx.h(c)).status_code == 403
    assert c.post("/students", json={"full_name": "X", "student_code": "ABCD1", "email": "a@b.cc"}, headers=ctx.h(c)).status_code == 403
    assert c.get("/students/1").status_code == 403

def test_T16_admin_assigns_role_logged(ctx):
    """Administrator assigns a role -> allowed and logged"""
    c = ctx.client("admin1")
    assert c.post("/admin/users/8/roles", json={"role": "lecturer"}, headers=ctx.h(c)).status_code == 200
    assert ("role_assign", "user:stu3/role:lecturer", "success") in ctx.log_events()

def test_T17_admin_cannot_view_grades(ctx):
    """Administrator views grades without another role -> rejected"""
    c = ctx.client("admin1")
    assert c.get("/students/1/grades").status_code == 403
    assert c.get("/students/1").status_code == 403
    assert c.put("/courses/1/grades/1", json={"score": 1}, headers=ctx.h(c)).status_code == 403

# ---------------- Injection / input validation (T18-T19, T21) ----------------
def test_T18_sql_injection_login_and_search(ctx):
    """SQL injection strings in login and search -> no access, no DB error"""
    c = ctx.client()
    for payload in ["' OR '1'='1", "admin1' --", "'; DROP TABLE users; --"]:
        r = c.post("/login", json={"username": payload, "password": payload})
        assert r.status_code == 401 and r.get_json()["error"] == GENERIC
    assert ctx.sql("SELECT COUNT(*) FROM users") == [(9,)]
    reg = ctx.client("reg1")
    r = reg.get("/students/search?q=' OR 1=1 --")
    assert r.status_code == 200 and r.get_json() == []
    assert reg.get("/students/search?q=%25").get_json() == []       # wildcard is escaped

def test_T19_stored_xss_is_encoded(ctx):
    """Script input is stored and displayed -> output is HTML-encoded, script does not execute"""
    reg = ctx.client("reg1")
    payload = "<script>alert(1)</script>"
    r = reg.post("/students", json={"full_name": payload, "student_code": "XSS0001", "email": "x@y.zz"}, headers=ctx.h(reg))
    sid = r.get_json()["id"]
    html = reg.get(f"/students/{sid}/page").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html

# ---------------- Audit logging (T20, T22) ----------------
def test_T20_rejected_action_in_audit_log(ctx):
    """Rejected privileged action appears in audit log"""
    c = ctx.client("lect1")
    c.put("/courses/2/grades/3", json={"score": 10}, headers=ctx.h(c))
    c.get("/students/3")
    a = ctx.client("aud1")
    events = {(e["event_type"], e["target"], e["result"], e["actor"]) for e in a.get("/audit-logs").get_json()}
    assert ("grade_modify_rejected", "course:2/student:3", "rejected", "lect1") in events
    assert ("record_access_rejected", "student:3", "rejected", "lect1") in events

def test_T21_input_validation_rejects_bad_data(ctx):
    """Out-of-range score, bad email and bad username are rejected with 400"""
    l = ctx.client("lect1")
    for bad in [11, -1, "abc", None, float("nan")]:
        assert l.put("/courses/1/grades/1", json={"score": bad}, headers=ctx.h(l)).status_code == 400
    s = ctx.client("stu1")
    assert s.patch("/students/1/contact", json={"email": "<b>x", "phone": "1"}, headers=ctx.h(s)).status_code == 400
    a = ctx.client("admin1")
    assert a.post("/admin/users", json={"username": "A B", "password": "longenoughpw1", "roles": []}, headers=ctx.h(a)).status_code == 400
    assert a.post("/admin/users", json={"username": "okuser", "password": "short", "roles": []}, headers=ctx.h(a)).status_code == 400

def test_T22_audit_log_complete_and_append_only(ctx):
    """Required events are logged; audit rows cannot be updated or deleted"""
    ctx.client().post("/login", json={"username": "stu1", "password": "bad"})
    c = ctx.client("stu1"); c.post("/logout", headers=ctx.h(c))
    a = ctx.client("admin1")
    a.post("/admin/users", json={"username": "newuser", "password": "longenoughpw1", "roles": ["student"]}, headers=ctx.h(a))
    a.post("/admin/users/9/disable", headers=ctx.h(a))
    a.delete("/admin/users/8/roles/student", headers=ctx.h(a))
    got = {e[0] for e in ctx.log_events()}
    assert {"login", "logout", "user_create", "user_disable", "role_remove"} <= got
    con = sqlite3.connect(ctx.path)
    for q in ["UPDATE audit_logs SET result='success'", "DELETE FROM audit_logs"]:
        with pytest.raises(sqlite3.DatabaseError):
            con.execute(q)
    con.close()

# ---------------- Original tests (T23+) ----------------
def test_T23_unauthenticated_requests_rejected(ctx):
    """No session -> 401 on every protected endpoint"""
    c = ctx.client()
    for path in ["/me", "/students/1", "/students/1/grades", "/courses/1/roster", "/audit-logs", "/access-control"]:
        assert c.get(path).status_code == 401, path

def test_T24_csrf_token_required(ctx):
    """State-changing request without CSRF token -> 403 and data unchanged"""
    c = ctx.client("lect1")
    assert c.put("/courses/1/grades/1", json={"score": 10}).status_code == 403
    assert c.put("/courses/1/grades/1", json={"score": 10}, headers={"X-CSRF-Token": "forged"}).status_code == 403
    assert ctx.sql("SELECT score FROM grades WHERE student_id=1 AND course_id=1") == [(8.5,)]

def test_T25_admin_cannot_self_escalate(ctx):
    """Administrator cannot change own roles (separation of duties) -> rejected and logged"""
    c = ctx.client("admin1")
    assert c.post("/admin/users/1/roles", json={"role": "registrar"}, headers=ctx.h(c)).status_code == 403
    assert ("role_assign", "user:admin1/role:registrar", "rejected") in ctx.log_events()

def test_T26_auditor_role_is_exclusive(ctx):
    """Role conflict: auditor cannot be combined with another role"""
    c = ctx.client("admin1")
    assert c.post("/admin/users/6/roles", json={"role": "auditor"}, headers=ctx.h(c)).status_code == 409
    assert c.post("/admin/users/5/roles", json={"role": "lecturer"}, headers=ctx.h(c)).status_code == 409

def test_T27_admin_with_registrar_role_can_view_grades(ctx):
    """Multiple roles: permissions are the union, so separately-authorized admin can view (not modify) grades"""
    root = ctx.client("admin1")
    root.post("/admin/users", json={"username": "dual1", "password": "longenoughpw1", "roles": ["administrator", "registrar"]}, headers=ctx.h(root))
    c = ctx.app.test_client()
    r = c.post("/login", json={"username": "dual1", "password": "longenoughpw1"})
    assert c.get("/students/1/grades").status_code == 200
    assert c.put("/courses/1/grades/1", json={"score": 1}, headers={"X-CSRF-Token": r.get_json()["csrf_token"]}).status_code == 403

def test_T28_lecturer_cannot_view_non_enrolled_student(ctx):
    """Record-level scope: lecturer sees only students enrolled in assigned courses"""
    c = ctx.client("lect1")
    assert c.get("/students/1").status_code == 200
    assert c.get("/students/3").status_code == 403
    assert [g["code"] for g in c.get("/students/2/grades").get_json()] == ["CS101"]   # CS102 grade hidden

def test_T29_disabling_user_kills_live_session(ctx):
    """Disabling an account invalidates its existing sessions"""
    s = ctx.client("stu2")
    a = ctx.client("admin1")
    assert a.post("/admin/users/7/disable", headers=ctx.h(a)).status_code == 200
    assert s.get("/me").status_code == 401

def test_T30_audit_log_has_no_secrets(ctx):
    """Logs never contain passwords or session tokens"""
    c = ctx.client("stu1")
    tok = c.get_cookie("sid").value
    ctx.client().post("/login", json={"username": "stu1", "password": "Super-Secret-Guess-1"})
    dump = " ".join(str(r) for r in ctx.sql("SELECT * FROM audit_logs"))
    assert tok not in dump and "Super-Secret-Guess-1" not in dump and PASSWORDS["stu1"] not in dump
    assert ctx.sql("SELECT token_hash FROM sessions")[0][0] != tok          # tokens stored hashed

def test_T31_errors_do_not_leak_internals(ctx):
    """404/405/500 pages expose no stack trace, SQL or configuration"""
    from app import create_app
    app = create_app(ctx.path)
    @app.get("/boom")
    def boom():
        raise RuntimeError("SELECT * FROM secret; password=hunter2")
    c = app.test_client()
    c.post("/login", json={"username": "stu1", "password": PASSWORDS["stu1"]})
    r500 = c.get("/boom")
    assert r500.status_code == 500
    bodies = [c.get("/nope").get_data(as_text=True), c.delete("/me").get_data(as_text=True), r500.get_data(as_text=True)]
    for b in bodies:
        assert "Traceback" not in b and "SELECT" not in b and "hunter2" not in b and ".db" not in b

# Regression tests for the revised implementation; run locally before submission.
def test_T32_enrollment_scope(ctx):
    """Student sees own enrollments but not another student's."""
    c = ctx.client('stu1')
    assert c.get('/students/1/enrollments').status_code == 200
    assert c.get('/students/2/enrollments').status_code == 403

def test_T33_registrar_update(ctx):
    """Registrar can update profile; student cannot use registrar endpoint."""
    d = dict(full_name='Updated Name', student_code='ST001', email='a@b.co', phone='123')
    c = ctx.client('reg1')
    assert c.patch('/students/1', json=d, headers=ctx.h(c)).status_code == 200
    c = ctx.client('stu1')
    assert c.patch('/students/1', json=d, headers=ctx.h(c)).status_code == 403

def test_T34_malformed_json(ctx):
    """Non-object JSON and nested roles are handled without server error."""
    assert ctx.client().post('/login', json=['x']).status_code == 401
    c = ctx.client('admin1')
    assert c.post('/admin/users', json={'username':'newuser','password':'Demo-password!','roles':[{}]}, headers=ctx.h(c)).status_code == 400

def test_T35_grade_rejection_logged(ctx):
    """Invalid grade and missing CSRF token both generate rejection events."""
    c = ctx.client('lect1')
    assert c.put('/courses/1/grades/1', json={'score':True}, headers=ctx.h(c)).status_code == 400
    assert c.put('/courses/1/grades/1', json={'score':9}).status_code == 403
    assert sum(e[0]=='grade_modify_rejected' for e in ctx.log_events()) == 2

def test_T36_unenroll_preserves_grades(ctx):
    """Registrar cannot delete enrollment with an existing grade."""
    c = ctx.client('reg1')
    assert c.delete('/enrollments/1/1', headers=ctx.h(c)).status_code == 409
    assert c.post('/enrollments', json={'student_id':1,'course_id':2}, headers=ctx.h(c)).status_code == 201
    assert c.delete('/enrollments/1/2', headers=ctx.h(c)).status_code == 200

def test_T37_lecturer_grade_scope(ctx):
    """Lecturer cannot request grades of a student outside assigned courses."""
    assert ctx.client('lect1').get('/students/3/grades').status_code == 403
