"""Secure University Records System (Flask + SQLite)."""
import hashlib, os, re, secrets, sqlite3, time
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, g, jsonify, make_response, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

SESSION_TTL = 1800
PBKDF2 = "pbkdf2:sha256:600000"
DUMMY_HASH = generate_password_hash("dummy-password-for-timing", method=PBKDF2)

# ---- Access-control policy: default deny; a permission must be granted by a role ----
ROLE_PERMS = {
    "student":       {"profile:read_own", "grades:read_own", "contact:update_own"},
    "lecturer":      {"roster:read_assigned", "grades:read_assigned", "grades:write_assigned"},
    "registrar":     {"student:read", "student:create", "student:update", "enrollment:manage", "grades:read"},
    "auditor":       {"audit:read", "acl:read"},
    "administrator": {"user:manage", "role:manage"},
}
EXCLUSIVE_ROLES = {"auditor"}          # separation of duties: auditor cannot hold other roles
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s<>]{1,64}@[^@\s<>]{1,128}\.[^@\s<>]{2,}$")
PHONE_RE = re.compile(r"^[0-9+ ()-]{0,20}$")
CODE_RE = re.compile(r"^[A-Za-z0-9]{4,20}$")


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 65536
    app.config["DB_PATH"] = db_path or os.environ.get("RECORDS_DB", "records.db")
    app.config["COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"

    # ---------------- database ----------------
    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DB_PATH"])
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
            g.db.execute("PRAGMA recursive_triggers = ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_):
        con = g.pop("db", None)
        if con is not None:
            con.close()

    def audit(event, target, result, details="", actor=None):
        who = actor or (g.user["username"] if g.get("user") else "anonymous")
        db().execute(
            "INSERT INTO audit_logs(ts,actor,event_type,target,result,details) VALUES (?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), who, event, target, result, details[:300]))
        db().commit()

    # ---------------- helpers ----------------
    def err(status, msg):
        return jsonify(error=msg), status

    def payload():
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    def load_user():
        tok = request.cookies.get("sid")
        if not tok:
            return None
        h = hashlib.sha256(tok.encode()).hexdigest()
        row = db().execute(
            "SELECT s.csrf, s.expires_at, u.id, u.username, u.is_active FROM sessions s "
            "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", (h,)).fetchone()
        if not row or row["expires_at"] < time.time() or not row["is_active"]:
            return None
        roles = {r["name"] for r in db().execute(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ?", (row["id"],))}
        return {"id": row["id"], "username": row["username"], "roles": roles, "csrf": row["csrf"]}

    def perms_of(user):
        return set().union(*(ROLE_PERMS.get(r, set()) for r in user["roles"])) if user["roles"] else set()

    def has(perm):
        return perm in perms_of(g.user)

    def protected(*required_perms, event="access_denied"):
        """Server-side authz: authenticated + CSRF (unsafe methods) + at least one required permission."""
        def deco(fn):
            @wraps(fn)
            def wrapper(*a, **kw):
                g.user = load_user()
                if not g.user:
                    return err(401, "Authentication required")
                if request.method not in ("GET", "HEAD") and \
                        not secrets.compare_digest(request.headers.get("X-CSRF-Token", ""), g.user["csrf"]):
                    audit(event, request.path, "rejected", "invalid CSRF token")
                    return err(403, "Invalid CSRF token")
                if required_perms and not any(has(p) for p in required_perms):
                    audit(event, request.path, "rejected", f"missing permission, method={request.method}")
                    return err(403, "Forbidden")
                return fn(*a, **kw)
            return wrapper
        return deco

    def own_student_id():
        r = db().execute("SELECT id FROM students WHERE user_id = ?", (g.user["id"],)).fetchone()
        return r["id"] if r else None

    def lecturer_teaches(course_id):
        r = db().execute("SELECT 1 FROM courses WHERE id = ? AND lecturer_user_id = ?",
                         (course_id, g.user["id"])).fetchone()
        return r is not None

    def can_view_student(sid):
        if has("student:read"):
            return True
        if has("profile:read_own") and own_student_id() == sid:
            return True
        if has("roster:read_assigned"):
            return db().execute(
                "SELECT 1 FROM enrollments e JOIN courses c ON c.id = e.course_id "
                "WHERE e.student_id = ? AND c.lecturer_user_id = ?", (sid, g.user["id"])).fetchone() is not None
        return False

    def reject_record(sid):
        audit("record_access_rejected", f"student:{sid}", "rejected", "not owner / not authorized for record")
        return err(403, "Forbidden")

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'"
        return resp

    @app.get("/")
    def index():
        return render_template("index.html")

    # ---------------- authentication ----------------
    @app.post("/login")
    def login():
        data = payload()
        username, password = str(data.get("username", ""))[:64], str(data.get("password", ""))[:256]
        row = db().execute("SELECT id, password_hash, is_active FROM users WHERE username = ?", (username,)).fetchone()
        ok = check_password_hash(row["password_hash"] if row else DUMMY_HASH, password)  # equalise timing
        if not (row and ok and row["is_active"]):
            reason = "unknown user or bad password" if not (row and ok) else "account disabled"
            audit("login", "user:unknown" if not row else f"user:{username}", "failure", reason, actor="anonymous")
            return err(401, "Invalid username or password")        # identical for all failures
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        db().execute("INSERT INTO sessions(token_hash,user_id,csrf,expires_at) VALUES (?,?,?,?)",
                     (hashlib.sha256(token.encode()).hexdigest(), row["id"], csrf, time.time() + SESSION_TTL))
        audit("login", f"user:{username}", "success", actor=username)
        resp = make_response(jsonify(message="ok", csrf_token=csrf))
        resp.set_cookie("sid", token, httponly=True, samesite="Strict",
                        secure=app.config["COOKIE_SECURE"], max_age=SESSION_TTL)
        return resp

    @app.post("/logout")
    @protected()
    def logout():
        h = hashlib.sha256(request.cookies["sid"].encode()).hexdigest()
        db().execute("DELETE FROM sessions WHERE token_hash = ?", (h,))
        audit("logout", f"user:{g.user['username']}", "success")
        resp = make_response(jsonify(message="logged out"))
        resp.delete_cookie("sid")
        return resp

    @app.get("/me")
    @protected()
    def me():
        return jsonify(username=g.user["username"], roles=sorted(g.user["roles"]))

    # ---------------- student records ----------------
    @app.get("/students/<int:sid>")
    @protected()
    def get_student(sid):
        if not can_view_student(sid):
            return reject_record(sid)
        s = db().execute("SELECT id,student_code,full_name,email,phone FROM students WHERE id = ?", (sid,)).fetchone()
        return jsonify(dict(s)) if s else err(404, "Not found")

    @app.get("/students/<int:sid>/page")
    @protected()
    def student_page(sid):
        if not can_view_student(sid):
            return reject_record(sid)
        s = db().execute("SELECT student_code,full_name,email,phone FROM students WHERE id = ?", (sid,)).fetchone()
        if not s:
            return err(404, "Not found")
        return render_template("student.html", s=s)        # Jinja2 autoescape encodes all output

    @app.get("/students/search")
    @protected("student:read")
    def search_students():
        q = str(request.args.get("q", ""))[:50]
        esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        rows = db().execute(
            "SELECT id,student_code,full_name FROM students WHERE full_name LIKE ? ESCAPE '\\' LIMIT 50",
            (f"%{esc}%",)).fetchall()
        return jsonify([dict(r) for r in rows])

    def validate_contact(data):
        email, phone = data.get("email", ""), data.get("phone", "")
        if not isinstance(email, str) or not isinstance(phone, str):
            return None
        if not EMAIL_RE.fullmatch(email) or not PHONE_RE.fullmatch(phone):
            return None
        return email, phone

    @app.patch("/students/<int:sid>/contact")
    @protected()
    def update_contact(sid):
        allowed = (has("contact:update_own") and own_student_id() == sid) or has("student:update")
        if not allowed:
            return reject_record(sid)
        v = validate_contact(payload())
        if not v:
            return err(400, "Invalid email or phone")
        if not db().execute("SELECT 1 FROM students WHERE id=?", (sid,)).fetchone():
            return err(404, "Not found")
        db().execute("UPDATE students SET email = ?, phone = ? WHERE id = ?", (*v, sid))
        audit("contact_update", f"student:{sid}", "success")
        return jsonify(message="updated")

    @app.post("/students")
    @protected("student:create")
    def create_student():
        d = payload()
        name, code = d.get("full_name", ""), d.get("student_code", "")
        if not isinstance(name, str) or not isinstance(code, str) or (d.get("user_id") is not None and type(d["user_id"]) is not int):
            return err(400, "Invalid input")
        name = name.strip()
        v = validate_contact(d)
        if not (1 <= len(name) <= 100) or not CODE_RE.fullmatch(code) or not v:
            return err(400, "Invalid input")
        try:
            cur = db().execute("INSERT INTO students(user_id,student_code,full_name,email,phone) VALUES (?,?,?,?,?)",
                               (d.get("user_id"), code, name, *v))
            db().commit()
        except sqlite3.IntegrityError:
            return err(409, "Conflict")
        audit("student_create", f"student:{cur.lastrowid}", "success")
        return jsonify(id=cur.lastrowid), 201

    @app.patch("/students/<int:sid>")
    @protected("student:update")
    def update_student(sid):
        d = payload()
        name, code = d.get("full_name"), d.get("student_code")
        v = validate_contact(d)
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 100 or not isinstance(code, str) or not CODE_RE.fullmatch(code) or not v:
            return err(400, "Invalid input")
        try:
            cur = db().execute("UPDATE students SET full_name=?,student_code=?,email=?,phone=? WHERE id=?", (name.strip(),code,*v,sid))
            if not cur.rowcount:
                return err(404, "Not found")
        except sqlite3.IntegrityError:
            return err(409, "Conflict")
        audit("student_update", f"student:{sid}", "success")
        return jsonify(message="updated")

    @app.get("/students/<int:sid>/enrollments")
    @protected()
    def student_enrollments(sid):
        if not (has("student:read") or (has("profile:read_own") and own_student_id() == sid)):
            return reject_record(sid)
        rows = db().execute("SELECT c.id,c.code,c.name FROM enrollments e JOIN courses c ON c.id=e.course_id WHERE e.student_id=?", (sid,)).fetchall()
        return jsonify([dict(r) for r in rows])

    # ---------------- enrollment / roster / grades ----------------
    @app.post("/enrollments")
    @protected("enrollment:manage")
    def enroll():
        d = payload()
        try:
            sid, cid = d["student_id"], d["course_id"]
            if type(sid) is not int or type(cid) is not int:
                raise ValueError
            db().execute("INSERT INTO enrollments(student_id,course_id) VALUES (?,?)", (sid, cid))
            db().commit()
        except (KeyError, ValueError, TypeError):
            return err(400, "Invalid input")
        except sqlite3.IntegrityError:
            return err(409, "Conflict")
        audit("enrollment_create", f"student:{sid}/course:{cid}", "success")
        return jsonify(message="enrolled"), 201

    @app.delete("/enrollments/<int:sid>/<int:cid>")
    @protected("enrollment:manage")
    def unenroll(sid, cid):
        try:
            cur = db().execute("DELETE FROM enrollments WHERE student_id=? AND course_id=?", (sid,cid))
        except sqlite3.IntegrityError:
            return err(409, "Enrollment has a grade")
        if not cur.rowcount:
            return err(404, "Not found")
        audit("enrollment_remove", f"student:{sid}/course:{cid}", "success")
        return jsonify(message="removed")

    @app.get("/courses/<int:cid>/roster")
    @protected()
    def roster(cid):
        if not (has("student:read") or (has("roster:read_assigned") and lecturer_teaches(cid))):
            audit("roster_access_rejected", f"course:{cid}", "rejected")
            return err(403, "Forbidden")
        rows = db().execute("SELECT s.id,s.student_code,s.full_name FROM enrollments e "
                            "JOIN students s ON s.id = e.student_id WHERE e.course_id = ?", (cid,)).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.get("/students/<int:sid>/grades")
    @protected()
    def get_grades(sid):
        q = ("SELECT c.code, g.course_id, g.score FROM grades g JOIN courses c ON c.id = g.course_id "
             "WHERE g.student_id = ?")
        if has("grades:read"):
            rows = db().execute(q, (sid,)).fetchall()
        elif has("grades:read_own") and own_student_id() == sid:
            rows = db().execute(q, (sid,)).fetchall()
        elif has("grades:read_assigned") and can_view_student(sid):
            rows = db().execute(q + " AND c.lecturer_user_id = ?", (sid, g.user["id"])).fetchall()
        else:
            return reject_record(sid)
        return jsonify([dict(r) for r in rows])

    @app.put("/courses/<int:cid>/grades/<int:sid>")
    @protected(event="grade_modify_rejected")
    def put_grade(cid, sid):
        target = f"course:{cid}/student:{sid}"
        if not (has("grades:write_assigned") and lecturer_teaches(cid)):
            audit("grade_modify_rejected", target, "rejected", "not assigned lecturer / role lacks permission")
            return err(403, "Forbidden")
        try:
            raw = payload()["score"]
            if isinstance(raw, bool):
                raise ValueError
            score = float(raw)
            if not (0 <= score <= 10) or score != score:
                raise ValueError
        except (KeyError, ValueError, TypeError):
            audit("grade_modify_rejected", target, "rejected", "invalid score")
            return err(400, "score must be a number between 0 and 10")
        if not db().execute("SELECT 1 FROM enrollments WHERE student_id=? AND course_id=?", (sid, cid)).fetchone():
            audit("grade_modify_rejected", target, "rejected", "not enrolled")
            return err(404, "Student not enrolled in course")
        old = db().execute("SELECT score FROM grades WHERE student_id=? AND course_id=?", (sid, cid)).fetchone()
        db().execute("INSERT INTO grades(student_id,course_id,score,updated_by) VALUES (?,?,?,?) "
                     "ON CONFLICT(student_id,course_id) DO UPDATE SET score=excluded.score, updated_by=excluded.updated_by",
                     (sid, cid, score, g.user["id"]))
        audit("grade_create" if old is None else "grade_modify", target, "success",
              "grade saved")
        return jsonify(message="saved")

    # ---------------- audit & configuration (read-only) ----------------
    @app.get("/audit-logs")
    @protected("audit:read")
    def audit_logs():
        raw = request.args.get("limit", "200")
        limit = min(max(int(raw), 1), 1000) if raw.isdigit() else 200
        rows = db().execute("SELECT id,ts,actor,event_type,target,result,details FROM audit_logs "
                            "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.get("/access-control")
    @protected("acl:read")
    def acl_config():
        assignments = db().execute("SELECT u.username, r.name AS role FROM user_roles ur "
                                   "JOIN users u ON u.id=ur.user_id JOIN roles r ON r.id=ur.role_id").fetchall()
        return jsonify(role_permissions={k: sorted(v) for k, v in ROLE_PERMS.items()},
                       exclusive_roles=sorted(EXCLUSIVE_ROLES), assignments=[dict(a) for a in assignments])

    # ---------------- administration ----------------
    @app.post("/admin/users")
    @protected("user:manage")
    def create_user():
        d = payload()
        username, password, roles = d.get("username", ""), d.get("password", ""), d.get("roles", [])
        if not isinstance(username, str) or not isinstance(password, str):
            return err(400, "Invalid input")
        if not USERNAME_RE.fullmatch(username) or not (10 <= len(password) <= 128) \
                or not isinstance(roles, list) or not all(isinstance(r, str) for r in roles) or not set(roles) <= set(ROLE_PERMS) \
                or (set(roles) & EXCLUSIVE_ROLES and len(set(roles)) > 1):
            return err(400, "Invalid input")
        try:
            cur = db().execute("INSERT INTO users(username,password_hash) VALUES (?,?)",
                               (username, generate_password_hash(password, method=PBKDF2)))
        except sqlite3.IntegrityError:
            return err(409, "Conflict")
        for r in set(roles):
            db().execute("INSERT INTO user_roles SELECT ?, id FROM roles WHERE name = ?", (cur.lastrowid, r))
        for role in sorted(set(roles)):
            db().execute("INSERT INTO audit_logs(ts,actor,event_type,target,result,details) VALUES (?,?,?,?,?,?)", (datetime.now(timezone.utc).isoformat(timespec="seconds"), g.user["username"], "role_assign", f"user:{username}/role:{role}", "success", "initial assignment"))
        audit("user_create", f"user:{username}", "success", f"roles={sorted(set(roles))}")
        return jsonify(id=cur.lastrowid), 201

    @app.post("/admin/users/<int:uid>/disable")
    @protected("user:manage")
    def disable_user(uid):
        u = db().execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
        if not u:
            return err(404, "Not found")
        if uid == g.user["id"]:
            return err(400, "Cannot disable yourself")
        db().execute("UPDATE users SET is_active = 0 WHERE id = ?", (uid,))
        db().execute("DELETE FROM sessions WHERE user_id = ?", (uid,))   # kill live sessions
        audit("user_disable", f"user:{u['username']}", "success")
        return jsonify(message="disabled")

    def role_change(uid, role, add):
        u = db().execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
        if role not in ROLE_PERMS or not u:
            return err(400, "Invalid input")
        event = "role_assign" if add else "role_remove"
        target = f"user:{u['username']}/role:{role}"
        if uid == g.user["id"]:                                    # no self-escalation
            audit(event, target, "rejected", "self role change")
            return err(403, "Forbidden")
        if add:
            current = {r["name"] for r in db().execute(
                "SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=?", (uid,))}
            new = current | {role}
            if new & EXCLUSIVE_ROLES and len(new) > 1:
                audit(event, target, "rejected", "separation-of-duties conflict")
                return err(409, "Role conflict")
            db().execute("INSERT OR IGNORE INTO user_roles SELECT ?, id FROM roles WHERE name = ?", (uid, role))
        else:
            db().execute("DELETE FROM user_roles WHERE user_id=? AND role_id=(SELECT id FROM roles WHERE name=?)", (uid, role))
        audit(event, target, "success")
        return jsonify(message="ok")

    @app.post("/admin/users/<int:uid>/roles")
    @protected("role:manage")
    def assign_role(uid):
        return role_change(uid, str((payload()).get("role", "")), True)

    @app.delete("/admin/users/<int:uid>/roles/<role>")
    @protected("role:manage")
    def remove_role(uid, role):
        return role_change(uid, role, False)

    # ---------------- generic error handlers (no stack traces / SQL / config) ----------------
    @app.errorhandler(404)
    def e404(_): return err(404, "Not found")

    @app.errorhandler(405)
    def e405(_): return err(405, "Method not allowed")

    @app.errorhandler(Exception)
    def e500(e):
        if isinstance(e, HTTPException):
            return err(e.code or 500, e.name)
        app.logger.error("unhandled error: %s", type(e).__name__)   # class only; no query text or secrets
        return err(500, "Internal server error")

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
