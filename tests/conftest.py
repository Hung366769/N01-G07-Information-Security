import os, sys, sqlite3
import pytest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "source"))
from app import create_app          # noqa: E402
from init_db import init_db         # noqa: E402

PASSWORDS = {"admin1": "Admin-Demo-2026!", "lect1": "Lect1-Demo-2026!", "lect2": "Lect2-Demo-2026!",
             "reg1": "Reg1-Demo-2026!", "aud1": "Aud1-Demo-2026!", "stu1": "Stu1-Demo-2026!",
             "stu2": "Stu2-Demo-2026!", "stu3": "Stu3-Demo-2026!", "disabled1": "Dis1-Demo-2026!"}


class Ctx:
    def __init__(self, path):
        self.path = path
        self.app = create_app(path)
        self.app.testing = False          # exercise the real error handlers

    def client(self, user=None):
        c = self.app.test_client()
        c.csrf = None
        if user:
            r = c.post("/login", json={"username": user, "password": PASSWORDS[user]})
            assert r.status_code == 200, f"login failed for {user}"
            c.csrf = r.get_json()["csrf_token"]
        return c

    def h(self, c):
        return {"X-CSRF-Token": c.csrf}

    def sql(self, q, args=()):
        con = sqlite3.connect(self.path)
        try:
            return con.execute(q, args).fetchall()
        finally:
            con.close()

    def log_events(self):
        return [(r[0], r[1], r[2]) for r in self.sql("SELECT event_type,target,result FROM audit_logs")]


@pytest.fixture
def ctx(tmp_path):
    p = str(tmp_path / "t.db")
    init_db(p)
    return Ctx(p)


# ---- collect results for evidence/test-results.md ----
RESULTS = []

@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    out = yield
    rep = out.get_result()
    if rep.when == "call" or (rep.when == "setup" and rep.failed):
        RESULTS.append((item.name, (item.function.__doc__ or "").strip(), "PASS" if rep.passed else "FAIL"))

def pytest_sessionfinish(session, exitstatus):
    d = os.path.join(os.path.dirname(__file__), "..", "evidence")
    os.makedirs(d, exist_ok=True)
    lines = ["# Automated test results", "", "| Test | Description / expected result | Actual | Status |", "|---|---|---|---|"]
    for name, doc, st in RESULTS:
        actual = "Matches expected result" if st == "PASS" else "Deviates from expected result"
        lines.append(f"| {name.split('_')[1] if name.startswith('test_T') else name} | {doc} | {actual} | {st} |")
    lines += ["", f"Total: {len(RESULTS)}, passed: {sum(r[2]=='PASS' for r in RESULTS)}"]
    open(os.path.join(d, "test-results.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
