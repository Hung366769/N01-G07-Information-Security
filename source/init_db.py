"""Create the SQLite database from database/schema.sql + seed-data.sql.
Usage: python init_db.py [path]   (default: records.db, or $RECORDS_DB)"""
import os, sqlite3, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "database")

def init_db(path, seed=True, force=False):
    if os.path.exists(path):
        if not force:
            raise FileExistsError(f"Database already exists: {path}")
        os.remove(path)
    con = sqlite3.connect(path)
    for name in (["schema.sql", "seed-data.sql"] if seed else ["schema.sql"]):
        con.executescript(open(os.path.join(ROOT, name), encoding="utf-8").read())
    con.commit(); con.close()
    try: os.chmod(path, 0o600)
    except OSError: pass

if __name__ == "__main__":
    p = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("RECORDS_DB", "records.db")
    init_db(p); print("database created:", p)
