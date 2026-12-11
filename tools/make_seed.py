"""Generates database/seed-data.sql with PBKDF2 hashes of DEMO-ONLY passwords."""
import os
from werkzeug.security import generate_password_hash

USERS = [  # username, demo password, active, roles
 ("admin1", "Admin-Demo-2026!", 1, ["administrator"]),
 ("lect1",  "Lect1-Demo-2026!", 1, ["lecturer"]),
 ("lect2",  "Lect2-Demo-2026!", 1, ["lecturer"]),
 ("reg1",   "Reg1-Demo-2026!",  1, ["registrar"]),
 ("aud1",   "Aud1-Demo-2026!",  1, ["auditor"]),
 ("stu1",   "Stu1-Demo-2026!",  1, ["student"]),
 ("stu2",   "Stu2-Demo-2026!",  1, ["student"]),
 ("stu3",   "Stu3-Demo-2026!",  1, ["student"]),
 ("disabled1", "Dis1-Demo-2026!", 0, ["student"]),
]
out = ["PRAGMA foreign_keys = ON;"]
for i, (u, pw, act, roles) in enumerate(USERS, 1):
    h = generate_password_hash(pw, method="pbkdf2:sha256:600000")
    out.append(f"INSERT INTO users(id,username,password_hash,is_active) VALUES ({i},'{u}','{h}',{act});")
    for r in roles:
        out.append(f"INSERT INTO user_roles(user_id,role_id) SELECT {i}, id FROM roles WHERE name='{r}';")
out += [
 "INSERT INTO students(id,user_id,student_code,full_name,email,phone) VALUES (1,6,'523K0001','Nguyen Van An','an@example.edu','0900000001');",
 "INSERT INTO students(id,user_id,student_code,full_name,email,phone) VALUES (2,7,'523K0002','Tran Thi Binh','binh@example.edu','0900000002');",
 "INSERT INTO students(id,user_id,student_code,full_name,email,phone) VALUES (3,8,'523K0003','Le Van Cuong','cuong@example.edu','0900000003');",
 "INSERT INTO courses(id,code,name,lecturer_user_id) VALUES (1,'CS101','Intro to Programming',2);",
 "INSERT INTO courses(id,code,name,lecturer_user_id) VALUES (2,'CS102','Data Structures',3);",
 "INSERT INTO enrollments(student_id,course_id) VALUES (1,1),(2,1),(2,2),(3,2);",
 "INSERT INTO grades(student_id,course_id,score,updated_by) VALUES (1,1,8.5,2),(2,1,7.0,2),(2,2,9.0,3),(3,2,6.5,3);",
]
path = os.path.join(os.path.dirname(__file__), "..", "database", "seed-data.sql")
open(path, "w").write("\n".join(out) + "\n")
print("wrote", os.path.abspath(path))
