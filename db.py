"""SQLite persistence, password/PIN hashing, and domain helpers for the Campus Placement Cell."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import time
from typing import Any, Iterator
from urllib.parse import urlparse

DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "placement_cell.db")

VALID_DEPARTMENTS = {"CSE", "ECE", "IT", "ME", "EEE", "Civil", "Economics", "MBA"}
VALID_STATUSES = {"Looking", "Shortlisted", "Interviewing", "Placed", "Not Eligible"}
VALID_EMPLOYMENT_TYPES = {"Full-Time", "Internship", "PPO", "Off-Campus"}
VALID_JOB_STATUSES = {"Joined", "Offer Accepted", "Upcoming Joining"}

SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000  # 7 days
PBKDF2_ITERATIONS = 100_000

MAX_TEXT_LEN = 200
MAX_LONG_TEXT_LEN = 2000
MAX_URL_LEN = 500
MAX_SKILLS = 30
MAX_PLACEMENTS_PER_STUDENT = 50
EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


class ValidationError(ValueError):
    """Raised when incoming request data fails domain validation."""


class ConflictError(ValueError):
    """Raised when a uniqueness constraint (e.g., roll number) conflicts."""


class NotFoundError(LookupError):
    """Raised when a requested student or placement record does not exist."""


def _now_ms() -> int:
    return int(time.time() * 1000)


def hash_pin(pin: str) -> str:
    """Hash a 4-6 digit student PIN with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{salt.hex()}:{digest.hex()}"


def verify_pin(pin: str, stored_hash: str) -> bool:
    """Verify a student PIN against a stored PBKDF2 salt:hash string."""
    try:
        salt_hex, digest_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except (ValueError, TypeError):
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return hmac.compare_digest(candidate, expected)


def hash_token(token: str) -> str:
    """Hash a session token with SHA-256 for storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_connection(db_path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with row access by column name and foreign keys enabled."""
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def open_db(db_path: str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    """Context manager that commits/rolls back a transaction and always closes the connection."""
    conn = get_connection(db_path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _demo_students_seed() -> list[dict[str, Any]]:
    now = _now_ms()
    day = 86_400_000
    return [
        {
            "id": "stu_cs001",
            "name": "Aarav Sharma",
            "rollNo": "CS2026001",
            "pin": "1234",
            "email": "aarav.sharma@college.edu",
            "phone": "+91 98230 44120",
            "department": "CSE",
            "gradYear": "2026",
            "cgpa": 9.24,
            "skills": ["Java", "Spring Boot", "React", "SQL", "System Design"],
            "resumeUrl": "https://github.com/aarav-sharma-dev",
            "status": "Placed",
            "verified": True,
            "publicFeedback": (
                "Congratulations on securing the Microsoft SDE offer! "
                "Please upload your signed joining confirmation before June."
            ),
            "privateNotes": "Top 2% of CSE batch. Converted summer internship into PPO.",
            "createdAt": now - day * 20,
            "placements": [
                {
                    "id": "plc_101",
                    "company": "Microsoft",
                    "role": "Software Development Engineer",
                    "packageLpa": 28.5,
                    "joiningDate": "2026-07-15",
                    "employmentType": "PPO",
                    "location": "Hyderabad",
                    "jobStatus": "Offer Accepted",
                    "offerLink": "https://drive.google.com/file/d/sample-msft-offer",
                    "notes": "Converted from Summer 2025 internship.",
                    "verifiedByTeacher": True,
                    "addedBy": "Teacher",
                    "isCurrent": True,
                    "createdAt": now - day * 10,
                },
                {
                    "id": "plc_100",
                    "company": "Microsoft",
                    "role": "SWE Summer Intern",
                    "packageLpa": 12.0,
                    "joiningDate": "2025-05-12",
                    "employmentType": "Internship",
                    "location": "Hyderabad",
                    "jobStatus": "Joined",
                    "offerLink": "",
                    "notes": "10-week summer internship in Azure team.",
                    "verifiedByTeacher": True,
                    "addedBy": "Teacher",
                    "isCurrent": False,
                    "createdAt": now - day * 180,
                },
            ],
        },
        {
            "id": "stu_ec002",
            "name": "Priya Nair",
            "rollNo": "EC2026002",
            "pin": "1234",
            "email": "priya.nair@college.edu",
            "phone": "+91 94471 22904",
            "department": "ECE",
            "gradYear": "2026",
            "cgpa": 8.48,
            "skills": ["Embedded C", "Verilog", "VLSI", "Python", "MATLAB"],
            "resumeUrl": "https://linkedin.com/in/priya-nair-ece",
            "status": "Looking",
            "verified": True,
            "publicFeedback": "Your profile is verified and eligible for upcoming Qualcomm and Texas Instruments drives.",
            "privateNotes": "Strong core VLSI fundamentals. Recommend for hardware panel.",
            "createdAt": now - day * 15,
            "placements": [],
        },
        {
            "id": "stu_it003",
            "name": "Rohan Kulkarni",
            "rollNo": "IT2026003",
            "pin": "1234",
            "email": "rohan.kulkarni@college.edu",
            "phone": "+91 97651 88219",
            "department": "IT",
            "gradYear": "2026",
            "cgpa": 8.72,
            "skills": ["Python", "Node.js", "React", "PostgreSQL", "Docker"],
            "resumeUrl": "https://github.com/rohan-kulkarni",
            "status": "Placed",
            "verified": True,
            "publicFeedback": "Great work on your off-campus offer! The Placement Cell will verify your submitted job details shortly.",
            "privateNotes": "Student reported a new off-campus job at Atlassian. Need to verify offer letter.",
            "createdAt": now - day * 12,
            "placements": [
                {
                    "id": "plc_201",
                    "company": "Atlassian",
                    "role": "Associate Software Engineer",
                    "packageLpa": 22.0,
                    "joiningDate": "2026-08-01",
                    "employmentType": "Off-Campus",
                    "location": "Bengaluru (Remote-first)",
                    "jobStatus": "Joined",
                    "offerLink": "https://drive.google.com/file/d/sample-atlassian",
                    "notes": "Joined off-campus after 3 technical rounds.",
                    "verifiedByTeacher": False,
                    "addedBy": "Student",
                    "isCurrent": True,
                    "createdAt": now - day * 1,
                }
            ],
        },
        {
            "id": "stu_me004",
            "name": "Kabir Verma",
            "rollNo": "ME2026004",
            "pin": "1234",
            "email": "kabir.verma@college.edu",
            "phone": "+91 98112 73645",
            "department": "ME",
            "gradYear": "2026",
            "cgpa": 8.15,
            "skills": ["AutoCAD", "SolidWorks", "ANSYS", "EV Powertrains"],
            "resumeUrl": "",
            "status": "Placed",
            "verified": True,
            "publicFeedback": "Offer letter verified. Best wishes for your role at Tata Motors!",
            "privateNotes": "Core mechanical placement via Day-1 campus drive.",
            "createdAt": now - day * 10,
            "placements": [
                {
                    "id": "plc_301",
                    "company": "Tata Motors",
                    "role": "Graduate Engineer Trainee",
                    "packageLpa": 9.5,
                    "joiningDate": "2026-07-01",
                    "employmentType": "Full-Time",
                    "location": "Pune",
                    "jobStatus": "Offer Accepted",
                    "offerLink": "",
                    "notes": "EV Design & Testing division.",
                    "verifiedByTeacher": True,
                    "addedBy": "Teacher",
                    "isCurrent": True,
                    "createdAt": now - day * 8,
                }
            ],
        },
        {
            "id": "stu_cs005",
            "name": "Ananya Deshmukh",
            "rollNo": "CS2026005",
            "pin": "1234",
            "email": "ananya.d@college.edu",
            "phone": "+91 99002 51833",
            "department": "CSE",
            "gradYear": "2026",
            "cgpa": 8.91,
            "skills": ["C++", "Python", "Machine Learning", "SQL"],
            "resumeUrl": "https://github.com/ananya-ml",
            "status": "Shortlisted",
            "verified": False,
            "publicFeedback": "Please submit your 6th semester marksheet for profile verification.",
            "privateNotes": "Shortlisted for Deloitte Analytics interview next week.",
            "createdAt": now - day * 5,
            "placements": [],
        },
    ]


def _seed_demo_records(conn: sqlite3.Connection) -> None:
    for stu in _demo_students_seed():
        conn.execute(
            """
            INSERT INTO students (
                id, name, roll_no, pin_hash, email, phone, department, grad_year,
                cgpa, skills_json, resume_url, status, verified,
                public_feedback, private_notes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                stu["id"],
                stu["name"],
                stu["rollNo"].upper(),
                hash_pin(stu["pin"]),
                stu["email"],
                stu["phone"],
                stu["department"],
                stu["gradYear"],
                float(stu["cgpa"]),
                json.dumps(stu["skills"]),
                stu["resumeUrl"],
                stu["status"],
                1 if stu["verified"] else 0,
                stu["publicFeedback"],
                stu["privateNotes"],
                stu["createdAt"],
            ),
        )
        for plc in stu["placements"]:
            conn.execute(
                """
                INSERT INTO placements (
                    id, student_id, company, role, package_lpa, joining_date,
                    employment_type, location, job_status, offer_link, notes,
                    verified_by_teacher, added_by, is_current, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    plc["id"],
                    stu["id"],
                    plc["company"],
                    plc["role"],
                    float(plc["packageLpa"]),
                    plc["joiningDate"],
                    plc["employmentType"],
                    plc["location"],
                    plc["jobStatus"],
                    plc["offerLink"],
                    plc["notes"],
                    1 if plc["verifiedByTeacher"] else 0,
                    plc["addedBy"],
                    1 if plc["isCurrent"] else 0,
                    plc["createdAt"],
                ),
            )


def init_db(db_path: str = DEFAULT_DB_PATH, seed_demo: bool = False) -> None:
    """Create database tables if missing; optionally seed demo students when the table is empty."""
    parent = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(parent, exist_ok=True)
    with open_db(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS students (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                roll_no TEXT NOT NULL UNIQUE,
                pin_hash TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL,
                department TEXT NOT NULL,
                grad_year TEXT NOT NULL,
                cgpa REAL NOT NULL,
                skills_json TEXT NOT NULL,
                resume_url TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Looking',
                verified INTEGER NOT NULL DEFAULT 0,
                public_feedback TEXT NOT NULL DEFAULT '',
                private_notes TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS placements (
                id TEXT PRIMARY KEY,
                student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
                company TEXT NOT NULL,
                role TEXT NOT NULL,
                package_lpa REAL NOT NULL,
                joining_date TEXT NOT NULL,
                employment_type TEXT NOT NULL,
                location TEXT NOT NULL DEFAULT '',
                job_status TEXT NOT NULL,
                offer_link TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                verified_by_teacher INTEGER NOT NULL DEFAULT 0,
                added_by TEXT NOT NULL,
                is_current INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                student_id TEXT REFERENCES students(id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_placements_student ON placements(student_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
            """
        )
        count = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0]
        if count == 0 and seed_demo:
            _seed_demo_records(conn)


def _serialize_placement(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "company": row["company"],
        "role": row["role"],
        "packageLpa": round(float(row["package_lpa"]), 2),
        "joiningDate": row["joining_date"],
        "employmentType": row["employment_type"],
        "location": row["location"],
        "jobStatus": row["job_status"],
        "offerLink": row["offer_link"],
        "notes": row["notes"],
        "verifiedByTeacher": bool(row["verified_by_teacher"]),
        "addedBy": row["added_by"],
        "isCurrent": bool(row["is_current"]),
        "createdAt": int(row["created_at"]),
    }


def _serialize_student(
    row: sqlite3.Row,
    placement_rows: list[sqlite3.Row],
    include_private: bool = False,
) -> dict[str, Any]:
    try:
        skills = json.loads(row["skills_json"])
        if not isinstance(skills, list):
            skills = []
    except json.JSONDecodeError:
        skills = []

    data: dict[str, Any] = {
        "id": row["id"],
        "name": row["name"],
        "rollNo": row["roll_no"],
        "email": row["email"],
        "phone": row["phone"],
        "department": row["department"],
        "gradYear": row["grad_year"],
        "cgpa": round(float(row["cgpa"]), 2),
        "skills": skills,
        "resumeUrl": row["resume_url"],
        "status": row["status"],
        "verified": bool(row["verified"]),
        "publicFeedback": row["public_feedback"],
        "placements": [_serialize_placement(p) for p in placement_rows],
        "createdAt": int(row["created_at"]),
    }
    if include_private:
        data["privateNotes"] = row["private_notes"]
    return data


def _normalize_skills(raw_skills: Any) -> list[str]:
    if isinstance(raw_skills, list):
        items = [str(x).strip() for x in raw_skills if isinstance(x, (str, int, float)) and str(x).strip()]
    elif isinstance(raw_skills, str):
        items = [x.strip() for x in raw_skills.split(",") if x.strip()]
    else:
        items = []
    if any(len(x) > MAX_TEXT_LEN for x in items):
        raise ValidationError("A skill name is too long.")
    return items


def _clean_text(data: dict[str, Any], key: str, default: str = "", max_len: int = MAX_TEXT_LEN) -> str:
    """Read a string field, rejecting non-string values and over-long input."""
    value = data.get(key, default)
    if value is None:
        value = default
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise ValidationError(f"Invalid value for {key}.")
    text = str(value).strip()
    if len(text) > max_len:
        raise ValidationError(f"{key} is too long (maximum {max_len} characters).")
    return text


def _clean_url(data: dict[str, Any], key: str) -> str:
    """Allow only empty or http(s) URLs so stored links can never be javascript: or data: URIs."""
    url = _clean_text(data, key, max_len=MAX_URL_LEN)
    if not url:
        return ""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValidationError("Links must start with http:// or https://.")
    return url


def _finite_number(value: Any) -> float | None:
    """Convert to a finite float, or return None (rejects NaN, Infinity, bools and junk)."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _validate_student_fields(data: dict[str, Any], require_pin: bool = True) -> dict[str, Any]:
    name = _clean_text(data, "name")
    roll_no = _clean_text(data, "rollNo", max_len=40).upper()
    email = _clean_text(data, "email")
    phone = _clean_text(data, "phone", max_len=40)
    department = _clean_text(data, "department", max_len=40)
    grad_year = _clean_text(data, "gradYear", "2026", max_len=4) or "2026"
    skills = _normalize_skills(data.get("skills"))
    resume_url = _clean_url(data, "resumeUrl")

    if not name or not roll_no or not email or not phone or not department or not skills:
        raise ValidationError("Please fill in all required fields marked with *.")
    if department not in VALID_DEPARTMENTS:
        raise ValidationError("Invalid department selected.")
    if not EMAIL_RE.fullmatch(email):
        raise ValidationError("Please enter a valid email address.")
    if not re.fullmatch(r"\d{4}", grad_year):
        raise ValidationError("Graduation year must be a 4-digit year.")
    if len(skills) > MAX_SKILLS:
        raise ValidationError(f"Please list at most {MAX_SKILLS} skills.")

    cgpa = _finite_number(data.get("cgpa"))
    if cgpa is None or cgpa < 0 or cgpa > 10:
        raise ValidationError("CGPA must be a valid number between 0.0 and 10.0.")

    pin = _clean_text(data, "pin", max_len=20)
    if require_pin:
        if not re.fullmatch(r"\d{4,6}", pin):
            raise ValidationError("Personal Access PIN must be 4 to 6 numeric digits.")

    status = _clean_text(data, "status", "Looking", max_len=40) or "Looking"
    if status not in VALID_STATUSES:
        raise ValidationError("Invalid placement status.")

    return {
        "name": name,
        "rollNo": roll_no,
        "email": email,
        "phone": phone,
        "department": department,
        "gradYear": grad_year,
        "cgpa": round(cgpa, 2),
        "skills": skills,
        "resumeUrl": resume_url,
        "pin": pin,
        "status": status,
    }


def _validate_placement_fields(data: dict[str, Any]) -> dict[str, Any]:
    company = _clean_text(data, "company")
    role = _clean_text(data, "role")
    joining_date = _clean_text(data, "joiningDate", max_len=10)
    employment_type = _clean_text(data, "employmentType", "Full-Time", max_len=40) or "Full-Time"
    job_status = _clean_text(data, "jobStatus", "Joined", max_len=40) or "Joined"
    location = _clean_text(data, "location")
    offer_link = _clean_url(data, "offerLink")
    notes = _clean_text(data, "notes", max_len=MAX_LONG_TEXT_LEN)

    package_lpa = _finite_number(data.get("packageLpa"))

    if not company or not role or package_lpa is None or package_lpa <= 0 or not joining_date:
        raise ValidationError("Please provide a valid Company Name, Job Role, Package (LPA > 0), and Joining Date.")
    if package_lpa > 10_000:
        raise ValidationError("Package (LPA) is unrealistically large.")
    if not DATE_RE.fullmatch(joining_date):
        raise ValidationError("Joining Date must be in YYYY-MM-DD format.")
    try:
        time.strptime(joining_date, "%Y-%m-%d")
    except ValueError:
        raise ValidationError("Joining Date is not a valid calendar date.")
    if employment_type not in VALID_EMPLOYMENT_TYPES:
        raise ValidationError("Invalid employment type.")
    if job_status not in VALID_JOB_STATUSES:
        raise ValidationError("Invalid job status.")

    return {
        "company": company,
        "role": role,
        "packageLpa": round(package_lpa, 2),
        "joiningDate": joining_date,
        "employmentType": employment_type,
        "location": location,
        "jobStatus": job_status,
        "offerLink": offer_link,
        "notes": notes,
    }


def _placement_id_taken(conn: sqlite3.Connection, placement_id: str) -> bool:
    return conn.execute("SELECT 1 FROM placements WHERE id = ?", (placement_id,)).fetchone() is not None


def _safe_int(value: Any, default: int) -> int:
    number = _finite_number(value)
    return int(number) if number is not None and number > 0 else default


def create_session(conn: sqlite3.Connection, role: str, student_id: str | None = None) -> str:
    """Create a new opaque session token and persist its SHA-256 hash."""
    raw_token = secrets.token_urlsafe(32)
    now = _now_ms()
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
    conn.execute(
        "INSERT INTO sessions (token_hash, role, student_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        (hash_token(raw_token), role, student_id, now, now + SESSION_TTL_MS),
    )
    return raw_token


def get_session(conn: sqlite3.Connection, raw_token: str | None) -> dict[str, Any] | None:
    """Look up an active session by raw token, returning None if missing or expired."""
    if not raw_token:
        return None
    now = _now_ms()
    token_hash = hash_token(raw_token)
    row = conn.execute(
        "SELECT role, student_id, expires_at FROM sessions WHERE token_hash = ?",
        (token_hash,),
    ).fetchone()
    if row is None:
        return None
    if int(row["expires_at"]) <= now:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        return None
    return {"role": row["role"], "studentId": row["student_id"]}


def delete_session(conn: sqlite3.Connection, raw_token: str | None) -> None:
    """Revoke a session token if present."""
    if not raw_token:
        return
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw_token),))


def authenticate_student(conn: sqlite3.Connection, roll_no: str, pin: str) -> dict[str, Any] | None:
    """Validate roll number + PIN and return sanitized student profile on success."""
    pin = pin.strip()
    if not re.fullmatch(r"\d{4,6}", pin) or not roll_no.strip() or len(roll_no) > 40:
        return None
    row = conn.execute(
        "SELECT * FROM students WHERE roll_no = ?",
        (roll_no.strip().upper(),),
    ).fetchone()
    if row is None or not verify_pin(pin, row["pin_hash"]):
        return None
    placements = conn.execute(
        "SELECT * FROM placements WHERE student_id = ? ORDER BY is_current DESC, created_at DESC",
        (row["id"],),
    ).fetchall()
    return _serialize_student(row, placements, include_private=False)


def get_student_by_id(
    conn: sqlite3.Connection,
    student_id: str,
    include_private: bool = False,
) -> dict[str, Any] | None:
    """Fetch a single student record with placements."""
    row = conn.execute("SELECT * FROM students WHERE id = ?", (student_id,)).fetchone()
    if row is None:
        return None
    placements = conn.execute(
        "SELECT * FROM placements WHERE student_id = ? ORDER BY is_current DESC, created_at DESC",
        (student_id,),
    ).fetchall()
    return _serialize_student(row, placements, include_private=include_private)


def list_students(conn: sqlite3.Connection, include_private: bool = True) -> list[dict[str, Any]]:
    """Return all students ordered newest-first with their nested placement records."""
    student_rows = conn.execute("SELECT * FROM students ORDER BY created_at DESC").fetchall()
    placement_rows = conn.execute(
        "SELECT * FROM placements ORDER BY is_current DESC, created_at DESC"
    ).fetchall()
    grouped: dict[str, list[sqlite3.Row]] = {}
    for plc in placement_rows:
        grouped.setdefault(plc["student_id"], []).append(plc)
    return [
        _serialize_student(s, grouped.get(s["id"], []), include_private=include_private)
        for s in student_rows
    ]


def create_student(
    conn: sqlite3.Connection,
    data: dict[str, Any],
    verified: bool = False,
) -> dict[str, Any]:
    """Register or create a new student record."""
    cleaned = _validate_student_fields(data, require_pin=True)
    existing = conn.execute(
        "SELECT id FROM students WHERE roll_no = ?",
        (cleaned["rollNo"],),
    ).fetchone()
    if existing is not None:
        raise ConflictError(f'Roll Number "{cleaned["rollNo"]}" is already registered.')

    student_id = f"stu_{_now_ms()}_{secrets.token_hex(3)}"
    created_at = _now_ms()
    conn.execute(
        """
        INSERT INTO students (
            id, name, roll_no, pin_hash, email, phone, department, grad_year,
            cgpa, skills_json, resume_url, status, verified,
            public_feedback, private_notes, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?)
        """,
        (
            student_id,
            cleaned["name"],
            cleaned["rollNo"],
            hash_pin(cleaned["pin"]),
            cleaned["email"],
            cleaned["phone"],
            cleaned["department"],
            cleaned["gradYear"],
            cleaned["cgpa"],
            json.dumps(cleaned["skills"]),
            cleaned["resumeUrl"],
            "Looking",
            1 if verified else 0,
            created_at,
        ),
    )
    created = get_student_by_id(conn, student_id, include_private=verified)
    assert created is not None
    return created


def add_student_placement(
    conn: sqlite3.Connection,
    student_id: str,
    data: dict[str, Any],
    added_by: str = "Student",
    verified_by_teacher: bool = False,
) -> dict[str, Any]:
    """Append a new placement for a student, mark it current, and set status to Placed."""
    student_row = conn.execute("SELECT id FROM students WHERE id = ?", (student_id,)).fetchone()
    if student_row is None:
        raise NotFoundError("Student record not found.")

    cleaned = _validate_placement_fields(data)
    conn.execute("UPDATE placements SET is_current = 0 WHERE student_id = ?", (student_id,))

    plc_id = f"plc_{_now_ms()}_{secrets.token_hex(3)}"
    conn.execute(
        """
        INSERT INTO placements (
            id, student_id, company, role, package_lpa, joining_date,
            employment_type, location, job_status, offer_link, notes,
            verified_by_teacher, added_by, is_current, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            plc_id,
            student_id,
            cleaned["company"],
            cleaned["role"],
            cleaned["packageLpa"],
            cleaned["joiningDate"],
            cleaned["employmentType"],
            cleaned["location"],
            cleaned["jobStatus"],
            cleaned["offerLink"],
            cleaned["notes"],
            1 if verified_by_teacher else 0,
            added_by,
            _now_ms(),
        ),
    )
    conn.execute("UPDATE students SET status = 'Placed' WHERE id = ?", (student_id,))
    updated = get_student_by_id(conn, student_id, include_private=False)
    assert updated is not None
    return updated


def set_current_placement(
    conn: sqlite3.Connection,
    student_id: str,
    placement_id: str,
) -> dict[str, Any]:
    """Mark one of a student's placements as their current active job."""
    row = conn.execute(
        "SELECT id FROM placements WHERE id = ? AND student_id = ?",
        (placement_id, student_id),
    ).fetchone()
    if row is None:
        raise NotFoundError("Placement record not found for this student.")

    conn.execute("UPDATE placements SET is_current = 0 WHERE student_id = ?", (student_id,))
    conn.execute(
        "UPDATE placements SET is_current = 1 WHERE id = ? AND student_id = ?",
        (placement_id, student_id),
    )
    updated = get_student_by_id(conn, student_id, include_private=False)
    assert updated is not None
    return updated


def toggle_student_verified(conn: sqlite3.Connection, student_id: str) -> dict[str, Any]:
    """Toggle profile verification status for a student."""
    row = conn.execute("SELECT verified FROM students WHERE id = ?", (student_id,)).fetchone()
    if row is None:
        raise NotFoundError("Student record not found.")
    new_val = 0 if row["verified"] else 1
    conn.execute("UPDATE students SET verified = ? WHERE id = ?", (new_val, student_id))
    updated = get_student_by_id(conn, student_id, include_private=True)
    assert updated is not None
    return updated


def update_student_full(
    conn: sqlite3.Connection,
    student_id: str,
    data: dict[str, Any],
) -> dict[str, Any]:
    """Update student profile, notes, and full placements list (Teacher action)."""
    existing = conn.execute("SELECT id FROM students WHERE id = ?", (student_id,)).fetchone()
    if existing is None:
        raise NotFoundError("Student record not found.")

    cleaned = _validate_student_fields(data, require_pin=False)
    conflict = conn.execute(
        "SELECT id FROM students WHERE roll_no = ? AND id != ?",
        (cleaned["rollNo"], student_id),
    ).fetchone()
    if conflict is not None:
        raise ConflictError(f'Another student already uses Roll Number "{cleaned["rollNo"]}".')

    raw_placements = data.get("placements", [])
    if not isinstance(raw_placements, list):
        raise ValidationError("Placements must be a list.")

    if len(raw_placements) > MAX_PLACEMENTS_PER_STUDENT:
        raise ValidationError(f"A student can have at most {MAX_PLACEMENTS_PER_STUDENT} placements.")

    owned_ids = {
        r["id"] for r in conn.execute("SELECT id FROM placements WHERE student_id = ?", (student_id,))
    }
    seen_ids: set[str] = set()
    normalized_placements: list[dict[str, Any]] = []
    for item in raw_placements:
        if not isinstance(item, dict):
            raise ValidationError("Each placement entry must be an object.")
        p_clean = _validate_placement_fields(item)
        plc_id = _clean_text(item, "id", max_len=80)
        # Never trust a client-supplied id that belongs to someone else or repeats within this request.
        if not plc_id or plc_id in seen_ids or (plc_id not in owned_ids and _placement_id_taken(conn, plc_id)):
            plc_id = f"plc_{_now_ms()}_{secrets.token_hex(3)}"
        seen_ids.add(plc_id)
        added_by = _clean_text(item, "addedBy", "Teacher", max_len=20) or "Teacher"
        if added_by not in {"Student", "Teacher"}:
            added_by = "Teacher"
        normalized_placements.append(
            {
                **p_clean,
                "id": plc_id,
                "verifiedByTeacher": bool(item.get("verifiedByTeacher", False)),
                "addedBy": added_by,
                "isCurrent": bool(item.get("isCurrent", False)),
                "createdAt": _safe_int(item.get("createdAt"), _now_ms()),
            }
        )

    if normalized_placements and not any(p["isCurrent"] for p in normalized_placements):
        normalized_placements[0]["isCurrent"] = True
    elif normalized_placements:
        found_current = False
        for p in normalized_placements:
            if p["isCurrent"] and not found_current:
                found_current = True
            else:
                p["isCurrent"] = False

    verified = 1 if data.get("verified") else 0
    public_feedback = str(data.get("publicFeedback", "")).strip()
    private_notes = str(data.get("privateNotes", "")).strip()

    conn.execute(
        """
        UPDATE students
        SET name = ?, roll_no = ?, email = ?, phone = ?, department = ?,
            grad_year = ?, cgpa = ?, skills_json = ?, resume_url = ?,
            status = ?, verified = ?, public_feedback = ?, private_notes = ?
        WHERE id = ?
        """,
        (
            cleaned["name"],
            cleaned["rollNo"],
            cleaned["email"],
            cleaned["phone"],
            cleaned["department"],
            cleaned["gradYear"],
            cleaned["cgpa"],
            json.dumps(cleaned["skills"]),
            cleaned["resumeUrl"],
            cleaned["status"],
            verified,
            public_feedback,
            private_notes,
            student_id,
        ),
    )

    conn.execute("DELETE FROM placements WHERE student_id = ?", (student_id,))
    for p in normalized_placements:
        conn.execute(
            """
            INSERT INTO placements (
                id, student_id, company, role, package_lpa, joining_date,
                employment_type, location, job_status, offer_link, notes,
                verified_by_teacher, added_by, is_current, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                p["id"],
                student_id,
                p["company"],
                p["role"],
                p["packageLpa"],
                p["joiningDate"],
                p["employmentType"],
                p["location"],
                p["jobStatus"],
                p["offerLink"],
                p["notes"],
                1 if p["verifiedByTeacher"] else 0,
                p["addedBy"],
                1 if p["isCurrent"] else 0,
                p["createdAt"],
            ),
        )

    updated = get_student_by_id(conn, student_id, include_private=True)
    assert updated is not None
    return updated


def delete_student(conn: sqlite3.Connection, student_id: str) -> None:
    """Delete a student and cascade-delete placements and sessions."""
    cur = conn.execute("DELETE FROM students WHERE id = ?", (student_id,))
    if cur.rowcount == 0:
        raise NotFoundError("Student record not found.")