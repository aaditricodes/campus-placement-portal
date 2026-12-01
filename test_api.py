"""End-to-end API tests for the Campus Placement Cell backend."""

from __future__ import annotations

import http.cookiejar
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import db  # noqa: E402
import server  # noqa: E402


class ApiClient:
    """Minimal HTTP client with cookie jar for testing the live server."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies))

    def request(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict | str]:
        data = None
        headers = {}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with self.opener.open(req) as resp:
                raw = resp.read().decode("utf-8")
                ctype = resp.headers.get("Content-Type", "")
                if "application/json" in ctype:
                    return resp.status, json.loads(raw)
                return resp.status, raw
        except urllib.error.HTTPError as err:
            try:
                raw = err.read().decode("utf-8")
                try:
                    return err.code, json.loads(raw)
                except json.JSONDecodeError:
                    return err.code, raw
            finally:
                err.close()


class CampusPlacementApiTests(unittest.TestCase):
    """Verifies auth, RBAC privacy, CRUD, and persistence against SQLite."""

    def setUp(self) -> None:
        os.environ["CPC_QUIET_LOGS"] = "1"
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_placement.db")
        self.httpd = server.create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            teacher_passcode="teacher123",
        )
        host, port = self.httpd.server_address
        self.base_url = f"http://{host}:{port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.tmpdir.cleanup()

    def test_static_index_and_health(self) -> None:
        client = ApiClient(self.base_url)
        status, health = client.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(health, {"ok": True})

        status, html = client.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Campus Placement Cell Portal", html)

    def test_unauthenticated_access_blocked(self) -> None:
        client = ApiClient(self.base_url)
        status, me = client.request("GET", "/api/auth/me")
        self.assertEqual(status, 200)
        self.assertEqual(me, {"authenticated": False})

        status, _ = client.request("GET", "/api/teacher/students")
        self.assertEqual(status, 401)

        status, _ = client.request(
            "POST",
            "/api/student/placements",
            {"company": "Acme", "role": "Dev", "packageLpa": 10, "joiningDate": "2026-07-01"},
        )
        self.assertEqual(status, 401)

    def test_student_login_privacy_and_placement_flow(self) -> None:
        student_client = ApiClient(self.base_url)

        # Bad PIN fails
        status, _ = student_client.request(
            "POST", "/api/auth/student/login", {"rollNo": "CS2026001", "pin": "9999"}
        )
        self.assertEqual(status, 401)

        # Valid login succeeds and hides privateNotes + pin_hash
        status, payload = student_client.request(
            "POST", "/api/auth/student/login", {"rollNo": "cs2026001", "pin": "1234"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["role"], "student")
        stu = payload["student"]
        self.assertEqual(stu["rollNo"], "CS2026001")
        self.assertNotIn("privateNotes", stu)
        self.assertNotIn("pin", stu)
        self.assertNotIn("pin_hash", stu)

        # Student cannot access teacher directory
        status, _ = student_client.request("GET", "/api/teacher/students")
        self.assertEqual(status, 403)

        # Session persists via /api/auth/me
        status, me = student_client.request("GET", "/api/auth/me")
        self.assertEqual(status, 200)
        self.assertTrue(me["authenticated"])
        self.assertEqual(me["role"], "student")

        # Student reports a new placement
        status, added = student_client.request(
            "POST",
            "/api/student/placements",
            {
                "company": "Stripe",
                "role": "Backend Engineer",
                "packageLpa": 34.5,
                "joiningDate": "2026-08-10",
                "employmentType": "Full-Time",
                "jobStatus": "Offer Accepted",
                "location": "Bengaluru",
            },
        )
        self.assertEqual(status, 201)
        placements = added["student"]["placements"]
        self.assertEqual(placements[0]["company"], "Stripe")
        self.assertFalse(placements[0]["verifiedByTeacher"])
        self.assertTrue(placements[0]["isCurrent"])

        # Switch current job back to plc_101
        status, switched = student_client.request(
            "PUT", "/api/student/placements/plc_101/current", {}
        )
        self.assertEqual(status, 200)
        current_ids = [p["id"] for p in switched["student"]["placements"] if p["isCurrent"]]
        self.assertEqual(current_ids, ["plc_101"])

        # Cannot switch someone else's placement
        status, _ = student_client.request("PUT", "/api/student/placements/plc_201/current", {})
        self.assertEqual(status, 404)

        # Logout revokes cookie session
        status, _ = student_client.request("POST", "/api/auth/logout", {})
        self.assertEqual(status, 200)
        status, me_after = student_client.request("GET", "/api/auth/me")
        self.assertEqual(me_after, {"authenticated": False})

    def test_student_registration_validation_and_persistence(self) -> None:
        client = ApiClient(self.base_url)

        # Duplicate rollNo rejected
        status, _ = client.request(
            "POST",
            "/api/auth/student/register",
            {
                "name": "Duplicate",
                "rollNo": "CS2026001",
                "email": "dup@college.edu",
                "phone": "1234567890",
                "department": "CSE",
                "gradYear": "2026",
                "cgpa": 8.0,
                "skills": ["Python"],
                "pin": "5678",
            },
        )
        self.assertEqual(status, 409)

        # Valid registration succeeds
        status, reg = client.request(
            "POST",
            "/api/auth/student/register",
            {
                "name": "Neha Kapoor",
                "rollNo": "cs2026099",
                "email": "neha@college.edu",
                "phone": "+91 98765 43210",
                "department": "CSE",
                "gradYear": "2026",
                "cgpa": 9.1,
                "skills": ["Python", "SQL"],
                "resumeUrl": "https://github.com/neha",
                "pin": "4321",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(reg["student"]["rollNo"], "CS2026099")
        self.assertFalse(reg["student"]["verified"])

        # PIN is stored hashed in SQLite, not plaintext
        with db.open_db(self.db_path) as conn:
            row = conn.execute(
                "SELECT pin_hash FROM students WHERE roll_no = 'CS2026099'"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertNotEqual(row["pin_hash"], "4321")
            self.assertTrue(db.verify_pin("4321", row["pin_hash"]))

    def test_teacher_crud_verify_and_reset(self) -> None:
        teacher = ApiClient(self.base_url)

        # Wrong passcode fails
        status, _ = teacher.request("POST", "/api/auth/teacher/login", {"passcode": "wrong"})
        self.assertEqual(status, 401)

        # Correct passcode succeeds
        status, _ = teacher.request("POST", "/api/auth/teacher/login", {"passcode": "teacher123"})
        self.assertEqual(status, 200)

        # List students includes privateNotes
        status, listing = teacher.request("GET", "/api/teacher/students")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing["students"]), 5)
        self.assertIn("privateNotes", listing["students"][0])

        # Toggle verification on Ananya (stu_cs005 starts unverified)
        status, toggled = teacher.request("PATCH", "/api/teacher/students/stu_cs005/verify", {})
        self.assertEqual(status, 200)
        self.assertTrue(toggled["student"]["verified"])

        # Add new student via Teacher portal
        status, created = teacher.request(
            "POST",
            "/api/teacher/students",
            {
                "name": "Vikram Rao",
                "rollNo": "EE2026010",
                "email": "vikram@college.edu",
                "phone": "9998887776",
                "department": "EEE",
                "gradYear": "2026",
                "cgpa": 8.35,
                "skills": ["MATLAB", "Power Systems"],
                "pin": "2468",
            },
        )
        self.assertEqual(status, 201)
        new_id = created["student"]["id"]
        self.assertTrue(created["student"]["verified"])

        # Edit student and verify placement
        status, edited = teacher.request(
            "PUT",
            f"/api/teacher/students/{new_id}",
            {
                "name": "Vikram Rao",
                "rollNo": "EE2026010",
                "email": "vikram@college.edu",
                "phone": "9998887776",
                "department": "EEE",
                "gradYear": "2026",
                "cgpa": 8.40,
                "skills": ["MATLAB", "Power Systems", "Python"],
                "status": "Placed",
                "verified": True,
                "publicFeedback": "Congrats on ABB offer!",
                "privateNotes": "Verified offer letter copy.",
                "placements": [
                    {
                        "company": "ABB",
                        "role": "Electrical Engineer",
                        "packageLpa": 11.2,
                        "joiningDate": "2026-07-20",
                        "employmentType": "Full-Time",
                        "jobStatus": "Offer Accepted",
                        "verifiedByTeacher": True,
                        "addedBy": "Teacher",
                        "isCurrent": True,
                    }
                ],
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(edited["student"]["privateNotes"], "Verified offer letter copy.")
        self.assertEqual(edited["student"]["placements"][0]["company"], "ABB")

        # Delete student
        status, _ = teacher.request("DELETE", f"/api/teacher/students/{new_id}")
        self.assertEqual(status, 200)

        # Reset demo restores 5 students while keeping teacher logged in
        status, reset_res = teacher.request("POST", "/api/teacher/reset-demo", {})
        self.assertEqual(status, 200)
        self.assertEqual(len(reset_res["students"]), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
