"""HTTP server and REST API for the Campus Placement Cell Portal."""

from __future__ import annotations

import hmac
import json
import logging
import os
import re
import sqlite3
import sys
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import db


def load_env_file(path: str) -> None:
    """Load KEY=VALUE pairs from a .env file into os.environ without overriding real env vars."""
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


load_env_file(os.path.join(BASE_DIR, ".env"))

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("placement_cell")

INDEX_PATH = os.path.join(BASE_DIR, "index.html")
SESSION_COOKIE_NAME = "cpc_session"
MAX_BODY_BYTES = 1_048_576  # 1 MB

LOGIN_MAX_FAILURES = 10
LOGIN_WINDOW_SECONDS = 300

KNOWN_INSECURE_PASSCODES = {"teacher123", "changeme", "change-me", "password", "admin"}


def env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def resolve_db_path(raw: str | None) -> str:
    """Resolve DB_PATH; relative values are anchored to the app directory, never the CWD."""
    if not raw:
        return db.DEFAULT_DB_PATH
    return raw if os.path.isabs(raw) else os.path.join(BASE_DIR, raw)


class AppConfig:
    """Server configuration passed into the HTTP handler class."""

    def __init__(
        self,
        db_path: str,
        teacher_passcode: str,
        cookie_secure: bool = False,
        trust_proxy: bool = False,
        cors_origins: frozenset[str] = frozenset(),
        seed_demo: bool = False,
    ) -> None:
        self.db_path = db_path
        self.teacher_passcode = teacher_passcode
        self.cookie_secure = cookie_secure
        self.trust_proxy = trust_proxy
        self.cors_origins = cors_origins
        self.seed_demo = seed_demo


class LoginRateLimiter:
    """In-memory limiter that blocks an address after too many failed sign-ins."""

    def __init__(self, max_failures: int, window_seconds: int) -> None:
        self._max = max_failures
        self._window = window_seconds
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        recent = [t for t in self._failures.get(key, []) if now - t < self._window]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return recent

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key, time.monotonic())) >= self._max

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = time.monotonic()
            recent = self._recent(key, now)
            recent.append(now)
            self._failures[key] = recent

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


class PlacementRequestHandler(BaseHTTPRequestHandler):
    """Handles static page serving and authenticated JSON API endpoints."""

    server_version = "CampusPlacementCell/1.0"
    timeout = 30  # seconds; drops stalled connections so they cannot hold threads forever

    @property
    def config(self) -> AppConfig:
        return self.server.app_config  # type: ignore[attr-defined]

    @property
    def limiter(self) -> LoginRateLimiter:
        return self.server.login_limiter  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("CPC_QUIET_LOGS") == "1":
            return
        log.info("%s - %s", self.address_string(), format % args)

    # ------------------------------------------------------------------
    # Response helpers
    # ------------------------------------------------------------------
    def _client_key(self) -> str:
        if self.config.trust_proxy:
            forwarded = self.headers.get("X-Forwarded-For", "")
            parts = [p.strip() for p in forwarded.split(",") if p.strip()]
            if parts:
                return parts[-1]  # the entry appended by our own proxy
        return self.client_address[0]

    def _is_https(self) -> bool:
        if self.config.cookie_secure:
            return True
        return self.config.trust_proxy and self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        if self._is_https():
            self.send_header("Strict-Transport-Security", "max-age=31536000")

    def _send_cors_headers(self) -> None:
        origin = self.headers.get("Origin")
        if origin and origin in self.config.cors_origins:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self._send_cors_headers()
            for k, v in extra_headers or []:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True  # client went away; nothing more to send

    def _send_error(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    def _read_json_body(self) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return {}
        try:
            length = int(length_header)
        except ValueError:
            raise db.ValidationError("Invalid Content-Length header.")
        if length < 0 or length > MAX_BODY_BYTES:
            raise db.ValidationError("Request payload is too large.")
        if length == 0:
            return {}
        content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if content_type != "application/json":
            raise db.ValidationError("Content-Type must be application/json.")
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            raise db.ValidationError("Malformed JSON request body.")
        if not isinstance(parsed, dict):
            raise db.ValidationError("JSON body must be an object.")
        return parsed

    def _get_session_token(self) -> str | None:
        cookie_header = self.headers.get("Cookie")
        if not cookie_header:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except Exception:  # malformed Cookie header from the client; treat as signed out
            return None
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else None

    def _build_session_cookie(self, token: str, max_age: int | None = None) -> tuple[str, str]:
        if max_age is None:
            max_age = db.SESSION_TTL_MS // 1000
        cross_site = bool(self.config.cors_origins)
        parts = [
            f"{SESSION_COOKIE_NAME}={token}",
            "HttpOnly",
            "Path=/",
            f"SameSite={'None' if cross_site else 'Lax'}",
            f"Max-Age={max_age}",
        ]
        if cross_site or self._is_https():
            parts.append("Secure")
        return ("Set-Cookie", "; ".join(parts))

    def _require_session(self, conn: Any, expected_role: str) -> dict[str, Any] | None:
        session = db.get_session(conn, self._get_session_token())
        if session is None:
            self._send_error(HTTPStatus.UNAUTHORIZED, "Authentication required. Please sign in.")
            return None
        if session["role"] != expected_role:
            self._send_error(HTTPStatus.FORBIDDEN, "You do not have permission to access this resource.")
            return None
        return session

    def _serve_index(self) -> None:
        try:
            with open(INDEX_PATH, "rb") as f:
                content = f.read()
        except OSError:
            self._send_error(HTTPStatus.NOT_FOUND, "index.html not found.")
            return
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    def _handle_exception(self, exc: Exception) -> None:
        if isinstance(exc, db.ValidationError):
            self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
        elif isinstance(exc, (db.ConflictError, sqlite3.IntegrityError)):
            message = str(exc) if isinstance(exc, db.ConflictError) else "That record conflicts with an existing one."
            self._send_error(HTTPStatus.CONFLICT, message)
        elif isinstance(exc, db.NotFoundError):
            self._send_error(HTTPStatus.NOT_FOUND, str(exc))
        elif isinstance(exc, sqlite3.OperationalError):
            log.exception("Database operational error on %s %s", self.command, self.path)
            self._send_error(HTTPStatus.SERVICE_UNAVAILABLE, "The database is busy. Please try again.")
        else:
            log.exception("Unhandled error on %s %s", self.command, self.path)
            self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, "Internal server error.")

    # ------------------------------------------------------------------
    # HTTP Method Dispatchers
    # ------------------------------------------------------------------
    def do_OPTIONS(self) -> None:
        origin = self.headers.get("Origin")
        self.send_response(HTTPStatus.NO_CONTENT)
        if origin and origin in self.config.cors_origins:
            self._send_cors_headers()
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        try:
            if path in ("/", "/index.html"):
                self._serve_index()
                return

            if path == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.end_headers()
                return

            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "demoMode": self.config.seed_demo})
                return

            if path == "/api/auth/me":
                with db.open_db(self.config.db_path) as conn:
                    token = self._get_session_token()
                    session = db.get_session(conn, token)
                    if session is None:
                        self._send_json(HTTPStatus.OK, {"authenticated": False})
                        return
                    if session["role"] == "teacher":
                        self._send_json(HTTPStatus.OK, {"authenticated": True, "role": "teacher"})
                        return
                    student = db.get_student_by_id(conn, session["studentId"], include_private=False)
                    if student is None:
                        db.delete_session(conn, token)
                        self._send_json(
                            HTTPStatus.OK,
                            {"authenticated": False},
                            [self._build_session_cookie("", max_age=0)],
                        )
                        return
                    self._send_json(
                        HTTPStatus.OK,
                        {"authenticated": True, "role": "student", "student": student},
                    )
                return

            if path == "/api/teacher/students":
                with db.open_db(self.config.db_path) as conn:
                    if not self._require_session(conn, "teacher"):
                        return
                    students = db.list_students(conn, include_private=True)
                    self._send_json(HTTPStatus.OK, {"students": students})
                return

            self._send_error(HTTPStatus.NOT_FOUND, "Endpoint not found.")
        except Exception as exc:
            self._handle_exception(exc)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            data = self._read_json_body()
        except db.ValidationError as exc:
            self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
            return
        except (OSError, TimeoutError):
            self.close_connection = True
            return

        try:
            if path == "/api/auth/student/login":
                client = f"student:{self._client_key()}"
                if self.limiter.is_blocked(client):
                    self._send_error(HTTPStatus.TOO_MANY_REQUESTS, "Too many failed attempts. Please wait a few minutes.")
                    return
                roll_no = str(data.get("rollNo", "")).strip().upper()
                pin = str(data.get("pin", "")).strip()
                with db.open_db(self.config.db_path) as conn:
                    student = db.authenticate_student(conn, roll_no, pin)
                    if student is None:
                        self.limiter.record_failure(client)
                        self._send_error(
                            HTTPStatus.UNAUTHORIZED,
                            "Invalid Roll Number or Access PIN. Please check your credentials or register as a new student.",
                        )
                        return
                    token = db.create_session(conn, "student", student["id"])
                self.limiter.clear(client)
                self._send_json(
                    HTTPStatus.OK,
                    {"role": "student", "student": student},
                    [self._build_session_cookie(token)],
                )
                return

            if path == "/api/auth/student/register":
                with db.open_db(self.config.db_path) as conn:
                    student = db.create_student(conn, data, verified=False)
                    token = db.create_session(conn, "student", student["id"])
                self._send_json(
                    HTTPStatus.CREATED,
                    {"role": "student", "student": student},
                    [self._build_session_cookie(token)],
                )
                return

            if path == "/api/auth/teacher/login":
                client = f"teacher:{self._client_key()}"
                if self.limiter.is_blocked(client):
                    self._send_error(HTTPStatus.TOO_MANY_REQUESTS, "Too many failed attempts. Please wait a few minutes.")
                    return
                passcode = str(data.get("passcode", "")).strip()
                if not hmac.compare_digest(passcode.encode("utf-8"), self.config.teacher_passcode.encode("utf-8")):
                    self.limiter.record_failure(client)
                    self._send_error(HTTPStatus.UNAUTHORIZED, "Incorrect faculty passcode.")
                    return
                with db.open_db(self.config.db_path) as conn:
                    token = db.create_session(conn, "teacher", None)
                self.limiter.clear(client)
                self._send_json(
                    HTTPStatus.OK,
                    {"role": "teacher"},
                    [self._build_session_cookie(token)],
                )
                return

            if path == "/api/auth/logout":
                with db.open_db(self.config.db_path) as conn:
                    db.delete_session(conn, self._get_session_token())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True},
                    [self._build_session_cookie("", max_age=0)],
                )
                return

            if path == "/api/student/placements":
                with db.open_db(self.config.db_path) as conn:
                    session = self._require_session(conn, "student")
                    if not session:
                        return
                    student = db.add_student_placement(
                        conn,
                        session["studentId"],
                        data,
                        added_by="Student",
                        verified_by_teacher=False,
                    )
                self._send_json(HTTPStatus.CREATED, {"student": student})
                return

            if path == "/api/teacher/students":
                with db.open_db(self.config.db_path) as conn:
                    if not self._require_session(conn, "teacher"):
                        return
                    student = db.create_student(conn, data, verified=True)
                self._send_json(HTTPStatus.CREATED, {"student": student})
                return

            self._send_error(HTTPStatus.NOT_FOUND, "Endpoint not found.")
        except Exception as exc:
            self._handle_exception(exc)

    def do_PUT(self) -> None:
        path = urlparse(self.path).path
        try:
            data = self._read_json_body()
        except db.ValidationError as exc:
            self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
            return
        except (OSError, TimeoutError):
            self.close_connection = True
            return

        try:
            match_current = re.fullmatch(r"/api/student/placements/([^/]+)/current", path)
            if match_current:
                plc_id = unquote(match_current.group(1))
                with db.open_db(self.config.db_path) as conn:
                    session = self._require_session(conn, "student")
                    if not session:
                        return
                    student = db.set_current_placement(conn, session["studentId"], plc_id)
                self._send_json(HTTPStatus.OK, {"student": student})
                return

            match_student = re.fullmatch(r"/api/teacher/students/([^/]+)", path)
            if match_student:
                student_id = unquote(match_student.group(1))
                with db.open_db(self.config.db_path) as conn:
                    if not self._require_session(conn, "teacher"):
                        return
                    student = db.update_student_full(conn, student_id, data)
                self._send_json(HTTPStatus.OK, {"student": student})
                return

            self._send_error(HTTPStatus.NOT_FOUND, "Endpoint not found.")
        except Exception as exc:
            self._handle_exception(exc)

    def do_PATCH(self) -> None:
        path = urlparse(self.path).path
        try:
            match_verify = re.fullmatch(r"/api/teacher/students/([^/]+)/verify", path)
            if match_verify:
                student_id = unquote(match_verify.group(1))
                with db.open_db(self.config.db_path) as conn:
                    if not self._require_session(conn, "teacher"):
                        return
                    student = db.toggle_student_verified(conn, student_id)
                self._send_json(HTTPStatus.OK, {"student": student})
                return

            self._send_error(HTTPStatus.NOT_FOUND, "Endpoint not found.")
        except Exception as exc:
            self._handle_exception(exc)

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path
        try:
            match_student = re.fullmatch(r"/api/teacher/students/([^/]+)", path)
            if match_student:
                student_id = unquote(match_student.group(1))
                with db.open_db(self.config.db_path) as conn:
                    if not self._require_session(conn, "teacher"):
                        return
                    db.delete_student(conn, student_id)
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            self._send_error(HTTPStatus.NOT_FOUND, "Endpoint not found.")
        except Exception as exc:
            self._handle_exception(exc)


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    db_path: str | None = None,
    teacher_passcode: str | None = None,
) -> ThreadingHTTPServer:
    """Initialize SQLite storage and create a configured ThreadingHTTPServer."""
    passcode = (teacher_passcode or os.environ.get("TEACHER_PASSCODE", "")).strip()
    if not passcode:
        raise RuntimeError("TEACHER_PASSCODE is not set. Add it to your .env file or hosting environment variables.")
    if passcode.lower() in KNOWN_INSECURE_PASSCODES:
        raise RuntimeError("TEACHER_PASSCODE is a well-known default. Choose a unique passcode.")

    resolved_db = resolve_db_path(db_path or os.environ.get("DB_PATH"))
    seed_demo = env_flag("SEED_DEMO_DATA", False)
    cors_origins = frozenset(
        o.strip().rstrip("/") for o in os.environ.get("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()
    )

    db.init_db(resolved_db, seed_demo=seed_demo)
    server = ThreadingHTTPServer((host, port), PlacementRequestHandler)
    server.app_config = AppConfig(  # type: ignore[attr-defined]
        db_path=resolved_db,
        teacher_passcode=passcode,
        cookie_secure=env_flag("COOKIE_SECURE", False),
        trust_proxy=env_flag("TRUST_PROXY", False),
        cors_origins=cors_origins,
        seed_demo=seed_demo,
    )
    server.login_limiter = LoginRateLimiter(LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS)  # type: ignore[attr-defined]
    return server


def main() -> None:
    # Hosting platforms (Render, Railway, Fly...) inject PORT and need the server reachable from outside.
    on_platform = "PORT" in os.environ
    host = os.environ.get("HOST", "0.0.0.0" if on_platform else "127.0.0.1")
    try:
        port = int(os.environ.get("PORT", "8000"))
    except ValueError:
        raise SystemExit("PORT must be a number.")
    try:
        httpd = create_server(host=host, port=port)
    except RuntimeError as exc:
        raise SystemExit(f"Configuration error: {exc}")
    actual_host, actual_port = httpd.server_address[0], httpd.server_address[1]
    log.info("Campus Placement Cell listening on %s:%s", actual_host, actual_port)
    log.info("SQLite database: %s", httpd.app_config.db_path)  # type: ignore[attr-defined]
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log.info("Shutting down server...")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()