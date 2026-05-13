import json
import os
import socket
import sqlite3
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from functools import wraps
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx
from flask import (
    Flask,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__, instance_relative_config=True)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "change-this-secret-key"),
    DATABASE=os.path.join(app.instance_path, "proxy_tester_pro.db"),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    DEFAULT_DAILY_FREE_CREDITS=int(os.environ.get("DEFAULT_DAILY_FREE_CREDITS", "25")),
    MAX_BATCH_TARGETS=int(os.environ.get("MAX_BATCH_TARGETS", "250")),
    DEFAULT_WORKERS=int(os.environ.get("DEFAULT_WORKERS", "10")),
    TELEGRAM_BOT_TOKEN=os.environ.get("TELEGRAM_BOT_TOKEN", ""),
)
os.makedirs(app.instance_path, exist_ok=True)


RATE_LIMIT_LOCK = threading.Lock()
RATE_LIMIT_CACHE: dict[int, list[float]] = {}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_string() -> str:
    return utc_now().strftime("%Y-%m-%d %H:%M:%S")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], check_same_thread=False)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_: Any) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def db_execute(query: str, params: tuple = ()) -> sqlite3.Cursor:
    db = get_db()
    cursor = db.execute(query, params)
    db.commit()
    return cursor


def db_query_one(query: str, params: tuple = ()) -> sqlite3.Row | None:
    return get_db().execute(query, params).fetchone()


def db_query_all(query: str, params: tuple = ()) -> list[sqlite3.Row]:
    return get_db().execute(query, params).fetchall()


def fresh_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(app.config["DATABASE"], check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    schema = """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        telegram_chat_id TEXT,
        role TEXT NOT NULL DEFAULT 'free',
        credits INTEGER NOT NULL DEFAULT 25,
        daily_free_credits INTEGER NOT NULL DEFAULT 25,
        last_credit_reset TEXT,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS api_endpoints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        endpoint_template TEXT NOT NULL,
        extra_params TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        usage_limit INTEGER NOT NULL DEFAULT 0,
        timeout_seconds INTEGER NOT NULL DEFAULT 12,
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sites (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        url TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS proxies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        label TEXT NOT NULL,
        proxy_url TEXT NOT NULL UNIQUE,
        active INTEGER NOT NULL DEFAULT 1,
        last_status TEXT,
        last_latency_ms REAL,
        last_checked_at TEXT,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS scan_jobs (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        label TEXT NOT NULL,
        site_url TEXT,
        total_targets INTEGER NOT NULL DEFAULT 0,
        processed_targets INTEGER NOT NULL DEFAULT 0,
        success_count INTEGER NOT NULL DEFAULT 0,
        failure_count INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'queued',
        created_at TEXT NOT NULL,
        finished_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users (id)
    );

    CREATE TABLE IF NOT EXISTS scan_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_id TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        api_id INTEGER,
        api_name TEXT NOT NULL,
        target TEXT NOT NULL,
        site_url TEXT,
        proxy_used TEXT,
        status TEXT NOT NULL,
        response_code INTEGER,
        latency_ms REAL,
        summary TEXT,
        raw_excerpt TEXT,
        notified INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (job_id) REFERENCES scan_jobs (id),
        FOREIGN KEY (user_id) REFERENCES users (id),
        FOREIGN KEY (api_id) REFERENCES api_endpoints (id)
    );

    CREATE TABLE IF NOT EXISTS activity_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        details TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id)
    );

    CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    """

    with fresh_connection() as conn:
        conn.executescript(schema)

        admin_exists = conn.execute(
            "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
        if not admin_exists:
            admin_username = os.environ.get("ADMIN_USERNAME", "admin")
            admin_password = os.environ.get("ADMIN_PASSWORD", "admin12345")
            conn.execute(
                """
                INSERT INTO users
                    (username, password_hash, telegram_chat_id, role, credits,
                     daily_free_credits, last_credit_reset, created_at)
                VALUES (?, ?, ?, 'admin', -1, ?, ?, ?)
                """,
                (
                    admin_username,
                    generate_password_hash(admin_password),
                    "",
                    app.config["DEFAULT_DAILY_FREE_CREDITS"],
                    utc_now().date().isoformat(),
                    utc_now_string(),
                ),
            )

        default_api = conn.execute(
            "SELECT id FROM api_endpoints WHERE name = 'Built-in HTTP Probe'"
        ).fetchone()
        if not default_api:
            conn.execute(
                """
                INSERT INTO api_endpoints
                    (name, endpoint_template, extra_params, enabled, usage_limit,
                     timeout_seconds, notes, created_at)
                VALUES (?, ?, '', 1, 0, 10, ?, ?)
                """,
                (
                    "Built-in HTTP Probe",
                    "builtin://http-probe?site={site}&ip={ip}&proxy={proxy}",
                    "Native direct accessibility probe for approved targets.",
                    utc_now_string(),
                ),
            )

        default_site = conn.execute("SELECT id FROM sites LIMIT 1").fetchone()
        if not default_site:
            conn.execute(
                """
                INSERT INTO sites (name, url, active, created_at)
                VALUES (?, ?, 1, ?)
                """,
                ("Example Site", "https://example.com", utc_now_string()),
            )

        if conn.execute("SELECT key FROM app_settings WHERE key = 'telegram_bot_token'").fetchone() is None:
            conn.execute(
                "INSERT INTO app_settings (key, value) VALUES (?, ?)",
                ("telegram_bot_token", app.config["TELEGRAM_BOT_TOKEN"]),
            )
        if conn.execute("SELECT key FROM app_settings WHERE key = 'daily_free_credits'").fetchone() is None:
            conn.execute(
                "INSERT INTO app_settings (key, value) VALUES (?, ?)",
                ("daily_free_credits", str(app.config["DEFAULT_DAILY_FREE_CREDITS"])),
            )
        conn.commit()


def get_setting(key: str, default: str = "") -> str:
    row = db_query_one("SELECT value FROM app_settings WHERE key = ?", (key,))
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    db_execute(
        """
        INSERT INTO app_settings (key, value)
        VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (key, value),
    )


def log_activity(user_id: int | None, action: str, details: str) -> None:
    with fresh_connection() as conn:
        conn.execute(
            """
            INSERT INTO activity_logs (user_id, action, details, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (user_id, action, details, utc_now_string()),
        )
        conn.commit()


def load_user(user_id: int | None) -> sqlite3.Row | None:
    if not user_id:
        return None
    return db_query_one("SELECT * FROM users WHERE id = ?", (user_id,))


@app.before_request
def attach_current_user() -> None:
    g.user = load_user(session.get("user_id"))
    if g.user:
        maybe_reset_daily_credits(g.user["id"])
        g.user = load_user(session.get("user_id"))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.user:
            flash("Please sign in to continue.", "error")
            return redirect(url_for("index"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.user or g.user["role"] != "admin":
            flash("Admin access required.", "error")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)

    return wrapped


def maybe_reset_daily_credits(user_id: int) -> None:
    user = db_query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user or user["role"] != "free":
        return

    today = utc_now().date().isoformat()
    if user["last_credit_reset"] == today:
        return

    configured_free = int(get_setting("daily_free_credits", str(app.config["DEFAULT_DAILY_FREE_CREDITS"])))
    new_credits = max(user["credits"], configured_free)
    db_execute(
        """
        UPDATE users
        SET credits = ?, daily_free_credits = ?, last_credit_reset = ?
        WHERE id = ?
        """,
        (new_credits, configured_free, today, user_id),
    )
    log_activity(user_id, "daily_credit_reset", f"Credits refreshed to at least {configured_free}.")


def enforce_rate_limit(user_id: int, limit: int = 5, window_seconds: int = 60) -> bool:
    now = time.time()
    with RATE_LIMIT_LOCK:
        recent = RATE_LIMIT_CACHE.get(user_id, [])
        recent = [stamp for stamp in recent if now - stamp < window_seconds]
        if len(recent) >= limit:
            RATE_LIMIT_CACHE[user_id] = recent
            return False
        recent.append(now)
        RATE_LIMIT_CACHE[user_id] = recent
        return True


def user_has_unlimited_credits(user: sqlite3.Row) -> bool:
    return user["role"] in {"premium", "admin"} or user["credits"] < 0


def require_credits(user_id: int, amount: int) -> tuple[bool, str]:
    user = db_query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user:
        return False, "User not found."
    if user_has_unlimited_credits(user):
        return True, ""
    if user["credits"] < amount:
        return False, f"Not enough scan credits. Required: {amount}, available: {user['credits']}."
    return True, ""


def deduct_credits(user_id: int, amount: int) -> None:
    user = db_query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user or user_has_unlimited_credits(user):
        return
    new_credits = max(0, user["credits"] - amount)
    db_execute("UPDATE users SET credits = ? WHERE id = ?", (new_credits, user_id))


def parse_targets(raw_text: str) -> list[str]:
    targets: list[str] = []
    for line in raw_text.splitlines():
        item = line.strip()
        if not item:
            continue
        if item not in targets:
            targets.append(item)
    return targets[: app.config["MAX_BATCH_TARGETS"]]


def parse_extra_params(extra_param_string: str, site: str, target_ip: str, proxy: str) -> list[tuple[str, str]]:
    if not extra_param_string.strip():
        return []
    try:
        formatted = extra_param_string.format(site=site, ip=target_ip, proxy=proxy)
    except KeyError:
        formatted = extra_param_string
    return parse_qsl(formatted, keep_blank_values=True)


def build_api_url(template: str, site: str, target_ip: str, proxy: str, extra_params: str) -> str:
    formatted = template.format(site=site, ip=target_ip, proxy=proxy)
    parsed = urlparse(formatted)
    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    query_items.extend(parse_extra_params(extra_params, site, target_ip, proxy))
    new_query = urlencode(query_items, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def extract_site_probe_url(site_url: str | None, target: str) -> str:
    if site_url:
        if "{ip}" in site_url:
            return site_url.format(ip=target)
        return site_url
    if target.startswith(("http://", "https://")):
        return target
    return f"http://{target}"


def is_positive_status(label: str, response_code: int | None) -> bool:
    return label in {"responsive", "reachable", "live", "up"} or (response_code is not None and 200 <= response_code < 400)


def summarize_response(response: httpx.Response) -> tuple[str, str]:
    content_type = response.headers.get("content-type", "")
    raw_excerpt = response.text[:400] if response.text else ""

    if "application/json" in content_type:
        try:
            payload = response.json()
            summary = json.dumps(payload, ensure_ascii=True)[:220]
            status_hint = str(
                payload.get("status")
                or payload.get("result")
                or payload.get("state")
                or payload.get("message")
                or ""
            ).lower()
            if any(flag in status_hint for flag in ("up", "ok", "live", "reachable", "success")):
                return "responsive", summary
            if any(flag in status_hint for flag in ("down", "fail", "blocked", "timeout")):
                return "failed", summary
            return ("responsive" if response.status_code < 400 else "failed"), summary
        except ValueError:
            pass

    text = raw_excerpt.lower()
    if any(flag in text for flag in ("up", "ok", "live", "reachable", "success")) and response.status_code < 400:
        return "responsive", raw_excerpt[:220]
    return ("responsive" if response.status_code < 400 else "failed"), raw_excerpt[:220]


def test_proxy_endpoint(proxy_url: str, timeout_seconds: int = 5) -> dict[str, Any]:
    parsed = urlparse(proxy_url if "://" in proxy_url else f"http://{proxy_url}")
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    started = time.perf_counter()

    if not host:
        return {"status": "invalid", "latency_ms": None, "summary": "Invalid proxy format."}

    try:
        with socket.create_connection((host, port), timeout=timeout_seconds):
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            return {
                "status": "reachable",
                "latency_ms": latency_ms,
                "summary": f"TCP handshake completed with {host}:{port}.",
            }
    except OSError as exc:
        return {"status": "failed", "latency_ms": None, "summary": str(exc)}


def test_site_endpoint(url: str, timeout_seconds: int = 10) -> dict[str, Any]:
    try:
        started = time.perf_counter()
        with httpx.Client(timeout=timeout_seconds, follow_redirects=True) as client:
            response = client.get(url, headers={"User-Agent": "ProxyTesterPro/1.0"})
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        label, summary = summarize_response(response)
        return {
            "status": label,
            "latency_ms": latency_ms,
            "response_code": response.status_code,
            "summary": summary,
        }
    except httpx.HTTPError as exc:
        return {"status": "failed", "latency_ms": None, "response_code": None, "summary": str(exc)}


def api_usage_available(api_id: int | None, usage_limit: int) -> bool:
    if not api_id or usage_limit <= 0:
        return True
    with fresh_connection() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS total
            FROM scan_results
            WHERE api_id = ? AND DATE(created_at) = DATE('now')
            """,
            (api_id,),
        ).fetchone()
    return row["total"] < usage_limit


def execute_probe(api_row: sqlite3.Row, site_url: str, target: str, proxy_url: str) -> dict[str, Any]:
    if not api_usage_available(api_row["id"], api_row["usage_limit"]):
        return {
            "status": "skipped-limit",
            "response_code": None,
            "latency_ms": None,
            "summary": "Daily API usage limit reached.",
            "raw_excerpt": "",
        }

    template = api_row["endpoint_template"].strip()
    if template.startswith("builtin://"):
        probe_url = extract_site_probe_url(site_url, target)
        site_result = test_site_endpoint(probe_url, timeout_seconds=api_row["timeout_seconds"])
        return {
            "status": site_result["status"],
            "response_code": site_result.get("response_code"),
            "latency_ms": site_result.get("latency_ms"),
            "summary": site_result.get("summary"),
            "raw_excerpt": f"Built-in probe => {probe_url}",
        }

    try:
        request_url = build_api_url(template, site_url, target, proxy_url, api_row["extra_params"])
    except KeyError as exc:
        return {
            "status": "failed",
            "response_code": None,
            "latency_ms": None,
            "summary": f"Template placeholder error: {exc}",
            "raw_excerpt": "",
        }

    started = time.perf_counter()
    try:
        with httpx.Client(timeout=api_row["timeout_seconds"], follow_redirects=True) as client:
            response = client.get(request_url, headers={"User-Agent": "ProxyTesterPro/1.0"})
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        label, summary = summarize_response(response)
        return {
            "status": label,
            "response_code": response.status_code,
            "latency_ms": latency_ms,
            "summary": summary,
            "raw_excerpt": response.text[:400],
        }
    except httpx.HTTPError as exc:
        return {
            "status": "failed",
            "response_code": None,
            "latency_ms": None,
            "summary": str(exc),
            "raw_excerpt": "",
        }


def send_telegram_message(chat_id: str, message: str) -> bool:
    with fresh_connection() as conn:
        row = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'telegram_bot_token'"
        ).fetchone()
    token = (row["value"] if row else app.config["TELEGRAM_BOT_TOKEN"]).strip()
    if not token or not chat_id:
        return False

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        with httpx.Client(timeout=10) as client:
            response = client.post(url, json={"chat_id": chat_id, "text": message})
        return response.status_code < 400
    except httpx.HTTPError:
        return False


def pick_proxy(proxy_mode: str, specific_proxy: str, proxy_pool: list[str], index: int) -> str:
    if proxy_mode == "specific":
        return specific_proxy.strip()
    if proxy_mode == "pool" and proxy_pool:
        return proxy_pool[index % len(proxy_pool)]
    return ""


def store_scan_result(
    job_id: str,
    user_id: int,
    api_row: sqlite3.Row,
    target: str,
    site_url: str,
    proxy_url: str,
    result: dict[str, Any],
    telegram_chat_id: str,
) -> None:
    positive = is_positive_status(result["status"], result.get("response_code"))
    notified = 0

    if positive and telegram_chat_id:
        message = (
            "Proxy Tester Pro alert\n"
            f"API: {api_row['name']}\n"
            f"Target: {target}\n"
            f"Site: {site_url or '-'}\n"
            f"Proxy: {proxy_url or 'none'}\n"
            f"Status: {result['status']}\n"
            f"Code: {result.get('response_code') or '-'}\n"
            f"Latency: {result.get('latency_ms') or '-'} ms\n"
            f"Summary: {result.get('summary') or '-'}"
        )
        if send_telegram_message(telegram_chat_id, message):
            notified = 1

    with fresh_connection() as conn:
        conn.execute(
            """
            INSERT INTO scan_results
                (job_id, user_id, api_id, api_name, target, site_url, proxy_used,
                 status, response_code, latency_ms, summary, raw_excerpt, notified, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job_id,
                user_id,
                api_row["id"],
                api_row["name"],
                target,
                site_url,
                proxy_url,
                result["status"],
                result.get("response_code"),
                result.get("latency_ms"),
                result.get("summary"),
                result.get("raw_excerpt"),
                notified,
                utc_now_string(),
            ),
        )
        conn.execute(
            """
            UPDATE scan_jobs
            SET processed_targets = processed_targets + 1,
                success_count = success_count + ?,
                failure_count = failure_count + ?
            WHERE id = ?
            """,
            (1 if positive else 0, 0 if positive else 1, job_id),
        )
        conn.commit()


def run_scan_job(
    job_id: str,
    user_id: int,
    site_url: str,
    targets: list[str],
    selected_api_ids: list[int],
    proxy_mode: str,
    specific_proxy: str,
) -> None:
    with fresh_connection() as conn:
        api_rows = conn.execute(
            """
            SELECT * FROM api_endpoints
            WHERE enabled = 1 AND id IN ({})
            ORDER BY id ASC
            """.format(",".join("?" * len(selected_api_ids))),
            tuple(selected_api_ids),
        ).fetchall()
        user = conn.execute("SELECT telegram_chat_id FROM users WHERE id = ?", (user_id,)).fetchone()
        proxy_pool = [row["proxy_url"] for row in conn.execute("SELECT proxy_url FROM proxies WHERE active = 1 ORDER BY id ASC").fetchall()]
        conn.execute("UPDATE scan_jobs SET status = 'running' WHERE id = ?", (job_id,))
        conn.commit()

    if not api_rows:
        with fresh_connection() as conn:
            conn.execute(
                "UPDATE scan_jobs SET status = 'failed', finished_at = ? WHERE id = ?",
                (utc_now_string(), job_id),
            )
            conn.commit()
        log_activity(user_id, "scan_failed", f"Job {job_id} failed because no enabled APIs were selected.")
        return

    telegram_chat_id = user["telegram_chat_id"] if user else ""
    tasks: list[tuple[sqlite3.Row, str, str]] = []
    for index, target in enumerate(targets):
        proxy_url = pick_proxy(proxy_mode, specific_proxy, proxy_pool, index)
        for api_row in api_rows:
            tasks.append((api_row, target, proxy_url))

    workers = max(1, min(app.config["DEFAULT_WORKERS"], len(tasks)))
    try:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {
                executor.submit(execute_probe, api_row, site_url, target, proxy_url): (api_row, target, proxy_url)
                for api_row, target, proxy_url in tasks
            }
            for future in as_completed(future_map):
                api_row, target, proxy_url = future_map[future]
                try:
                    result = future.result()
                except Exception as exc:  # pragma: no cover - defensive fallback
                    result = {
                        "status": "failed",
                        "response_code": None,
                        "latency_ms": None,
                        "summary": f"Unhandled worker error: {exc}",
                        "raw_excerpt": "",
                    }
                store_scan_result(job_id, user_id, api_row, target, site_url, proxy_url, result, telegram_chat_id)

        with fresh_connection() as conn:
            conn.execute(
                "UPDATE scan_jobs SET status = 'completed', finished_at = ? WHERE id = ?",
                (utc_now_string(), job_id),
            )
            conn.commit()
        log_activity(user_id, "scan_completed", f"Job {job_id} completed with {len(tasks)} checks.")
    except Exception as exc:  # pragma: no cover - defensive fallback
        with fresh_connection() as conn:
            conn.execute(
                "UPDATE scan_jobs SET status = 'failed', finished_at = ? WHERE id = ?",
                (utc_now_string(), job_id),
            )
            conn.commit()
        log_activity(user_id, "scan_failed", f"Job {job_id} failed with error: {exc}")


def serialize_job(job_row: sqlite3.Row) -> dict[str, Any]:
    total = max(job_row["total_targets"], 1)
    return {
        "id": job_row["id"],
        "label": job_row["label"],
        "site_url": job_row["site_url"],
        "status": job_row["status"],
        "processed_targets": job_row["processed_targets"],
        "total_targets": job_row["total_targets"],
        "success_count": job_row["success_count"],
        "failure_count": job_row["failure_count"],
        "progress_percent": round((job_row["processed_targets"] / total) * 100, 1) if job_row["total_targets"] else 0,
        "created_at": job_row["created_at"],
        "finished_at": job_row["finished_at"],
    }


@app.context_processor
def inject_template_state() -> dict[str, Any]:
    return {"current_user": g.get("user"), "current_year": utc_now().year}


@app.route("/", methods=["GET"])
def index():
    if g.user:
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.post("/register")
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    telegram_chat_id = request.form.get("telegram_chat_id", "").strip()

    if not username or not password:
        flash("Username and password are required.", "error")
        return redirect(url_for("index"))
    if len(password) < 8:
        flash("Password must be at least 8 characters.", "error")
        return redirect(url_for("index"))

    existing = db_query_one("SELECT id FROM users WHERE username = ?", (username,))
    if existing:
        flash("That username is already in use.", "error")
        return redirect(url_for("index"))

    daily_free = int(get_setting("daily_free_credits", str(app.config["DEFAULT_DAILY_FREE_CREDITS"])))
    try:
        cursor = db_execute(
            """
            INSERT INTO users
                (username, password_hash, telegram_chat_id, role, credits,
                 daily_free_credits, last_credit_reset, created_at)
            VALUES (?, ?, ?, 'free', ?, ?, ?, ?)
            """,
            (
                username,
                generate_password_hash(password),
                telegram_chat_id,
                daily_free,
                daily_free,
                utc_now().date().isoformat(),
                utc_now_string(),
            ),
        )
    except sqlite3.IntegrityError:
        flash("That username is already in use.", "error")
        return redirect(url_for("index"))
    user_id = cursor.lastrowid
    session["user_id"] = user_id
    log_activity(user_id, "register", f"New account created for {username}.")
    flash("Welcome to Proxy Tester Pro.", "success")
    return redirect(url_for("dashboard"))


@app.post("/login")
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    user = db_query_one("SELECT * FROM users WHERE username = ?", (username,))

    if not user or not check_password_hash(user["password_hash"], password):
        flash("Invalid username or password.", "error")
        return redirect(url_for("index"))

    session["user_id"] = user["id"]
    maybe_reset_daily_credits(user["id"])
    log_activity(user["id"], "login", "User signed in.")
    flash("Signed in successfully.", "success")
    return redirect(url_for("dashboard"))


@app.get("/logout")
def logout():
    user_id = session.pop("user_id", None)
    if user_id:
        log_activity(user_id, "logout", "User signed out.")
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))


@app.route("/dashboard", methods=["GET"])
@login_required
def dashboard():
    apis = db_query_all("SELECT * FROM api_endpoints WHERE enabled = 1 ORDER BY id ASC")
    sites = db_query_all("SELECT * FROM sites WHERE active = 1 ORDER BY id ASC")
    proxies = db_query_all("SELECT * FROM proxies WHERE active = 1 ORDER BY id ASC")
    recent_jobs = db_query_all(
        """
        SELECT * FROM scan_jobs
        WHERE user_id = ?
        ORDER BY created_at DESC
        LIMIT 8
        """,
        (g.user["id"],),
    )
    recent_results = db_query_all(
        """
        SELECT * FROM scan_results
        WHERE user_id = ?
        ORDER BY created_at DESC
        LIMIT 12
        """,
        (g.user["id"],),
    )
    return render_template(
        "dashboard.html",
        apis=apis,
        sites=sites,
        proxies=proxies,
        recent_jobs=recent_jobs,
        recent_results=recent_results,
    )


@app.post("/dashboard/profile")
@login_required
def update_profile():
    telegram_chat_id = request.form.get("telegram_chat_id", "").strip()
    new_password = request.form.get("new_password", "").strip()

    if new_password and len(new_password) < 8:
        flash("New password must be at least 8 characters.", "error")
        return redirect(url_for("dashboard"))

    if new_password:
        db_execute(
            "UPDATE users SET telegram_chat_id = ?, password_hash = ? WHERE id = ?",
            (telegram_chat_id, generate_password_hash(new_password), g.user["id"]),
        )
        flash("Profile and password updated.", "success")
    else:
        db_execute(
            "UPDATE users SET telegram_chat_id = ? WHERE id = ?",
            (telegram_chat_id, g.user["id"]),
        )
        flash("Profile updated.", "success")

    log_activity(g.user["id"], "profile_update", "Notification settings updated.")
    return redirect(url_for("dashboard"))


@app.post("/api/scan/start")
@login_required
def start_scan():
    if not enforce_rate_limit(g.user["id"]):
        return jsonify({"error": "Rate limit reached. Please wait before starting another scan."}), 429

    raw_targets = request.form.get("targets", "")
    uploaded_file = request.files.get("targets_file")
    if uploaded_file and uploaded_file.filename:
        raw_targets += "\n" + uploaded_file.read().decode("utf-8", errors="ignore")

    targets = parse_targets(raw_targets)
    if not targets:
        return jsonify({"error": "Provide at least one target to scan."}), 400

    site_url = request.form.get("custom_site_url", "").strip()
    if not site_url:
        saved_site_id = request.form.get("site_id", "").strip()
        if saved_site_id:
            site_row = db_query_one("SELECT url FROM sites WHERE id = ? AND active = 1", (saved_site_id,))
            site_url = site_row["url"] if site_row else ""

    selected_api_ids = [int(item) for item in request.form.getlist("api_ids") if item.isdigit()]
    if not selected_api_ids:
        selected_api_ids = [
            row["id"] for row in db_query_all("SELECT id FROM api_endpoints WHERE enabled = 1 ORDER BY id ASC")
        ]

    total_checks = len(targets) * max(len(selected_api_ids), 1)
    needed_credits = len(targets)
    ok, message = require_credits(g.user["id"], needed_credits)
    if not ok:
        return jsonify({"error": message}), 400

    proxy_mode = request.form.get("proxy_mode", "none")
    specific_proxy = request.form.get("specific_proxy", "").strip()
    label = request.form.get("label", "").strip() or f"Batch scan {utc_now().strftime('%H:%M:%S')}"

    deduct_credits(g.user["id"], needed_credits)

    job_id = str(uuid.uuid4())
    db_execute(
        """
        INSERT INTO scan_jobs
            (id, user_id, label, site_url, total_targets, processed_targets,
             success_count, failure_count, status, created_at, finished_at)
        VALUES (?, ?, ?, ?, ?, 0, 0, 0, 'queued', ?, NULL)
        """,
        (job_id, g.user["id"], label, site_url, total_checks, utc_now_string()),
    )
    log_activity(g.user["id"], "scan_started", f"Job {job_id} started with {len(targets)} targets.")

    thread = threading.Thread(
        target=run_scan_job,
        args=(job_id, g.user["id"], site_url, targets, selected_api_ids, proxy_mode, specific_proxy),
        daemon=True,
    )
    thread.start()

    return jsonify({"job_id": job_id})


@app.get("/api/scan/<job_id>")
@login_required
def scan_status(job_id: str):
    job = db_query_one(
        "SELECT * FROM scan_jobs WHERE id = ? AND user_id = ?",
        (job_id, g.user["id"]),
    )
    if not job:
        return jsonify({"error": "Job not found."}), 404

    results = db_query_all(
        """
        SELECT * FROM scan_results
        WHERE job_id = ?
        ORDER BY id DESC
        LIMIT 25
        """,
        (job_id,),
    )
    return jsonify(
        {
            "job": serialize_job(job),
            "results": [dict(row) for row in results],
            "current_credits": load_user(g.user["id"])["credits"],
        }
    )


@app.post("/api/proxy/test")
@login_required
def proxy_test_api():
    proxy_url = request.form.get("proxy_url", "").strip()
    if not proxy_url:
        return jsonify({"error": "Proxy value is required."}), 400
    result = test_proxy_endpoint(proxy_url)
    return jsonify(result)


@app.post("/api/site/test")
@login_required
def site_test_api():
    site_url = request.form.get("site_url", "").strip()
    if not site_url:
        return jsonify({"error": "Site URL is required."}), 400
    result = test_site_endpoint(site_url)
    return jsonify(result)


@app.route("/admin", methods=["GET"])
@admin_required
def admin_panel():
    apis = db_query_all("SELECT * FROM api_endpoints ORDER BY id ASC")
    sites = db_query_all("SELECT * FROM sites ORDER BY id ASC")
    proxies = db_query_all("SELECT * FROM proxies ORDER BY id ASC")
    users = db_query_all("SELECT * FROM users ORDER BY created_at DESC")
    logs = db_query_all(
        """
        SELECT activity_logs.*, users.username
        FROM activity_logs
        LEFT JOIN users ON users.id = activity_logs.user_id
        ORDER BY activity_logs.id DESC
        LIMIT 100
        """
    )
    result_hits = db_query_all(
        """
        SELECT scan_results.*, users.username
        FROM scan_results
        LEFT JOIN users ON users.id = scan_results.user_id
        WHERE scan_results.status IN ('responsive', 'reachable', 'live', 'up')
        ORDER BY scan_results.id DESC
        LIMIT 100
        """
    )
    settings = {
        "telegram_bot_token": get_setting("telegram_bot_token", ""),
        "daily_free_credits": get_setting("daily_free_credits", str(app.config["DEFAULT_DAILY_FREE_CREDITS"])),
    }
    return render_template(
        "admin.html",
        apis=apis,
        sites=sites,
        proxies=proxies,
        users=users,
        logs=logs,
        result_hits=result_hits,
        settings=settings,
    )


@app.post("/admin/settings")
@admin_required
def update_settings():
    bot_token = request.form.get("telegram_bot_token", "").strip()
    daily_free_credits = request.form.get("daily_free_credits", "").strip() or str(app.config["DEFAULT_DAILY_FREE_CREDITS"])

    if not daily_free_credits.isdigit():
        flash("Daily free credits must be a whole number.", "error")
        return redirect(url_for("admin_panel"))

    set_setting("telegram_bot_token", bot_token)
    set_setting("daily_free_credits", daily_free_credits)
    log_activity(g.user["id"], "settings_update", "Application settings updated.")
    flash("Settings updated.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/apis")
@admin_required
def create_api():
    name = request.form.get("name", "").strip()
    endpoint_template = request.form.get("endpoint_template", "").strip()
    extra_params = request.form.get("extra_params", "").strip()
    usage_limit = request.form.get("usage_limit", "0").strip()
    timeout_seconds = request.form.get("timeout_seconds", "12").strip()
    notes = request.form.get("notes", "").strip()
    enabled = 1 if request.form.get("enabled") else 0

    if not name or not endpoint_template:
        flash("API name and endpoint template are required.", "error")
        return redirect(url_for("admin_panel"))
    if not usage_limit.isdigit() or not timeout_seconds.isdigit():
        flash("Usage limit and timeout must be whole numbers.", "error")
        return redirect(url_for("admin_panel"))

    try:
        db_execute(
            """
            INSERT INTO api_endpoints
                (name, endpoint_template, extra_params, enabled, usage_limit, timeout_seconds, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name,
                endpoint_template,
                extra_params,
                enabled,
                int(usage_limit),
                int(timeout_seconds),
                notes,
                utc_now_string(),
            ),
        )
    except sqlite3.IntegrityError:
        flash("API name must be unique.", "error")
        return redirect(url_for("admin_panel"))
    log_activity(g.user["id"], "api_create", f"Created API endpoint {name}.")
    flash("API endpoint added.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/apis/<int:api_id>/update")
@admin_required
def update_api(api_id: int):
    usage_limit = request.form.get("usage_limit", "0").strip()
    timeout_seconds = request.form.get("timeout_seconds", "12").strip()
    if not usage_limit.isdigit() or not timeout_seconds.isdigit():
        flash("Usage limit and timeout must be whole numbers.", "error")
        return redirect(url_for("admin_panel"))
    try:
        db_execute(
            """
            UPDATE api_endpoints
            SET name = ?, endpoint_template = ?, extra_params = ?, enabled = ?,
                usage_limit = ?, timeout_seconds = ?, notes = ?
            WHERE id = ?
            """,
            (
                request.form.get("name", "").strip(),
                request.form.get("endpoint_template", "").strip(),
                request.form.get("extra_params", "").strip(),
                1 if request.form.get("enabled") else 0,
                int(usage_limit),
                int(timeout_seconds),
                request.form.get("notes", "").strip(),
                api_id,
            ),
        )
    except sqlite3.IntegrityError:
        flash("API name must be unique.", "error")
        return redirect(url_for("admin_panel"))
    log_activity(g.user["id"], "api_update", f"Updated API endpoint #{api_id}.")
    flash("API endpoint updated.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/apis/<int:api_id>/delete")
@admin_required
def delete_api(api_id: int):
    db_execute("DELETE FROM api_endpoints WHERE id = ?", (api_id,))
    log_activity(g.user["id"], "api_delete", f"Deleted API endpoint #{api_id}.")
    flash("API endpoint deleted.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/sites")
@admin_required
def create_site():
    name = request.form.get("name", "").strip()
    url = request.form.get("url", "").strip()
    active = 1 if request.form.get("active") else 0
    if not name or not url:
        flash("Site name and URL are required.", "error")
        return redirect(url_for("admin_panel"))
    db_execute(
        "INSERT INTO sites (name, url, active, created_at) VALUES (?, ?, ?, ?)",
        (name, url, active, utc_now_string()),
    )
    log_activity(g.user["id"], "site_create", f"Added site {name}.")
    flash("Site saved.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/sites/<int:site_id>/update")
@admin_required
def update_site(site_id: int):
    db_execute(
        "UPDATE sites SET name = ?, url = ?, active = ? WHERE id = ?",
        (
            request.form.get("name", "").strip(),
            request.form.get("url", "").strip(),
            1 if request.form.get("active") else 0,
            site_id,
        ),
    )
    log_activity(g.user["id"], "site_update", f"Updated site #{site_id}.")
    flash("Site updated.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/sites/<int:site_id>/delete")
@admin_required
def delete_site(site_id: int):
    db_execute("DELETE FROM sites WHERE id = ?", (site_id,))
    log_activity(g.user["id"], "site_delete", f"Deleted site #{site_id}.")
    flash("Site deleted.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/sites/test")
@admin_required
def admin_test_site():
    url = request.form.get("site_url", "").strip()
    if not url:
        flash("Provide a site URL to test.", "error")
        return redirect(url_for("admin_panel"))
    result = test_site_endpoint(url)
    flash(f"Site test: {result['status']} ({result.get('response_code') or '-'}) {result['summary']}", "success")
    log_activity(g.user["id"], "site_test", f"Tested site {url}: {result['status']}.")
    return redirect(url_for("admin_panel"))


@app.post("/admin/proxies")
@admin_required
def create_proxy():
    proxy_text = request.form.get("proxy_url", "").strip()
    label = request.form.get("label", "").strip() or "Shared Proxy"
    active = 1 if request.form.get("active") else 0
    if not proxy_text:
        flash("Proxy value is required.", "error")
        return redirect(url_for("admin_panel"))
    cursor = db_execute(
        """
        INSERT OR IGNORE INTO proxies
            (label, proxy_url, active, last_status, last_latency_ms, last_checked_at, created_at)
        VALUES (?, ?, ?, '', NULL, NULL, ?)
        """,
        (label, proxy_text, active, utc_now_string()),
    )
    if cursor.rowcount == 0:
        flash("That proxy already exists.", "error")
        return redirect(url_for("admin_panel"))
    log_activity(g.user["id"], "proxy_create", f"Added proxy {proxy_text}.")
    flash("Proxy saved.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/proxies/bulk")
@admin_required
def bulk_create_proxies():
    label = request.form.get("label", "").strip() or "Bulk Proxy"
    proxy_lines = parse_targets(request.form.get("proxy_lines", ""))
    inserted = 0
    for proxy_url in proxy_lines:
        cursor = db_execute(
            """
            INSERT OR IGNORE INTO proxies
                (label, proxy_url, active, last_status, last_latency_ms, last_checked_at, created_at)
            VALUES (?, ?, 1, '', NULL, NULL, ?)
            """,
            (label, proxy_url, utc_now_string()),
        )
        if cursor.rowcount:
            inserted += 1
    log_activity(g.user["id"], "proxy_bulk_create", f"Added {inserted} proxies in bulk.")
    flash(f"Bulk import complete. Added {inserted} new proxies.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/proxies/<int:proxy_id>/update")
@admin_required
def update_proxy(proxy_id: int):
    try:
        db_execute(
            "UPDATE proxies SET label = ?, proxy_url = ?, active = ? WHERE id = ?",
            (
                request.form.get("label", "").strip(),
                request.form.get("proxy_url", "").strip(),
                1 if request.form.get("active") else 0,
                proxy_id,
            ),
        )
    except sqlite3.IntegrityError:
        flash("That proxy already exists.", "error")
        return redirect(url_for("admin_panel"))
    log_activity(g.user["id"], "proxy_update", f"Updated proxy #{proxy_id}.")
    flash("Proxy updated.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/proxies/<int:proxy_id>/delete")
@admin_required
def delete_proxy(proxy_id: int):
    db_execute("DELETE FROM proxies WHERE id = ?", (proxy_id,))
    log_activity(g.user["id"], "proxy_delete", f"Deleted proxy #{proxy_id}.")
    flash("Proxy deleted.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/proxies/<int:proxy_id>/test")
@admin_required
def test_saved_proxy(proxy_id: int):
    proxy_row = db_query_one("SELECT * FROM proxies WHERE id = ?", (proxy_id,))
    if not proxy_row:
        flash("Proxy not found.", "error")
        return redirect(url_for("admin_panel"))

    result = test_proxy_endpoint(proxy_row["proxy_url"])
    db_execute(
        """
        UPDATE proxies
        SET last_status = ?, last_latency_ms = ?, last_checked_at = ?
        WHERE id = ?
        """,
        (result["status"], result.get("latency_ms"), utc_now_string(), proxy_id),
    )
    log_activity(g.user["id"], "proxy_test", f"Tested proxy #{proxy_id}: {result['status']}.")
    flash(f"Proxy test: {result['status']} - {result['summary']}", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/users/<int:user_id>/credits")
@admin_required
def update_user_credits(user_id: int):
    credits = request.form.get("credits", "").strip()
    if not credits or not credits.lstrip("-").isdigit():
        flash("Credits must be a whole number.", "error")
        return redirect(url_for("admin_panel"))
    db_execute("UPDATE users SET credits = ? WHERE id = ?", (int(credits), user_id))
    log_activity(g.user["id"], "user_credit_update", f"Set credits for user #{user_id} to {credits}.")
    flash("Credits updated.", "success")
    return redirect(url_for("admin_panel"))


@app.post("/admin/users/<int:user_id>/role")
@admin_required
def update_user_role(user_id: int):
    role = request.form.get("role", "free").strip()
    if role not in {"free", "premium", "admin"}:
        flash("Invalid role.", "error")
        return redirect(url_for("admin_panel"))
    db_execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    log_activity(g.user["id"], "user_role_update", f"Updated role for user #{user_id} to {role}.")
    flash("User role updated.", "success")
    return redirect(url_for("admin_panel"))


@app.get("/health")
def health():
    return {"status": "ok", "app": "Proxy Tester Pro"}


init_db()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
