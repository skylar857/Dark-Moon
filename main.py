"""VAPT automation wrapper — Dark Moon Streamlit UI."""

import json
import subprocess
from urllib.parse import urlparse

import requests
import streamlit as st


def validate_url(url: str) -> bool:
    """Return True if URL is well-formed and uses http or https."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False
    if not parsed.netloc:
        return False
    return True


def check_docker() -> tuple[bool, str]:
    """Run `docker --version`. Return (ok, version_or_error_message)."""
    try:
        result = subprocess.run(
            ["docker", "--version"],
            capture_output=True,
            text=True,
            check=True,
        )
        return True, result.stdout.strip()
    except FileNotFoundError:
        return False, (
            "Docker CLI was not found. Docker must be running "
            "to execute Dark Moon."
        )


def _detect_tech_stack(headers: dict) -> tuple[str, str]:
    """Infer stack label and FOCUS flag from Server / X-Powered-By headers."""
    server = headers.get("Server", "")
    powered_by = headers.get("X-Powered-By", "")
    header_blob = f"{server} {powered_by}".lower()

    if "php" in header_blob or "wordpress" in header_blob:
        return "PHP/WordPress", "sqli,cms"
    if "express" in header_blob or "node" in header_blob:
        return "Express/Node.js", "api,nosql"
    return "Unknown (hidden stack)", "xss,misconfig"


def trigger_scan(target_url: str) -> bool:
    """
    Recon the target, set Smart-Scope FOCUS, and launch the Dark Moon container.
    Returns True if the Docker subprocess completes successfully.
    """
    tech_stack = "Unknown (hidden stack)"
    focus = "xss,misconfig"

    try:
        response = requests.get(target_url, timeout=5, allow_redirects=True)
        tech_stack, focus = _detect_tech_stack(response.headers)
    except requests.RequestException:
        tech_stack = "Unknown (hidden stack)"
        focus = "xss,misconfig"

    st.info(
        f"Smart-Scope Active: Detected {tech_stack}. "
        "Optimizing scan payloads..."
    )

    try:
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-e",
                f"TARGET={target_url}",
                "-e",
                f"FOCUS={focus}",
                "hello-world",
            ],
            check=True,
        )
    except FileNotFoundError:
        st.warning(
            "Docker CLI was not found. Cannot execute container for "
            f"target {target_url!r}."
        )
        return False
    except subprocess.CalledProcessError:
        st.warning(
            "Docker container execution failed. Ensure Docker is running "
            f"and try again for target {target_url!r}."
        )
        return False

    st.success("[SUCCESS] Docker container executed.")
    return True


EXECUTIVE_VIEW = "Executive Summary (Business Risk)"
DEVELOPER_VIEW = "Developer Runbook (Technical Fix)"


def _executive_summary(item: dict) -> str:
    """Return a non-technical business-risk summary without URLs or payloads."""
    if item.get("executive_summary"):
        return item["executive_summary"]

    vuln_type = item.get("type", "").lower()
    severity = item.get("severity", "High")

    if "sql" in vuln_type:
        return (
            f"A {severity}-severity flaw exists that could allow unauthorized "
            "access to sensitive data stored in your application database, "
            "including user credentials and personal information."
        )
    if "xss" in vuln_type or "cross-site" in vuln_type:
        return (
            f"A {severity}-severity flaw exists that could allow unauthorized "
            "access to user data or account takeover by tricking users into "
            "running malicious code in their browser."
        )
    return (
        f"A {severity}-severity security weakness was identified that could "
        "expose your organization to data loss, regulatory penalties, or "
        "reputational harm if exploited."
    )


def _patch_snippet(item: dict) -> str:
    """Return a theoretical remediation snippet for the finding."""
    vuln_type = item.get("type", "").lower()

    if "sql" in vuln_type:
        return """# Use parameterized queries — never concatenate user input
import sqlite3

def authenticate(username: str, password: str) -> bool:
    query = "SELECT 1 FROM users WHERE username = ? AND password_hash = ?"
    cursor.execute(query, (username, hash_password(password)))
    return cursor.fetchone() is not None"""

    if "xss" in vuln_type or "cross-site" in vuln_type:
        return """// Encode output and enforce a strict Content-Security-Policy
const escapeHtml = (value) =>
  String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

res.setHeader(
  "Content-Security-Policy",
  "default-src 'self'; script-src 'self'"
);
res.send(`<p>Results for: ${escapeHtml(req.query.q)}</p>`);"""

    return """# Apply defense-in-depth: validate input, least privilege, and logging
def handle_request(user_input: str) -> str:
    sanitized = validate_and_sanitize(user_input)
    audit_log.record(event="suspicious_input_blocked", user=current_user())
    return render_safe_template(sanitized)"""


def parse_results(file_path: str, view_mode: str) -> None:
    """Render High/Critical findings for executive or developer audiences."""
    with open(file_path, encoding="utf-8") as f:
        data = json.load(f)

    for item in data.get("vulnerabilities", []):
        severity = item.get("severity", "")
        severity_key = severity.title()

        if severity_key in ("Low", "Info"):
            continue
        if severity_key not in ("High", "Critical"):
            continue

        if view_mode == EXECUTIVE_VIEW:
            summary = _executive_summary(item)
            st.error(
                f"**{severity} — {item.get('type', 'Security Issue')}**\n\n{summary}"
            )
        else:
            endpoint = item.get("endpoint", "Not recorded")
            payload = item.get("payload", "Not recorded")
            patch_language = item.get("patch_language", "python")

            st.error(
                f"**[{severity}] {item.get('type', 'Unknown')}**\n\n"
                f"{item.get('detail', '')}"
            )
            st.markdown(f"**Vulnerable endpoint:** `{endpoint}`")
            st.markdown(f"**Payload used:** `{payload}`")
            st.markdown("**Recommended patch (theoretical):**")
            st.code(_patch_snippet(item), language=patch_language)


st.title("Autonomous VAPT Engine")

target_url = st.text_input(
    "Target URL",
    placeholder="https://example.com",
)

if st.button("Start Assessment"):
    url = target_url.strip()

    if not url:
        st.warning("Please enter a target URL.")
    else:
        with st.spinner("Running environment checks..."):
            url_valid = validate_url(url)
            docker_ok = False
            docker_msg = ""

            if url_valid:
                docker_ok, docker_msg = check_docker()

        if not url_valid:
            st.error(
                f"Invalid URL {url!r}. "
                "Provide a full URL with an http or https scheme."
            )
        elif not docker_ok:
            st.error(docker_msg)
        else:
            st.success(
                "[SUCCESS] Environment verified. Ready to pass target "
                "to Dark Moon engine."
            )
            if docker_msg:
                st.caption(docker_msg)

            trigger_scan(url)
            st.session_state["show_results"] = True

if st.session_state.get("show_results"):
    st.subheader("Vulnerability Report")
    report_view = st.radio(
        "Report view",
        (EXECUTIVE_VIEW, DEVELOPER_VIEW),
        horizontal=True,
        key="report_view",
    )

    try:
        parse_results("dummy_results.json", report_view)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        st.warning(f"Could not load scan results: {exc}")
