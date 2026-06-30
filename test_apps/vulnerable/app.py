from __future__ import annotations

import argparse
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


DEMO_AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DEMO_GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxYZ"
DEMO_FAKE_PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
this-is-only-a-demo-key-for-secret-scanner-testing
-----END RSA PRIVATE KEY-----"""


def create_demo_database() -> sqlite3.Connection:
    database_connection = sqlite3.connect(":memory:")
    database_connection.execute(
        "CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL)"
    )
    database_connection.executemany(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        [
            ("alice", "password123", "developer"),
            ("admin", "admin", "administrator"),
        ],
    )
    return database_connection


def parse_query_parameters(path: str) -> dict[str, str]:
    parsed_request = urlparse(path)
    query_parameters = parse_qs(parsed_request.query)
    return {parameter_name: parameter_values[0] for parameter_name, parameter_values in query_parameters.items()}


def render_page(title: str, page_body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{title}</title>
</head>
<body>
  <main>
    <h1>{title}</h1>
    <nav>
      <a href="/">Home</a>
      <a href="/search?q=test">Search</a>
      <a href="/login">Login</a>
      <a href="/debug?next=/admin">Debug</a>
    </nav>
    {page_body}
  </main>
</body>
</html>"""


class VulnerableTestAppHandler(BaseHTTPRequestHandler):
    server_version = "SecPlatformVulnerableTestApp/0.1"

    def do_GET(self) -> None:
        parsed_request = urlparse(self.path)
        if parsed_request.path == "/":
            self._send_html(self._home_page())
            return
        if parsed_request.path == "/health":
            self._send_text("ok")
            return
        if parsed_request.path == "/search":
            self._send_html(self._search_page())
            return
        if parsed_request.path == "/login":
            login_document, login_headers = self._login_page()
            self._send_html(login_document, response_headers=login_headers)
            return
        if parsed_request.path == "/debug":
            self._send_html(self._debug_page())
            return
        self._send_html(render_page("Not Found", "<p>The requested page was not found.</p>"), status_code=404)

    def _home_page(self) -> str:
        return render_page(
            "Vulnerable Demo Application",
            """
            <p>This intentionally vulnerable app is a ZAP and source-scanner target.</p>
            <form action="/search" method="get">
              <label>Search <input name="q" value="demo"></label>
              <button type="submit">Search</button>
            </form>
            <form action="/login" method="get">
              <label>Username <input name="username" value="alice"></label>
              <label>Password <input name="password" value="password123" type="password"></label>
              <button type="submit">Login</button>
            </form>
            """,
        )

    def _search_page(self) -> str:
        query_parameters = parse_query_parameters(self.path)
        search_term = query_parameters.get("q", "")
        page_body = f"""
        <form action="/search" method="get">
          <label>Search <input name="q" value="{search_term}"></label>
          <button type="submit">Search</button>
        </form>
        <p>Search results for: {search_term}</p>
        <p>No matching records were found.</p>
        """
        return render_page("Search", page_body)

    def _login_page(self) -> tuple[str, dict[str, str]]:
        query_parameters = parse_query_parameters(self.path)
        username = query_parameters.get("username", "")
        password = query_parameters.get("password", "")
        if not username and not password:
            return (
                render_page(
                    "Login",
                    """
                    <form action="/login" method="get">
                      <label>Username <input name="username"></label>
                      <label>Password <input name="password" type="password"></label>
                      <button type="submit">Login</button>
                    </form>
                    """,
                ),
                {},
            )

        database_connection = create_demo_database()
        login_query = f"SELECT username, role FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            matching_user = database_connection.execute(login_query).fetchone()
        except sqlite3.Error as database_error:
            error_body = f"<p>Database error: {database_error}</p><pre>{login_query}</pre>"
            return render_page("Login Error", error_body), {}

        if matching_user is None:
            return render_page("Login Failed", "<p>Invalid username or password.</p>"), {}

        return (
            render_page(
                "Login Successful",
                f"<p>Welcome {matching_user[0]} with role {matching_user[1]}.</p>",
            ),
            {"Set-Cookie": f"session={matching_user[0]}"},
        )

    def _debug_page(self) -> str:
        query_parameters = parse_query_parameters(self.path)
        next_page = query_parameters.get("next", "")
        page_body = f"""
        <p>Debug redirect target: {next_page}</p>
        <pre>Path: {self.path}</pre>
        <pre>Client: {self.client_address}</pre>
        <pre>Demo access key: {DEMO_AWS_ACCESS_KEY_ID}</pre>
        <pre>Demo token: {DEMO_GITHUB_TOKEN}</pre>
        <pre>Demo private key: {DEMO_FAKE_PRIVATE_KEY}</pre>
        """
        return render_page("Debug", page_body)

    def _send_html(
        self,
        html_document: str,
        status_code: int = 200,
        response_headers: dict[str, str] | None = None,
    ) -> None:
        encoded_document = html_document.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded_document)))
        for header_name, header_value in (response_headers or {}).items():
            self.send_header(header_name, header_value)
        self.end_headers()
        self.wfile.write(encoded_document)

    def _send_text(self, response_text: str) -> None:
        encoded_text = response_text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded_text)))
        self.end_headers()
        self.wfile.write(encoded_text)


def main() -> None:
    argument_parser = argparse.ArgumentParser(description="Run the vulnerable SecPlatform test app.")
    argument_parser.add_argument("--host", default="127.0.0.1")
    argument_parser.add_argument("--port", default=8080, type=int)
    parsed_arguments = argument_parser.parse_args()

    web_server = ThreadingHTTPServer((parsed_arguments.host, parsed_arguments.port), VulnerableTestAppHandler)
    print(f"Vulnerable test app listening on http://{parsed_arguments.host}:{parsed_arguments.port}", flush=True)
    web_server.serve_forever()


if __name__ == "__main__":
    main()
