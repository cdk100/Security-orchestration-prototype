from __future__ import annotations

import argparse
import html
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


CSRF_TOKEN = secrets.token_urlsafe(24)


def create_demo_database() -> sqlite3.Connection:
    database_connection = sqlite3.connect(":memory:")
    database_connection.execute(
        "CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL)"
    )
    database_connection.executemany(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        [
            ("alice", "password123", "developer"),
            ("admin", "correct-horse-battery-staple", "administrator"),
        ],
    )
    return database_connection


def parse_query_parameters(path: str) -> dict[str, str]:
    parsed_request = urlparse(path)
    query_parameters = parse_qs(parsed_request.query)
    return {parameter_name: parameter_values[0] for parameter_name, parameter_values in query_parameters.items()}


def render_page(title: str, page_body: str) -> str:
    escaped_title = html.escape(title)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{escaped_title}</title>
</head>
<body>
  <main>
    <h1>{escaped_title}</h1>
    <nav>
      <a href="/">Home</a>
      <a href="/search?q=test">Search</a>
      <a href="/login">Login</a>
    </nav>
    {page_body}
  </main>
</body>
</html>"""


class FixedTestAppHandler(BaseHTTPRequestHandler):
    server_version = "Application"
    sys_version = ""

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
            self._send_html(self._login_form())
            return
        self._send_html(render_page("Not Found", "<p>The requested page was not found.</p>"), status_code=404)

    def do_POST(self) -> None:
        parsed_request = urlparse(self.path)
        if parsed_request.path == "/login":
            login_document, login_headers = self._login_result()
            self._send_html(login_document, response_headers=login_headers)
            return
        self._send_html(render_page("Not Found", "<p>The requested page was not found.</p>"), status_code=404)

    def _home_page(self) -> str:
        return render_page(
            "Fixed Demo Application",
            """
            <p>This corrected app mirrors the vulnerable app with safer handling.</p>
            <form action="/search" method="get">
              <label>Search <input name="q" value=""></label>
              <button type="submit">Search</button>
            </form>
            <form action="/login" method="post">
              <input type="hidden" name="csrf_token" value="{csrf_token}">
              <label>Username <input name="username" value="alice"></label>
              <label>Password <input name="password" value="password123" type="password"></label>
              <button type="submit">Login</button>
            </form>
            """.format(csrf_token=html.escape(CSRF_TOKEN)),
        )

    def _search_page(self) -> str:
        query_parameters = parse_query_parameters(self.path)
        search_term = query_parameters.get("q", "")
        search_message = "Search request accepted." if search_term else "No search term submitted."
        page_body = f"""
        <form action="/search" method="get">
          <label>Search <input name="q" value=""></label>
          <button type="submit">Search</button>
        </form>
        <p>{search_message}</p>
        <p>No matching records were found.</p>
        """
        return render_page("Search", page_body)

    def _login_form(self) -> str:
        return render_page(
            "Login",
            """
            <form action="/login" method="post">
              <input type="hidden" name="csrf_token" value="{csrf_token}">
              <label>Username <input name="username"></label>
              <label>Password <input name="password" type="password"></label>
              <button type="submit">Login</button>
            </form>
            """.format(csrf_token=html.escape(CSRF_TOKEN)),
        )

    def _login_result(self) -> tuple[str, dict[str, str]]:
        request_length = int(self.headers.get("Content-Length", "0"))
        request_body = self.rfile.read(request_length).decode("utf-8")
        form_parameters = parse_qs(request_body)
        username = form_parameters.get("username", [""])[0]
        password = form_parameters.get("password", [""])[0]
        csrf_token = form_parameters.get("csrf_token", [""])[0]

        if not secrets.compare_digest(csrf_token, CSRF_TOKEN):
            return render_page("Login Failed", "<p>Invalid CSRF token.</p>"), {}

        database_connection = create_demo_database()
        matching_user = database_connection.execute(
            "SELECT username, role FROM users WHERE username = ? AND password = ?",
            (username, password),
        ).fetchone()

        if matching_user is None:
            return render_page("Login Failed", "<p>Invalid username or password.</p>"), {}

        return (
            render_page(
                "Login Successful",
                f"<p>Welcome {html.escape(matching_user[0])} with role {html.escape(matching_user[1])}.</p>",
            ),
            {"Set-Cookie": f"session={secrets.token_urlsafe(24)}; HttpOnly; SameSite=Lax"},
        )

    def _send_html(
        self,
        html_document: str,
        status_code: int = 200,
        response_headers: dict[str, str] | None = None,
    ) -> None:
        encoded_document = html_document.encode("utf-8")
        self.send_response(status_code)
        self._send_security_headers()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded_document)))
        for header_name, header_value in (response_headers or {}).items():
            self.send_header(header_name, header_value)
        self.end_headers()
        self.wfile.write(encoded_document)

    def _send_text(self, response_text: str) -> None:
        encoded_text = response_text.encode("utf-8")
        self.send_response(200)
        self._send_security_headers()
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded_text)))
        self.end_headers()
        self.wfile.write(encoded_text)

    def _send_security_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        )
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")


def main() -> None:
    argument_parser = argparse.ArgumentParser(description="Run the fixed SecPlatform test app.")
    argument_parser.add_argument("--host", default="127.0.0.1")
    argument_parser.add_argument("--port", default=8080, type=int)
    parsed_arguments = argument_parser.parse_args()

    web_server = ThreadingHTTPServer((parsed_arguments.host, parsed_arguments.port), FixedTestAppHandler)
    print(f"Fixed test app listening on http://{parsed_arguments.host}:{parsed_arguments.port}", flush=True)
    web_server.serve_forever()


if __name__ == "__main__":
    main()
