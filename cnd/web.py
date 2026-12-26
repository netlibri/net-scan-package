# SPDX-License-Identifier: GPL-3.0-or-later
"""Small shared base for the two web interfaces: sessions, form protection, escaping and page layout."""
import hashlib
import hmac
import html
import secrets
import time
import urllib.parse
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BODY = 64 * 1024
SESSION_SECONDS = 8 * 3600
CSS = (Path(__file__).parent / "style.css").read_bytes()


def e(value):
    return html.escape(str(value), quote=True)


class Http(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Limiter:
    """Allow a number of events per key in a sliding window."""

    def __init__(self, count, seconds):
        self.count, self.seconds, self.seen = count, seconds, {}

    def blocked(self, key):
        now = time.monotonic()
        times = [t for t in self.seen.get(key, ()) if now - t < self.seconds]
        self.seen[key] = times
        return len(times) >= self.count

    def add(self, key):
        if len(self.seen) > 10000:
            self.seen.clear()
        self.seen.setdefault(key, []).append(time.monotonic())


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler):
        self.sessions = {}
        self.failures = Limiter(5, 300)
        super().__init__(address, handler)


class Page(BaseHTTPRequestHandler):
    """Subclasses define `title`, `nav`, `hosts()`, `sign_in(form)` and `route(method, path, form)`."""

    timeout = 15
    title, nav, secret_name, cookie = "", (), "Password", "session"
    refresh = 0  # Seconds after which the browser loads the page again.
    named = False  # Whether people sign in with a name as well.
    more_sign_in, refused = "", "Access code not accepted."
    server_version, sys_version = "cnd", ""

    def client(self):
        return self.client_address[0]

    def secure(self):
        return False

    def do_GET(self):
        self.answer("GET")

    def do_POST(self):
        self.answer("POST")

    def log_message(self, *args):
        pass

    def answer(self, method):
        self.session, self.refresh = None, 0
        try:
            url = urllib.parse.urlsplit(self.path)
            self.query = dict(urllib.parse.parse_qsl(url.query))
            if self.headers.get("Host", "").lower() not in self.hosts():
                raise Http(421, "This address is not served here.")
            body = b""
            if method == "POST":
                length = self.headers.get("Content-Length", "")
                if not length.isdigit() or int(length) > MAX_BODY:
                    raise Http(413, "The request is too large.")
                body = self.rfile.read(int(length))
            if url.path == "/style.css":
                return self.send(200, CSS, "text/css")
            if url.path.startswith("/api/"):
                return self.api(method, url.path, body)
            self.browser(method, url.path, body)
        except Http as err:
            self.html("Not possible", f"<p class='notice bad'>{e(err)}</p><p><a href='/'>Back to the start</a></p>",
                      err.status)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def links(self):
        return self.nav

    def api(self, method, path, body):
        raise Http(404, "Nothing here.")

    def browser(self, method, path, body):
        try:
            jar = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            jar = SimpleCookie()
        token = jar[self.cookie].value if self.cookie in jar else ""
        found = self.server.sessions.get(hashlib.sha256(token.encode()).hexdigest())
        if found and found["until"] > time.time():
            self.session = found
        try:
            form = dict(urllib.parse.parse_qsl(body.decode("utf-8"), keep_blank_values=True, max_num_fields=2000))
        except ValueError:
            raise Http(400, "The form could not be read.") from None
        if self.session is None:
            if method == "POST" and path == "/login":
                return self.login(form)
            who = '<label>Name<input name="name" required autocomplete="username"></label>' if self.named else ""
            return self.html("Sign in", f"""<form method="post" action="/login" class="card narrow">{who}
              <label>{e(self.secret_name)}<input type="password" name="password" required
              autocomplete="current-password"></label>{self.more_sign_in}<button>Sign in</button></form>""", 200 if path == "/" else 401)
        if method == "POST":
            if not hmac.compare_digest(form.pop("csrf", "").encode(), self.session["csrf"].encode()):
                raise Http(403, "This form is out of date. Go back, reload the page and try again.")
            if path == "/logout":
                self.server.sessions.pop(hashlib.sha256(token.encode()).hexdigest(), None)
                return self.go("/")
        self.route(method, path, form)

    def login(self, form):
        if self.server.failures.blocked(self.client()):
            raise Http(429, "Too many attempts. Wait five minutes.")
        who = self.sign_in(form)
        if who is None:
            self.server.failures.add(self.client())
            raise Http(403, self.refused)
        now = time.time()
        for key in [k for k, v in list(self.server.sessions.items()) if v["until"] < now]:
            self.server.sessions.pop(key, None)
        token = secrets.token_urlsafe(32)
        self.server.sessions[hashlib.sha256(token.encode()).hexdigest()] = {
            "csrf": secrets.token_urlsafe(24), "until": now + SESSION_SECONDS, "who": who}
        flags = "; Secure" if self.secure() else ""
        self.go("/", f"{self.cookie}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}{flags}")

    def button(self, action, label, style="", **fields):
        hidden = "".join(f'<input type="hidden" name="{e(k)}" value="{e(v)}">' for k, v in fields.items())
        return (f'<form method="post" action="{e(action)}" class="inline">{self.csrf()}{hidden}'
                f'<button class="{style}">{e(label)}</button></form>')

    def csrf(self):
        return f'<input type="hidden" name="csrf" value="{self.session["csrf"]}">'

    def go(self, where, cookie=None):
        self.send_response(303)
        self.send_header("Location", where)
        self.send_header("Content-Length", "0")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def html(self, heading, body, status=200):
        links, again = "", f"<meta http-equiv='refresh' content='{self.refresh}'>" if self.refresh else ""
        if self.session:
            here = urllib.parse.urlsplit(self.path).path
            links = "".join(f'<a href="{p}"{" aria-current=page" if p == here else ""}>{e(t)}</a>' for p, t in self.links())
            links = f"<nav>{links}</nav>{self.button('/logout', 'Sign out', 'quiet')}"
        self.send(status, f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(heading)} | {e(self.title)}</title>
<link rel="stylesheet" href="/style.css">{again}</head><body><header><strong>{e(self.title)}</strong>{links}</header>
<main><h1>{e(heading)}</h1>{body}</main></body></html>""".encode(), "text/html; charset=utf-8")

    def send(self, status, data, kind, keep=0):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", f"public, max-age={keep}" if keep else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if self.secure():
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; "
                                                    "base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)


def table(heads, rows, empty):
    if not rows:
        return f"<p class='empty'>{e(empty)}</p>"
    head = "".join(f"<th>{e(h)}</th>" for h in heads)
    head = f"<thead><tr>{head}</tr></thead>" if any(heads) else ""
    return (f"<div class='scroll'><table>{head}<tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table></div>")


def options(name, values, chosen=None, words=None):
    words = words or {}
    return f'<select name="{e(name)}">' + "".join(
        f'<option value="{e(v)}"{" selected" if v == chosen else ""}>{e(words.get(v, str(v).replace("_", " ").capitalize()))}</option>'
        for v in values) + "</select>"
