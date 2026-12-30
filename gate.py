"""A small, stateless Traefik ForwardAuth service for protected MediaWiki pages.

Traefik calls this service before forwarding a request to MediaWiki.  Protected
requests are shown a Cloudflare Turnstile challenge; successful verification
creates a short-lived clearance cookie, after which Traefik can let the request
through.  The service deliberately has no MediaWiki, database, or credential
access.  Its look comes from a theme directory (``/theme``) read at startup.
"""
import base64
import collections
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERIFY_PATH = '/_login-gate/verify'
ASSET_PREFIX = '/_login-gate/assets/'
# The __Host- prefix is enforced by browsers and prevents a cookie from being
# scoped to a parent domain or a narrower path, so one name serves every wiki.
CLEARANCE = '__Host-login_gate'
CHALLENGE = '__Host-login_gate_challenge'
TTL = 3600
MAX_BODY = 8192
DEFAULT_THEME = Path(__file__).with_name('default-theme')
# A fixed table, not mimetypes: that module also reads the host's mime.types.
# SVG is excluded: opened directly on the wiki's host, it could run script there.
ASSET_TYPES = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
               '.webp': 'image/webp', '.gif': 'image/gif', '.ico': 'image/vnd.microsoft.icon',
               '.woff2': 'font/woff2', '.woff': 'font/woff'}
ASSET_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*')
ASSET_POLICY = "img-src 'self'; font-src 'self'; "
# English MediaWiki aliases; GATE_PROTECTED_PAGES replaces the list.
DEFAULT_PAGES = ('Special:UserLogin Special:Login Special:CreateAccount '
                 'Special:RecentChanges Special:RequestAccount')


def page_key(title):
    """Normalise a title for comparison: no spaces or underscores, any case."""
    return title.replace('_', '').replace(' ', '').casefold()


def page_keys(text):
    """Split a title or a path on slashes into its non-empty normalised parts."""
    return [key for key in map(page_key, text.split('/')) if key]


# The protected pages: plain keys, and for entries with a slash the tuples of their parts' keys.
Pages = collections.namedtuple('Pages', 'plain slashed')


def page_set(value):
    """Parse a space-separated page list; empty means the default list.

    A plain entry is one normalised title.  An entry with a slash, such as
    ``Special:FormEdit/Some_form``, names a page and what follows it (see
    ``protected``).  A list that names no page is an error: the gate would protect nothing.
    """
    plain, slashed = set(), set()
    for entry in value.split() or DEFAULT_PAGES.split():
        keys = page_keys(entry)
        if len(keys) == 1:
            plain.add(keys[0])
        elif keys:
            slashed.add(tuple(keys))
    if not plain and not slashed:
        raise ValueError('GATE_PROTECTED_PAGES names no page')
    return Pages(frozenset(plain), frozenset(slashed))


class Theme:
    """Stylesheet, header and assets, loaded once at startup.

    Each of ``gate.css``, ``header.html`` and ``assets/`` is taken from *path*
    when present there, otherwise from the image's default theme.  Assets are
    held in memory, so request handling never reads files from disk and only
    the files found at startup are served.  Links are never followed (a linked
    part falls back to the default), hidden assets are skipped, and any other
    unsupported asset stops startup.
    """

    def __init__(self, path, site_name):
        path = Path(path)

        def pick(name):
            own = path / name
            return own if own.exists() and not own.is_symlink() else DEFAULT_THEME / name

        self.style = pick('gate.css').read_text(encoding='utf-8')
        self.style_policy = ("style-src 'sha256-"
                             + base64.b64encode(hashlib.sha256(self.style.encode()).digest()).decode() + "'; ")
        header = pick('header.html')
        self.header = (header.read_text(encoding='utf-8') if header.exists() else
                       '<header class="gate-header"><a class="gate-brand" href="/">'
                       + html.escape(site_name) + '</a></header>')
        self.assets = {}
        folder = pick('assets')
        for file in sorted(folder.iterdir()) if folder.is_dir() else ():
            if file.name.startswith('.') or file.is_symlink() or not file.is_file():
                continue
            mime = ASSET_TYPES.get(file.suffix.lower())
            if not mime or not ASSET_NAME.fullmatch(file.name):
                raise ValueError('Unsupported theme asset: ' + file.name)
            self.assets[ASSET_PREFIX + file.name] = (file.read_bytes(), mime)
        favicon = next((p for p in self.assets if Path(p).stem == 'favicon'), None)
        self.favicon = ('<link rel="icon" href="' + html.escape(favicon, quote=True) + '">'
                        if favicon else '')


def safe_target(target):
    """Return whether *target* is a safe, local path to redirect to.

    Forwarded URLs ultimately become the post-verification redirect target, so
    reject absolute URLs, backslashes, control characters, and oversized input.
    """
    # Never redirect to an authority, a backslash URL, or a control character.
    decoded = urllib.parse.unquote(target)
    return (len(target) <= 6000 and target.startswith('/')
            and not decoded.startswith('//') and '\\' not in decoded
            and not any(ord(c) < 32 or ord(c) == 127 for c in decoded))


def protected(target, pages=page_set('')):
    """Determine whether a forwarded URL contains a protected page alias.

    A plain entry matches a whole ``title`` value or any one part of the path.  An
    entry with a slash matches a ``title`` that starts with its parts, or a run of
    path parts (so ``/wiki/…`` and ``/w/index.php/…`` forms match too), and so also
    the subpages after it; the page without them stays open.
    """
    url = urllib.parse.urlsplit(target)
    titles = [page_keys(t) for t in urllib.parse.parse_qs(url.query).get('title', [])]
    # Include PATH_INFO and pretty URL forms.
    path = page_keys(urllib.parse.unquote(url.path))
    if any(len(t) == 1 and t[0] in pages.plain for t in titles) or any(k in pages.plain for k in path):
        return True
    for entry in pages.slashed:
        size = len(entry)
        if any(tuple(t[:size]) == entry for t in titles):
            return True
        if any(tuple(path[i:i + size]) == entry for i in range(len(path) - size + 1)):
            return True
    return False


class Gate:
    """Hold configuration and process-local signing state for the gate."""

    def __init__(self, host, site_key, secret, site_name, theme, pages=page_set('')):
        if (not host or any(c in host for c in '/:@ \\') or not site_key or not secret
                or not site_name):
            raise ValueError('GATE_HOST, GATE_SITE_NAME and both Turnstile keys are required')
        self.host, self.site_key, self.secret = host, site_key, secret
        self.site_name, self.theme, self.pages = site_name, theme, pages
        # Restarting the single replica deliberately expires all clearance cookies.
        self.key = secrets.token_bytes(32)
        self.verify_slots = threading.BoundedSemaphore(8)

    def sign(self, purpose, value, ttl):
        """Create a tamper-evident, expiring token for this process."""
        data = base64.urlsafe_b64encode(json.dumps(
            [purpose, value, int(time.time()) + ttl], separators=(',', ':')
        ).encode()).decode().rstrip('=')
        sig = hmac.new(self.key, data.encode(), hashlib.sha256).hexdigest()
        return data + '.' + sig

    def read(self, token, purpose):
        """Validate a token and return its payload, or ``None`` if invalid."""
        try:
            data, sig = token.split('.')
            expected = hmac.new(self.key, data.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return None
            kind, value, expiry = json.loads(base64.urlsafe_b64decode(data + '=' * (-len(data) % 4)))
            if kind == purpose and expiry > time.time():
                return value
        except (ValueError, TypeError, UnicodeError):
            pass
        return None

    def verify(self, token):
        """Ask Cloudflare whether the submitted Turnstile token is valid here."""
        request = urllib.request.Request(
            'https://challenges.cloudflare.com/turnstile/v0/siteverify',
            data=urllib.parse.urlencode({'secret': self.secret, 'response': token}).encode(),
            headers={'Content-Type': 'application/x-www-form-urlencoded'}, method='POST')
        with urllib.request.urlopen(request, timeout=8) as response:
            data = json.loads(response.read(16384))
        return (isinstance(data, dict) and data.get('success') is True
                and data.get('hostname') == self.host and data.get('action') == 'login_gate')


class Handler(BaseHTTPRequestHandler):
    """Handle health checks, ForwardAuth checks, and challenge submissions."""
    # HTTP/1.0 closes connections, including rejected POSTs whose bodies aren't read.
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, *_args):
        # Do not log URLs, cookies, tokens, credentials, or verification responses.
        pass

    @property
    def gate(self):
        return self.server.gate

    def cookie(self, name):
        try:
            cookies = SimpleCookie(self.headers.get('Cookie', ''))
            return cookies[name].value if name in cookies else ''
        except Exception:
            return ''

    def reply(self, status, body='', headers=(), content_type='text/html; charset=utf-8',
              cache='private, no-store'):
        content = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Cache-Control', cache)
        self.send_header('X-Content-Type-Options', 'nosniff')
        # no-referrer turns native form POST Origin into null in browsers,
        # conflicting with our strict same-origin verification below.
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Length', str(len(content)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(content)

    def cookie_header(self, name, value, ttl):
        return ('Set-Cookie', f'{name}={value}; Max-Age={ttl}; Path=/; Secure; HttpOnly; SameSite=Lax')

    def head(self, title):
        """Return the document head shared by both screens."""
        theme = self.gate.theme
        return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">' + theme.favicon
                + '<title>' + html.escape(title + ' - ' + self.gate.site_name) + '</title>'
                '<style>' + theme.style + '</style></head>')

    def error(self, status, message, target='/wiki/Special:UserLogin'):
        theme = self.gate.theme
        self.reply(status, self.head('Access check')
                   + '<body class="gate-page gate-error">' + theme.header + '<main class="gate-card">'
                   + '<h1>Access check</h1><p>' + html.escape(message) + '</p><a class="gate-button" href="'
                   + html.escape(target, quote=True) + '">Try again</a></main></body></html>',
                   [('Content-Security-Policy', "default-src 'none'; " + theme.style_policy + ASSET_POLICY
                     + "base-uri 'none'; frame-ancestors 'none'; form-action 'self'")])

    def do_GET(self):
        """Serve assets/health, or decide whether Traefik may forward a request."""
        if self.path in self.gate.theme.assets:
            content, mime = self.gate.theme.assets[self.path]
            return self.reply(200, content, content_type=mime, cache='public, max-age=3600')
        if self.path == '/healthz':
            return self.reply(200, 'ok')
        if self.path != '/auth':
            return self.reply(404)
        target = self.headers.get('X-Forwarded-Uri', '')
        if self.headers.get('X-Forwarded-Host') != self.gate.host or not safe_target(target):
            return self.reply(400)
        if not protected(target, self.gate.pages):
            # Unprotected requests do not need a challenge.
            return self.reply(204)
        if self.gate.read(self.cookie(CLEARANCE), 'clearance') == self.gate.host:
            # A valid clearance is enough to authorize this request.
            return self.reply(204)
        method = self.headers.get('X-Forwarded-Method', '')
        if method not in ('GET', 'HEAD'):
            return self.error(403, 'Your access check expired. Reopen the requested page before submitting.', target)
        nonce = secrets.token_urlsafe(24)
        # The signed state binds the browser's challenge submission to this
        # exact target and to a nonce stored in a separate short-lived cookie.
        state = self.gate.sign('challenge', [target, nonce], 600)
        script_nonce = secrets.token_urlsafe(24)
        theme = self.gate.theme
        body = (self.head('Checking access') + '<body class="gate-page gate-challenge">' + theme.header
                + '<main class="gate-card"><p class="gate-eyebrow">' + html.escape(self.gate.host) + '</p>'
                + '<h1>Checking access to ' + html.escape(self.gate.site_name) + '</h1>'
                + '''<p class="gate-message">Please complete the security check to continue.</p>
<form id="gate-verify" method="post" action="/_login-gate/verify">
<input type="hidden" name="state" value="''' + html.escape(state, quote=True) + '''">
<div class="cf-turnstile" data-sitekey="''' + html.escape(self.gate.site_key, quote=True)
                + '''" data-action="login_gate" data-callback="gateReady"></div>
<button class="gate-button" type="submit">Continue</button></form><noscript>JavaScript is required for this check.</noscript></main>
<script nonce="''' + script_nonce + '''">function gateReady(){document.getElementById('gate-verify').requestSubmit();}</script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></body></html>''')
        # Non-2xx is essential: ForwardAuth would otherwise forward to MediaWiki.
        self.reply(403, body, [self.cookie_header(CHALLENGE, nonce, 600),
            ('Content-Security-Policy', "default-src 'none'; " + theme.style_policy + ASSET_POLICY
             + "script-src 'nonce-" + script_nonce
             + "' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; "
             "connect-src https://challenges.cloudflare.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")])

    do_HEAD = do_GET

    def do_POST(self):
        """Validate a challenge submission and issue clearance on success."""
        if self.path != VERIFY_PATH:
            return self.reply(404)
        if self.headers.get('Origin') != 'https://' + self.gate.host:
            return self.error(403, 'Invalid verification origin.')
        if self.headers.get('Content-Type', '').split(';')[0] != 'application/x-www-form-urlencoded':
            return self.reply(415)
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= MAX_BODY or self.headers.get('Transfer-Encoding'):
                return self.reply(413)
            fields = urllib.parse.parse_qs(self.rfile.read(length).decode(), max_num_fields=5)
            state, = fields.get('state', [])
            token, = fields.get('cf-turnstile-response', [])
            target, nonce = self.gate.read(state, 'challenge') or (None, None)
            if not target or not safe_target(target) or not hmac.compare_digest(nonce, self.cookie(CHALLENGE)):
                return self.error(403, 'The check expired. Please try again.')
            if not 0 < len(token) <= 2048:
                return self.error(403, 'Please complete the check.', target)
        except (ValueError, TypeError, UnicodeError):
            return self.error(400, 'Invalid verification request.')
        if not self.gate.verify_slots.acquire(blocking=False):
            return self.error(503, 'The check is busy. Please try again.', target)
        try:
            # Keep concurrent calls bounded because each one waits on Cloudflare.
            valid = self.gate.verify(token)
        except Exception:
            return self.error(503, 'Verification is temporarily unavailable. Please try again.', target)
        finally:
            self.gate.verify_slots.release()
        if not valid:
            return self.error(403, 'Verification failed. Please try again.', target)
        # Redirect the original request and replace the challenge cookie with
        # an hour-long clearance cookie.  The challenge cookie is single-use.
        self.reply(303, headers=[('Location', target),
            self.cookie_header(CLEARANCE, self.gate.sign('clearance', self.gate.host, TTL), TTL),
            self.cookie_header(CHALLENGE, '', 0)])


class Server(ThreadingHTTPServer):
    """Threaded HTTP server with a hard cap on simultaneous client handlers."""
    # Bound worker count so slow clients cannot create unlimited threads.
    def __init__(self, address, gate):
        self.gate = gate
        self.slots = threading.BoundedSemaphore(32)
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


if __name__ == '__main__':
    name = os.environ.get('GATE_SITE_NAME', '')
    gate = Gate(os.environ['GATE_HOST'], os.environ['TURNSTILE_SITE_KEY'], os.environ['TURNSTILE_SECRET_KEY'],
                name, Theme('/theme', name), page_set(os.environ.get('GATE_PROTECTED_PAGES', '')))
    Server(('0.0.0.0', 8080), gate).serve_forever()
