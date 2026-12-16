"""A small, stateless Traefik ForwardAuth service for protected wikimsk pages.

Traefik calls this service before forwarding a request to MediaWiki.  Protected
requests are shown a Cloudflare Turnstile challenge; successful verification
creates a short-lived clearance cookie, after which Traefik can let the request
through.  The service deliberately has no MediaWiki, database, or credential
access.
"""
import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERIFY_PATH = '/_login-gate/verify'
# The __Host- prefix is enforced by browsers and prevents a cookie from being
# scoped to a parent domain or a narrower path.
CLEARANCE = '__Host-wikimsk_gate'
CHALLENGE = '__Host-wikimsk_gate_challenge'
TTL = 3600
MAX_BODY = 8192
# Static assets are loaded once at startup so request handling does not read
# files from disk and the CSP hash remains stable for the process lifetime.
ASSETS = {
    '/_login-gate/assets/' + name: (Path(__file__).with_name('assets').joinpath(name).read_bytes(), mime)
    for name, mime in [('wikimsklogo.png', 'image/png'), ('wikimsk-background.jpg', 'image/jpeg'),
                       ('favicon-32x32.png', 'image/png')]
}
def asset_data(path):
    """Return a bundled image as a data URL for dependency-free rendering."""
    content, mime = ASSETS['/_login-gate/assets/' + path]
    return 'data:' + mime + ';base64,' + base64.b64encode(content).decode()


STYLE = (Path(__file__).with_name('gate.css').read_text(encoding='utf-8')
         + '\n:root { --gate-background-image: url("' + asset_data('wikimsk-background.jpg') + '"); }')
STYLE_POLICY = "style-src 'sha256-" + base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode() + "'; "
ASSET_POLICY = "img-src 'self' data:; "
BRAND_HEADER = ('<header class="gate-header"><a class="gate-brand" href="/" '
                'aria-label="wikimsk home"><img src="' + asset_data('wikimsklogo.png') + '" '
                'width="150" height="100" alt="wikimsk"></a></header>')
FAVICON = asset_data('favicon-32x32.png')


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


def protected(target):
    """Determine whether a forwarded URL contains a protected page alias."""
    url = urllib.parse.urlsplit(target)
    titles = urllib.parse.parse_qs(url.query).get('title', [])
    # English MediaWiki aliases; include PATH_INFO and pretty URL forms.
    titles += urllib.parse.unquote(url.path).split('/')
    return any(t.replace('_', '').replace(' ', '').casefold()
               in ('special:userlogin', 'special:login', 'special:createaccount', 'special:recentchanges', 'special:requestaccount') for t in titles)


class Gate:
    """Hold configuration and process-local signing state for the gate."""

    def __init__(self, host, site_key, secret):
        if not host or any(c in host for c in '/:@ \\') or not site_key or not secret:
            raise ValueError('GATE_HOST and both Turnstile keys are required')
        self.host, self.site_key, self.secret = host, site_key, secret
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

    def reply(self, status, body='', headers=(), content_type='text/html; charset=utf-8'):
        content = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Cache-Control', 'private, no-store')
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

    def error(self, status, message, target='/wiki/Special:UserLogin'):
        self.reply(status, '<!doctype html><html lang="en"><head><meta charset="utf-8">'
                   + '<meta name="viewport" content="width=device-width, initial-scale=1">'
                   + '<link rel="icon" href="' + FAVICON + '" sizes="32x32">'
                   + '<title>Access check - wikimsk</title><style>' + STYLE + '</style></head>'
                   + '<body class="gate-page gate-error">' + BRAND_HEADER + '<main class="gate-card">'
                   + '<h1>Access check</h1><p>' + html.escape(message) + '</p><a class="gate-button" href="'
                   + html.escape(target, quote=True) + '">Try again</a></main></body></html>',
                   [('Content-Security-Policy', "default-src 'none'; " + STYLE_POLICY + ASSET_POLICY
                     + "base-uri 'none'; frame-ancestors 'none'; form-action 'self'")])

    def do_GET(self):
        """Serve assets/health, or decide whether Traefik may forward a request."""
        if self.path in ASSETS:
            content, mime = ASSETS[self.path]
            return self.reply(200, content, content_type=mime)
        if self.path == '/healthz':
            return self.reply(200, 'ok')
        if self.path != '/auth':
            return self.reply(404)
        target = self.headers.get('X-Forwarded-Uri', '')
        if self.headers.get('X-Forwarded-Host') != self.gate.host or not safe_target(target):
            return self.reply(400)
        if not protected(target):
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
        body = '''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="GATE_FAVICON" sizes="32x32">
<title>Checking access - wikimsk</title>
<style>GATE_STYLE</style></head><body class="gate-page gate-challenge">GATE_HEADER<main class="gate-card">
<p class="gate-eyebrow">wikimsk.org</p><h1>Checking access to wikimsk</h1>
<p class="gate-message">Please complete the security check to continue.</p>
<form method="post" action="/_login-gate/verify">
<input type="hidden" name="state" value="STATE">
<div class="cf-turnstile" data-sitekey="SITE" data-action="login_gate" data-callback="gateReady"></div>
<button class="gate-button" type="submit">Continue</button></form><noscript>JavaScript is required for this check.</noscript></main>
<script nonce="NONCE">function gateReady(){document.querySelector('form').requestSubmit();}</script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></body></html>'''
        body = body.replace('STATE', html.escape(state, quote=True)).replace('SITE', html.escape(self.gate.site_key, quote=True)).replace('NONCE', script_nonce)
        body = body.replace('GATE_HEADER', BRAND_HEADER).replace('GATE_STYLE', STYLE).replace('GATE_FAVICON', FAVICON)
        # Non-2xx is essential: ForwardAuth would otherwise forward to MediaWiki.
        self.reply(403, body, [self.cookie_header(CHALLENGE, nonce, 600),
            ('Content-Security-Policy', "default-src 'none'; " + STYLE_POLICY + ASSET_POLICY + "script-src 'nonce-" + script_nonce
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
    gate = Gate(os.environ['GATE_HOST'], os.environ['TURNSTILE_SITE_KEY'], os.environ['TURNSTILE_SECRET_KEY'])
    Server(('0.0.0.0', 8080), gate).serve_forever()
