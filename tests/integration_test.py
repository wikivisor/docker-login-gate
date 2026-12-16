"""Run an isolated real-Traefik test; never connects to the wiki or Cloudflare."""
import http.client
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gate import CLEARANCE, Gate, Server, Theme
from tests.test_gate import make_theme


class Backend(BaseHTTPRequestHandler):
    calls = []

    def do_GET(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        self.calls.append((self.command, self.path, body))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'backend')

    do_POST = do_GET

    def log_message(self, *_args):
        pass


def request(path, method='GET', body=None, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', 18971, timeout=3)
    conn.request(method, path, body, {'Host': 'wiki.example', **(headers or {})})
    response = conn.getresponse()
    result = response.status, response.getheaders(), response.read().decode(errors='replace')
    conn.close()
    return result


def main():
    theme_dir = tempfile.TemporaryDirectory()
    theme = Theme(make_theme(theme_dir.name), 'Test Wiki')
    gate = Gate('wiki.example', 'fake-site', 'fake-secret', 'Test Wiki', theme)
    gate.verify = lambda token: token == 'integration-token'
    servers = [Server(('127.0.0.1', 18972), gate),
               ThreadingHTTPServer(('127.0.0.1', 18973), Backend)]
    name = 'login-gate-test-' + str(os.getpid())
    started = False
    try:
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        subprocess.run(['docker', 'run', '-d', '--rm', '--name', name, '--network', 'host',
            '--mount', f'type=bind,src={Path(__file__).with_name("traefik-test.yml").resolve()},dst=/test.yml,readonly',
            os.environ.get('TRAEFIK_TEST_IMAGE', 'traefik:v3.7.11'),
            '--entrypoints.web.address=127.0.0.1:18971', '--providers.file.filename=/test.yml',
            '--global.checknewversion=false', '--global.sendanonymoususage=false'], check=True, stdout=subprocess.DEVNULL)
        started = True
        for _ in range(50):
            try:
                if request('/wiki/Article')[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(.1)
        else:
            raise AssertionError('Traefik did not become ready')
        Backend.calls.clear()
        assert theme.assets, 'Test theme has no assets'
        for asset in theme.assets:
            assert request(asset)[0] == 200, asset
        assert not Backend.calls, 'Gate assets reached wiki backend'
        target = '/w/index.php?title=Special%3AUserLogin&returnto=Article&returntoquery=oldid%3D12'
        status, headers, body = request(target, headers={
            'X-Forwarded-Uri': '/wiki/Article', 'X-Forwarded-Method': 'GET',
            'X-Forwarded-Host': 'evil.example', 'X-Forwarded-Prefix': '/wiki/Article'})
        assert status == 403, (status, body)
        assert not Backend.calls, 'Challenge reached backend'
        cookie = dict(headers)['Set-Cookie'].split(';')[0]
        state = re.search('name="state" value="([^"]+)"', body)[1]
        assert request(target, 'POST', 'password=not-a-real-password')[0] == 403
        assert not Backend.calls, 'Uncleared POST reached backend'
        status, headers, _ = request('/_login-gate/verify', 'POST', urllib.parse.urlencode({
            'state': state, 'cf-turnstile-response': 'integration-token'}), {
            'Origin': 'https://wiki.example', 'Cookie': cookie,
            'Content-Type': 'application/x-www-form-urlencoded'})
        assert status == 303, status
        assert dict(headers)['Location'] == target
        clearance = next(v.split(';')[0] for k, v in headers if k == 'Set-Cookie' and v.startswith(CLEARANCE + '='))
        assert request(target, headers={'Cookie': clearance})[0] == 200
        assert request(target, 'POST', 'password=not-a-real-password', {'Cookie': clearance})[0] == 200
        assert Backend.calls[-1] == ('POST', target, b'password=not-a-real-password')
        assert request('/wiki/Article')[0] == 200
        assert request('/w/load.php')[0] == 200
        print('PASS: real Traefik blocks uncleared GET/POST and spoofed forwarding headers; forwards clearance cookies, redirects and cleared POST bodies; allows articles/assets.')
    finally:
        if started:
            subprocess.run(['docker', 'stop', '--time', '1', name], check=True, stdout=subprocess.DEVNULL)
        for server in servers:
            server.shutdown()
            server.server_close()
        theme_dir.cleanup()


if __name__ == '__main__':
    main()
