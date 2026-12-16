import http.client
import base64
import hashlib
import re
import threading
import unittest
import urllib.parse
from unittest.mock import patch

from gate import ASSETS, CHALLENGE, CLEARANCE, Gate, Server, protected, safe_target


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate = Gate('wiki.example', 'site', 'secret')
        cls.server = Server(('127.0.0.1', 0), cls.gate)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method, path, headers=None, body=None):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        result = response.status, response.getheaders(), response.read().decode(errors='replace')
        connection.close()
        return result

    def auth(self, target, method='GET', cookie=''):
        return self.request('GET', '/auth', {'X-Forwarded-Host': 'wiki.example',
            'X-Forwarded-Uri': target, 'X-Forwarded-Method': method, 'Cookie': cookie})

    def challenge(self):
        target = '/w/index.php?title=Special%3AUserLogin&returnto=Some_page&returntoquery=oldid%3D123'
        status, headers, body = self.auth(target)
        self.assertEqual(status, 403)
        self.assertIn('no-store', dict(headers)['Cache-Control'])
        self.assertEqual(dict(headers)['Referrer-Policy'], 'same-origin')
        cookie = dict(headers)['Set-Cookie'].split(';')[0]
        state = re.search('name="state" value="([^"]+)"', body)[1]
        return target, state, cookie

    def verify(self, state, cookie, token='test-token', origin='https://wiki.example'):
        return self.request('POST', '/_login-gate/verify', {
            'Origin': origin, 'Content-Type': 'application/x-www-form-urlencoded', 'Cookie': cookie},
            urllib.parse.urlencode({'state': state, 'cf-turnstile-response': token}))

    def test_routes(self):
        for target in ['/wiki/Special:UserLogin', '/wiki/special:Login',
                       '/w/index.php/Special:UserLogin', '/w/index.php?title=Special%3AUserLogin',
                       '/w/index.php?title=Article&title=Special:UserLogin',
                       '/w/index.php?title=Special:User_login']:
            with self.subTest(target=target):
                self.assertTrue(protected(target))
                self.assertEqual(self.auth(target)[0], 403)
        for target in ['/wiki/Special:CreateAccount', '/wiki/special:createaccount',
                       '/wiki/Special%3ACreateAccount', '/w/index.php/Special:CreateAccount',
                       '/w/index.php?title=Special%3ACreateAccount&returnto=Main_Page',
                       '/w/index.php?title=Article&title=Special:CreateAccount',
                       '/w/index.php?title=Special:Create_account']:
            with self.subTest(target=target):
                self.assertTrue(protected(target))
                for method in ['GET', 'POST']:
                    self.assertEqual(self.auth(target, method)[0], 403)
                    cookie = CLEARANCE + '=' + self.gate.sign('clearance', 'wiki.example', 100)
                    self.assertEqual(self.auth(target, method, cookie)[0], 204)
        for target in ['/wiki/Article', '/w/load.php', '/w/api.php?action=clientlogin',
                       '/w/index.php?title=Article&returnto=Special:UserLogin',
                       '/w/index.php?title=Article&returnto=Special:CreateAccount']:
            self.assertFalse(protected(target))
            self.assertEqual(self.auth(target)[0], 204)

    def test_success_preserves_redirect_and_post(self):
        target, state, cookie = self.challenge()
        with patch.object(self.gate, 'verify', return_value=True) as verify:
            status, headers, _ = self.verify(state, cookie)
        verify.assert_called_once_with('test-token')
        self.assertEqual(status, 303)
        self.assertEqual(dict(headers)['Location'], target)
        clearance = next(v for k, v in headers if k == 'Set-Cookie' and v.startswith(CLEARANCE + '='))
        for flag in ['Secure', 'HttpOnly', 'SameSite=Lax', 'Path=/', 'Max-Age=3600']:
            self.assertIn(flag, clearance)
        for method in ['GET', 'HEAD', 'POST']:
            self.assertEqual(self.auth(target, method, clearance.split(';')[0])[0], 204)

    def test_uncleared_post_is_not_redirected_or_challenged(self):
        status, headers, body = self.auth('/wiki/Special:UserLogin', 'POST')
        self.assertEqual(status, 403)
        self.assertNotIn('Location', dict(headers))
        self.assertNotIn('cf-turnstile', body)

    def test_styles_are_embedded_and_allowed_by_csp_on_both_screens(self):
        for method in ['GET', 'POST']:
            status, headers, body = self.auth('/wiki/Special:UserLogin', method)
            self.assertEqual(status, 403)
            css = re.search(r'<style>(.*?)</style>', body, re.S)[1]
            digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
            self.assertIn("style-src 'sha256-" + digest + "'", dict(headers)['Content-Security-Policy'])
            self.assertIn('--gate-accent:', css)
            self.assertIn('class="gate-card"', body)
            self.assertIn("img-src 'self'", dict(headers)['Content-Security-Policy'])
            self.assertIn('alt="wikimsk"', body)
            self.assertGreaterEqual(body.count('data:image/'), 3)
            self.assertNotIn('GATE_BACKGROUND_DATA', body)
            self.assertNotIn('GATE_FAVICON', body)
            self.assertNotIn('MEpedia', body)

    def test_only_bundled_assets_are_served(self):
        for path, (data, mime) in ASSETS.items():
            for method in ['GET', 'HEAD']:
                status, headers, body = self.request(method, path)
                self.assertEqual(status, 200)
                self.assertEqual(dict(headers)['Content-Type'], mime)
                self.assertEqual(int(dict(headers)['Content-Length']), len(data))
                if method == 'HEAD':
                    self.assertEqual(body, '')
        for path in ['/_login-gate/assets/gate.py', '/_login-gate/assets/../gate.py',
                     '/_login-gate/assets/%2e%2e/gate.py']:
            self.assertEqual(self.request('GET', path)[0], 404)

    def test_invalid_expired_and_forged_clearance(self):
        for token in ['garbage', self.gate.sign('clearance', 'wiki.example', -1),
                      self.gate.sign('challenge', 'wiki.example', 100),
                      self.gate.sign('clearance', 'other.example', 100),
                      self.gate.sign('clearance', 'wiki.example', 100) + 'x']:
            self.assertEqual(self.auth('/wiki/Special:UserLogin', cookie=CLEARANCE + '=' + token)[0], 403)

    def test_verification_fails_closed(self):
        _, state, cookie = self.challenge()
        with patch.object(self.gate, 'verify', return_value=False):
            self.assertEqual(self.verify(state, cookie)[0], 403)
        with patch.object(self.gate, 'verify', side_effect=TimeoutError):
            self.assertEqual(self.verify(state, cookie)[0], 503)
        with patch.object(self.gate, 'verify') as verify:
            for args in [(state, ''), (state + 'x', cookie), (state, cookie, ''),
                         (state, cookie, 'token', 'https://evil.example'),
                         (state, cookie, 'token', 'null')]:
                self.assertIn(self.verify(*args)[0], (400, 403))
            verify.assert_not_called()

    def test_siteverify_checks_hostname_action_and_success(self):
        for data, expected in [({'success': True, 'hostname': 'wiki.example', 'action': 'login_gate'}, True),
                               ({'success': True, 'hostname': 'evil.example', 'action': 'login_gate'}, False),
                               ({'success': True, 'hostname': 'wiki.example', 'action': 'login'}, False),
                               ({'success': False}, False), ({'success': 'true'}, False), ([], False)]:
            import json
            with patch('urllib.request.urlopen') as call:
                call.return_value.__enter__.return_value.read.return_value = json.dumps(data).encode()
                self.assertEqual(self.gate.verify('token'), expected)

    def test_redirect_safety_and_missing_forwarded_headers(self):
        for target in ['//evil.example', '/%2fevil.example', '/\\evil.example', '/%0d%0aLocation:evil', 'https://evil.example']:
            self.assertFalse(safe_target(target))
            self.assertEqual(self.auth(target)[0], 400)
        self.assertEqual(self.request('GET', '/auth')[0], 400)
        self.assertEqual(self.request('POST', '/_login-gate/verify', {
            'Origin': 'https://wiki.example', 'Content-Type': 'application/x-www-form-urlencoded',
            'Content-Length': '9000'})[0], 413)


if __name__ == '__main__':
    unittest.main()
