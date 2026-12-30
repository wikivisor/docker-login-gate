import http.client
import base64
import hashlib
import os
import re
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from gate import CHALLENGE, CLEARANCE, DEFAULT_THEME, Gate, Server, Theme, page_set, protected, safe_target

PNG = b'\x89PNG\r\n\x1a\nfake'


def make_theme(root, css=True, header=True, assets=('logo.png', 'favicon.ico', 'Font-Bold.woff2')):
    """Write a theme like a stack's _services/login-gate/ into *root*."""
    root = Path(root)
    if css:
        (root / 'gate.css').write_text(':root { --gate-accent: #b42827; }\n'
                                       '.gate-page { background: url("/_login-gate/assets/logo.png"); }\n')
    if header:
        (root / 'header.html').write_text('<header class="gate-header"><a class="gate-brand" href="/">'
                                          '<img src="/_login-gate/assets/logo.png" alt="Test Wiki"></a></header>')
    if assets:
        (root / 'assets').mkdir()
        for name in assets:
            (root / 'assets' / name).write_bytes(PNG + name.encode())
    # Stack directories also hold files that are not part of the theme.
    (root / 'README.md').write_text('not served')
    return root


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.theme = Theme(make_theme(cls.tmp.name), 'Test Wiki')
        cls.gate = Gate('wiki.example', 'site', 'secret', 'Test Wiki', cls.theme)
        cls.server = Server(('127.0.0.1', 0), cls.gate)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
        cls.tmp.cleanup()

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
            self.assertEqual(css, self.theme.style)
            self.assertIn('--gate-accent: #b42827', css)
            self.assertIn('class="gate-card"', body)
            policy = dict(headers)['Content-Security-Policy']
            self.assertIn("img-src 'self'; font-src 'self'", policy)
            self.assertNotIn('data:', policy)
            self.assertIn('<img src="/_login-gate/assets/logo.png" alt="Test Wiki">', body)
            self.assertIn('<link rel="icon" href="/_login-gate/assets/favicon.ico">', body)
            self.assertIn(' - Test Wiki</title>', body)
            self.assertNotIn('data:', body)
        body = self.auth('/wiki/Special:UserLogin')[2]
        self.assertIn('<p class="gate-eyebrow">wiki.example</p><h1>Checking access to Test Wiki</h1>', body)
        self.assertIn('Please complete the security check to continue.', body)
        # A theme header may hold its own form; the callback must submit the gate's.
        self.assertEqual(body.count('<form '), 1)
        self.assertIn('<form id="gate-verify" ', body)
        self.assertIn("function gateReady(){document.getElementById('gate-verify').requestSubmit();}", body)

    def test_only_theme_assets_are_served(self):
        self.assertEqual(sorted(self.theme.assets), ['/_login-gate/assets/Font-Bold.woff2',
                         '/_login-gate/assets/favicon.ico', '/_login-gate/assets/logo.png'])
        for path, (data, mime) in self.theme.assets.items():
            for method in ['GET', 'HEAD']:
                status, headers, body = self.request(method, path)
                self.assertEqual(status, 200)
                self.assertEqual(dict(headers)['Content-Type'], mime)
                self.assertEqual(dict(headers)['Cache-Control'], 'public, max-age=3600')
                self.assertEqual(int(dict(headers)['Content-Length']), len(data))
                if method == 'HEAD':
                    self.assertEqual(body, '')
        self.assertEqual(self.theme.assets['/_login-gate/assets/Font-Bold.woff2'][1], 'font/woff2')
        for path in ['/_login-gate/assets/gate.py', '/_login-gate/assets/../gate.py',
                     '/_login-gate/assets/%2e%2e/gate.py', '/_login-gate/assets/README.md',
                     '/_login-gate/assets/../README.md', '/_login-gate/assets/']:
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


class ThemeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_theme_uses_defaults(self):
        for root in [self.root / 'absent', make_theme(self.root, css=False, header=False, assets=())]:
            with self.subTest(root=root):
                theme = Theme(root, 'A & B')
                self.assertEqual(theme.style, (DEFAULT_THEME / 'gate.css').read_text(encoding='utf-8'))
                self.assertIn('<a class="gate-brand" href="/">A &amp; B</a>', theme.header)
                self.assertEqual(theme.assets, {})
                self.assertEqual(theme.favicon, '')

    def test_each_part_overrides_independently(self):
        make_theme(self.root, css=False, assets=())
        theme = Theme(self.root, 'Test Wiki')
        self.assertEqual(theme.style, (DEFAULT_THEME / 'gate.css').read_text(encoding='utf-8'))
        self.assertIn('alt="Test Wiki"', theme.header)

    def test_hidden_files_links_and_folders_are_skipped(self):
        make_theme(self.root, assets=('logo.png', '.gitkeep', '.DS_Store'))
        (self.root / 'assets' / 'sub').mkdir()
        (self.root / 'assets' / 'sub' / 'x.png').write_bytes(PNG)
        os.symlink(self.root / 'README.md', self.root / 'assets' / 'link.png')
        self.assertEqual(list(Theme(self.root, 'W').assets), ['/_login-gate/assets/logo.png'])

    def test_linked_theme_parts_fall_back_to_defaults(self):
        (self.root / 'outside').mkdir()
        outside = make_theme(self.root / 'outside')
        theme_root = self.root / 'theme'
        theme_root.mkdir()
        for name in ['gate.css', 'header.html', 'assets']:
            os.symlink(outside / name, theme_root / name)
        theme = Theme(theme_root, 'W')
        self.assertEqual(theme.style, (DEFAULT_THEME / 'gate.css').read_text(encoding='utf-8'))
        self.assertNotIn('Test Wiki', theme.header)
        self.assertEqual(theme.assets, {})

    def test_unsupported_assets_stop_startup(self):
        for name in ['logo.svg', 'notes.txt', 'no-extension', 'bad name.png']:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                make_theme(root, assets=(name,))
                with self.assertRaisesRegex(ValueError, 'Unsupported theme asset'):
                    Theme(root, 'W')

    def test_site_name_is_required(self):
        theme = Theme(self.root, 'W')
        with self.assertRaisesRegex(ValueError, 'GATE_SITE_NAME'):
            Gate('wiki.example', 'site', 'secret', '', theme)


class PageTests(unittest.TestCase):
    def test_default_list(self):
        self.assertEqual(page_set(''), page_set('   '))
        for title in ['Special:UserLogin', 'Special:Login', 'Special:CreateAccount',
                      'Special:RecentChanges', 'Special:RequestAccount', 'special:recent_changes']:
            self.assertTrue(protected('/wiki/' + title), title)
        self.assertFalse(protected('/wiki/Special:Search'))

    def test_custom_list_replaces_default(self):
        pages = page_set('Special:UserLogin Special:Create_account Spezial:Anmelden')
        self.assertTrue(protected('/wiki/Special:CreateAccount', pages))
        self.assertTrue(protected('/w/index.php?title=Spezial%3AAnmelden', pages))
        self.assertFalse(protected('/wiki/Special:RequestAccount', pages))
        self.assertFalse(protected('/wiki/Special:RecentChanges', pages))

    def test_slash_entry_protects_a_page_and_its_subpages_in_every_url_form(self):
        pages = page_set('Special:UserLogin Special:FormEdit/Request_account_prompt')
        for target in ['/Special:FormEdit/Request_account_prompt',
                       '/wiki/special:formedit/request account prompt',
                       '/w/index.php/Special:FormEdit/Request_account_prompt',
                       '/Special:FormEdit/Request_account_prompt/New_person',
                       '/Special%3AFormEdit%2FRequest_account_prompt',
                       '/w/index.php?title=Special:FormEdit/Request_account_prompt',
                       '/w/index.php?title=Special%3AFormEdit%2FRequest_account_prompt&x=1',
                       '/w/index.php?x=1&title=Special:FormEdit/Request_account_prompt/New_person',
                       '/w/index.php?title=Article&title=Special:FormEdit/Request_account_prompt']:
            with self.subTest(target=target):
                self.assertTrue(protected(target, pages))
        for target in ['/Special:FormEdit', '/Special:FormEdit/Other_form',
                       '/Special:FormEdit/Request_account_prompt_archive',
                       '/Special:FormEdit/Archive/Request_account_prompt',
                       '/Request_account_prompt', '/wiki/Article',
                       '/w/index.php?title=Special:FormEdit&target=Request_account_prompt',
                       '/w/index.php?title=Article/Special:FormEdit/Request_account_prompt',
                       '/w/index.php?title=Article&returnto=Special:FormEdit/Request_account_prompt']:
            with self.subTest(target=target):
                self.assertFalse(protected(target, pages))
        # Plain entries keep their meaning next to a slash entry.
        self.assertTrue(protected('/wiki/Special:UserLogin', pages))

    def test_empty_parts_count_the_same_in_the_list_and_in_urls(self):
        self.assertEqual(page_set('Special:FormEdit/'), page_set('Special:FormEdit'))
        self.assertEqual(page_set('//A//B/'), page_set('A/B'))
        pages = page_set('Special:FormEdit//Some_form')
        for target in ['/Special:FormEdit/Some_form', '/Special:FormEdit//Some_form',
                       '/wiki//Special:FormEdit///Some_form/', '/w/index.php?title=Special:FormEdit//Some_form']:
            with self.subTest(target=target):
                self.assertTrue(protected(target, pages))

    def test_a_list_naming_no_page_is_an_error(self):
        for value in ['/', '/ //', '_ __']:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'GATE_PROTECTED_PAGES'):
                page_set(value)

    def test_server_uses_the_gate_list(self):
        with tempfile.TemporaryDirectory() as root:
            gate = Gate('wiki.example', 'site', 'secret', 'W', Theme(root, 'W'),
                        page_set('Special:UserLogin Special:FormEdit/Request_account_prompt'))
            server = Server(('127.0.0.1', 0), gate)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                for target, status in [('/wiki/Special:UserLogin', 403), ('/wiki/Special:RequestAccount', 204),
                                       ('/Special:FormEdit/Request_account_prompt', 403),
                                       ('/w/index.php?title=Special:FormEdit/Request_account_prompt', 403),
                                       ('/Special:FormEdit/Other_form', 204)]:
                    connection = http.client.HTTPConnection(*server.server_address, timeout=3)
                    connection.request('GET', '/auth', headers={'X-Forwarded-Host': 'wiki.example',
                                       'X-Forwarded-Uri': target, 'X-Forwarded-Method': 'GET'})
                    self.assertEqual(connection.getresponse().status, status, target)
                    connection.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


if __name__ == '__main__':
    unittest.main()
