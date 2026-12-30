# docker-login-gate

A small, stateless [Traefik ForwardAuth](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/)
service that puts a [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) check in
front of a MediaWiki's login and account-creation pages, before the request reaches the wiki.
Each wiki gives it its own look through a mounted theme directory.

Docker Hub: `wikivisor/login-gate`, tagged `<YYYYMMDD>-<sha7>` (build date and source commit).
There is no `latest` tag: pin a tag.

## How it works

Traefik asks the gate about every wiki request:

- Most requests pass at once.
- A protected page (login, account creation…) needs a pass. Without one, the visitor gets a
  Turnstile check instead of the page. After the check, the gate gives a one-hour pass (the
  cookie `__Host-login_gate`) and sends the visitor on to the page they asked for.
- Odd requests (another host name, unsafe URLs) are refused.

Good to know:

- **HTTPS only**, on the normal port. Over plain HTTP the check can't be completed.
- **Restarting the gate cancels all passes.** It keeps nothing on disk.
- **If the gate is down, the whole wiki is down.** Keep it running.
- **Two checks:** if the wiki also checks its login form (e.g. LoginTurnstile), users see both.
- A pass proves someone solved the check, not that a human is using it now.
- The gate never sees passwords and logs nothing about visitors.
- Pages are matched in any URL form (`/wiki/…`, `index.php?title=…`, encoded or not, any
  case). The API isn't gated, unless its URL names a protected page.
- An entry with a slash, such as `Special:FormEdit/Request_account_prompt`, protects that page
  and the subpages after it (`…/Request_account_prompt/New_person`), in the same URL forms. The
  plain page (`Special:FormEdit`) and other subpages stay open; listing `Special:FormEdit`
  itself protects every subpage in a `/Special:FormEdit/…` URL, but not `?title=Special:FormEdit/…`.

## Configuration

| Variable | Required | What it is |
|---|---|---|
| `GATE_HOST` | yes | the wiki's host name, e.g. `wiki.example.org` |
| `GATE_SITE_NAME` | yes | the wiki's name, shown on the page |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | yes | the Turnstile widget's keys; the widget must allow `GATE_HOST` |
| `GATE_PROTECTED_PAGES` | no | space-separated pages to protect instead of the default `Special:UserLogin Special:Login Special:CreateAccount Special:RecentChanges Special:RequestAccount`; a value replaces this list, it doesn't add to it; an entry with a slash covers a page and its subpages (see above); a value that names no page (e.g. `/`) stops the gate at startup |

After changing a variable, run `docker compose up -d` (a restart keeps the old values).

## Theme

Mount a folder at `/theme` to change the look. Each part is optional; what's missing comes from
the plain default theme (`default-theme/`):

```
/theme/
  gate.css       your stylesheet (replaces the default one)
  header.html    your page header (default: the site name, linking to /)
  assets/        your images and fonts, at /_login-gate/assets/<file name>
```

- **Start from `default-theme/gate.css`.** Its variables at the top set colours, font and
  corners. To hide the small line above the heading: `.gate-eyebrow { display: none; }`.
- **`header.html`**: links and images only. Scripts and `style="…"` are blocked.
- **Assets**: PNG, JPEG, WebP, GIF, ICO, WOFF or WOFF2, directly in `assets/`. Names: letters,
  digits, `.`, `_`, `-`. Use them by URL, e.g. `<img src="/_login-gate/assets/logo.png">`. A file
  named `favicon.*` becomes the page icon.
- **No SVG**, and no other file types: the gate won't start, and then the wiki is down. Hidden
  files are ignored; links are not followed.
- **After a change**, run `docker compose restart login-gate`.

## Deployment

Copy [`example_compose.yml`](example_compose.yml) into the stack. It runs the gate with the
stack's theme, sends `/_login-gate/…` to it, and defines the middleware
`<COMPOSE_PROJECT_NAME>-login-gate@docker`. It doesn't touch the wiki's own services, so it
works with or without Varnish.

**Add the gate or a basic-auth overlay, never both.** With both, basic auth wins and the gate
is skipped.

### Turn it on

Two settings in `.env`, in this order:

1. Add the overlay to `COMPOSE_FILE`, then run `docker compose up -d --wait login-gate`.
2. Add the gate to `TRAEFIK_EXTRA_MIDDLEWARES`, then run `docker compose up -d`. This
   restarts `web` or `varnish`, whichever serves the wiki. For `COMPOSE_PROJECT_NAME=mywiki`:
   `mywiki-login-gate@docker`. Other middlewares stay in the list; they run in the order
   listed, so put CrowdSec before the gate to block banned visitors before they see the
   check: `crowdsec@file,mywiki-login-gate@docker`.

If the two get out of step:

- Gate listed but not running: the wiki is down.
- Gate running but not listed: the login pages are open.

### Update it

`docker compose up -d --pull always --wait login-gate`. Only the gate restarts; the wiki is
down for those few seconds.

### Turn it off

1. Remove the gate from `TRAEFIK_EXTRA_MIDDLEWARES`, then run `docker compose up -d`.
2. Run `docker compose rm -sf login-gate`, then remove the overlay from `COMPOSE_FILE`.

### Coming from an older overlay

If the old overlay added the gate to the wiki's middleware label itself, put the gate in
`TRAEFIK_EXTRA_MIDDLEWARES` **before** the first `up -d` with the new one. Otherwise the login
pages are open.

### Size limit

The overlay caps the gate's answers to Traefik at 64 KiB (`maxResponseBodySize`, Traefik
3.6.9 or later). Without a cap Traefik warns about memory; a bigger cap costs memory on every
request. A challenge page over 64 KiB shows up as a bare 401, so keep themes small. Images and
fonts don't count.

### Check it

Open `/wiki/Special:UserLogin` in a private window. You should get the gate first, and after
the check the login page and a working login.

## Build and publish

The image is built and pushed from a workstation; CI only lints and tests. To build and push
the checked-out commit (the build context is that commit's tree, not the working directory):

```sh
TAG=$(date -u +%Y%m%d)-$(git rev-parse HEAD | cut -c1-7)
git archive HEAD | docker buildx build --platform linux/amd64 --pull --no-cache --tag wikivisor/login-gate:$TAG --push -
```

Keep `--no-cache`: the build upgrades Alpine's packages, and a cached layer would ship old ones.

## Tests

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

The unit tests run the gate over HTTP with a fake siteverify response: URL matching, signed
cookie expiry and tampering, redirect safety, POST handling, verification failures, the theme
and its assets.

```sh
python3 -m tests.integration_test
```

The integration test (Linux with Docker) starts a temporary Traefik container (its image set in
`tests/integration_test.py`, overridable with `TRAEFIK_TEST_IMAGE`) and a dummy
backend on localhost ports 18971-18973. It checks that blocked requests never reach the
backend, spoofed forwarding headers are ignored, cleared POST bodies pass unchanged and theme
assets are served by the gate, then stops the container. It never contacts a wiki or
Cloudflare.

Both run in CI (`.github/workflows/ci.yml`), together with hadolint.

## License

[MIT](LICENSE)
