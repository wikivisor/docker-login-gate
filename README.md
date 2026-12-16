# docker-login-gate

A small, stateless [Traefik ForwardAuth](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/)
service that puts a [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) check in
front of a MediaWiki's login and account-creation pages, before the request reaches the wiki.
Each wiki gives it its own look through a mounted theme directory.

Docker Hub: `wikivisor/login-gate`, tagged `<YYYYMMDD>-<sha7>` (build date and source commit).
There is no `latest` tag: pin a tag.

## How it works

Traefik asks the gate about every wiki request. The gate first refuses (400) a request for
another host or with an unsafe URL (over 6000 characters, a backslash, control characters, or
a path starting with `//`). Requests for a protected page then need a clearance cookie; every
other request gets an immediate allow (204).

1. Without clearance, the gate answers with a standalone challenge page (HTTP 403, so Traefik
   never forwards the request to the wiki).
2. The browser solves Turnstile and posts the token to `/_login-gate/verify`. The gate checks it
   with Cloudflare's siteverify, requiring the configured host name and `action=login_gate`.
3. On success the gate sets a `Secure`, `HttpOnly`, `SameSite=Lax`, host-only cookie
   (`__Host-login_gate`) for one hour and redirects to the original URL, query string included.

The signing key is generated at startup, so a restart invalidates every clearance. There is no
database, persistent state or IP binding. A solved cookie can be reused for its lifetime: this is
a challenge gate, not proof that a client is human. The gate has no MediaWiki, database or
credential access, and never logs URLs, cookies, tokens or verification responses.

Protected pages are matched in any URL's path segments and `title` query parameters (pretty
URLs, `PATH_INFO`, `index.php?title=`), including percent encoding, ignoring case, spaces and
underscores. Matching is by URL, not by endpoint: ordinary API requests pass, but any request
whose URL names a protected page, `api.php` included, needs clearance. A protected page's POST
without a valid clearance gets a 403 with a retry link: credentials are neither read nor
replayed. A valid clearance lets the POST through unchanged.

The wiki must be served over HTTPS on the default port: verification accepts only an `Origin`
of exactly `https://` + `GATE_HOST`, and both cookies are `Secure`.

If the wiki also runs a Turnstile check on its login form (e.g. the LoginTurnstile extension),
users can see two challenges. The gate's token is never reused for the form: Turnstile tokens
are single-use.

Keep the single replica healthy: if the gate is unreachable, ForwardAuth fails closed for the
whole wiki.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `GATE_HOST` | yes | The wiki's host name (no scheme or port); requests for other hosts are refused, and Turnstile must report this host |
| `GATE_SITE_NAME` | yes | The wiki's name, shown in the page title and heading |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | yes | The Turnstile widget's keys; the widget must allow `GATE_HOST` |
| `GATE_PROTECTED_PAGES` | no | Space-separated page names that replace the default list: `Special:UserLogin Special:Login Special:CreateAccount Special:RecentChanges Special:RequestAccount`. Add localized aliases here if the wiki's language isn't English |

Changing a variable needs the container recreated (`up -d`, which Compose does when the
environment changed; a restart keeps the old environment), not a new image.

## Theme

The gate reads its look from `/theme` at startup. Each part is optional; a missing part comes
from the image's neutral default theme (`default-theme/`):

```
/theme/
  gate.css       the stylesheet; replaces the default one entirely
  header.html    the page header, inserted as is (default: the site name, linking to /)
  assets/        images and fonts, served at /_login-gate/assets/<file name>
```

- **Styles**: the variables at the top of `default-theme/gate.css` set colours, font and
  corners; `.gate-card` and `.gate-button` apply to both screens, `.gate-challenge` and
  `.gate-error` allow screen-specific rules, `.gate-eyebrow` is the line above the heading
  (hide it with `display: none` if unwanted). The CSS is embedded in the page and allowed by a
  CSP hash computed at startup.
- **Header**: trusted markup from the stack, so keep it to links and images: the page's CSP
  blocks inline scripts and `style` attributes in it.
- **Assets**: PNG, JPEG, WebP, GIF, ICO, WOFF and WOFF2 files directly in `assets/` (folders
  inside it are ignored), named with letters, digits, `.`, `_` and `-`, starting with a letter
  or digit. They are referenced by their URL (`url("/_login-gate/assets/banner.jpg")`,
  `<img src="/_login-gate/assets/logo.png">`). A file named `favicon.*` becomes the page icon.
  Files are read into memory at startup and only they are served, browser-cacheable for an
  hour. Hidden files are skipped; links are never followed (a linked part falls back to the
  default); any other file, or a name outside these rules, stops startup, and with it the
  wiki (ForwardAuth fails closed). SVG is not allowed: opened directly on the wiki's host, it
  could run script there.
- **Applying changes**: restart the gate, with the overlay included
  (`docker compose -f compose.yml -f compose-login-gate.yml restart login-gate`).

## Deployment

[`example_compose.yml`](example_compose.yml) is a Compose overlay for a stack whose wiki is
routed by Traefik on the shared `traefik-public` network. It:

- runs the gate read-only, as nobody, without capabilities and with memory and process limits;
- mounts the stack's theme directory at `/theme`;
- routes `/_login-gate/verify` and `/_login-gate/assets/` to the gate (priority 1000);
- limits the gate's ForwardAuth answers to 64 KiB (`maxResponseBodySize`, Traefik v3.6.9 or
  later). Without it Traefik reads them unbounded and warns about memory exhaustion; with it
  Traefik allocates that much for every answer, so keep it small. A challenge page over the
  limit (CSS and header included) reaches the browser as a bare 401, so keep themes far below
  it. Assets and verification are routed to the gate directly and are not limited;
- prepends the ForwardAuth middleware to the wiki router's middlewares, keeping
  `TRAEFIK_EXTRA_MIDDLEWARES` after it, and makes the wiki service wait for a healthy gate.

Set the service that carries the wiki's router (`web`, or `varnish` when a cache sits in front
of it) and that router's name in its label (`${COMPOSE_PROJECT_NAME}_mediawiki-http` in the
example): with a wrong router name the middleware attaches to nothing and the wiki stays
unprotected. Start the gate first (`--wait` returns once it is healthy), then recreate that
service so it picks up the labels:

```sh
docker compose -f compose.yml -f compose-login-gate.yml config --quiet
docker compose -f compose.yml -f compose-login-gate.yml up -d --wait --no-deps login-gate
docker compose -f compose.yml -f compose-login-gate.yml up -d --no-deps web
```

Always include the overlay in later Compose commands, or the protection is dropped. To roll
back, reattach the original middleware list before stopping the gate:

```sh
docker compose -f compose.yml up -d --no-deps web
docker compose -f compose.yml -f compose-login-gate.yml stop login-gate
```

To check a deployment, open a protected page (e.g. `/wiki/Special:UserLogin`) in a fresh
browser: the first answer is the gate's 403 and the wiki logs no request until the check is
solved; then the original URL opens and the login works. Never cache challenge pages.

## Build and publish

The image is built and pushed from a workstation; CI only lints and tests. To build and push
the checked-out commit (the build context is that commit's tree, not the working directory):

```sh
TAG=$(date -u +%Y%m%d)-$(git rev-parse HEAD | cut -c1-7)
git archive HEAD | docker buildx build --platform linux/amd64 --pull --no-cache --tag wikivisor/login-gate:$TAG --push -
```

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
