# Eye (eye-mcp)

Self-hosted MCP server that lets an AI assistant **look at the web**. It returns real
screenshots as images the model can see:

- `get_page_screenshot`: open a public web page and return a screenshot plus the observed state
  (final URL, title, HTTP status, text snippet). Optional scroll, click, wait, type and extra screenshots.
- `get_video_frames`: return frames from a video at chosen timestamps (direct video URL, YouTube link,
  or public Instagram reel link).
- `browser_session`: only with a per-user key (see Security). Not available in the default anonymous mode.

A small REST twin exists: `POST /api/frames`. Health: `GET /health`.

This is a self-host project. There is no hosted instance and nothing to sign up for.

## Status: partially tested

Tested by the author on the code in this repo: capture of ordinary public pages in headless Chromium
(example.com, example.org, Hacker News, W3Schools, a stock-screener homepage), refusal of private and
metadata addresses and `file://`, no-token loopback binding, token mode returning 401 without a key.

Pages can render partially (some images or ads fail, large banners, blank areas). The tool reports HTTP errors
and failed resources instead of hiding them, and a block page is returned as a block page (one test
returned Wikipedia's HTTP 429 error page).

Not tested or known weak: the optional Obscura engine (OBSCURA=1) and the Docker build, load or many users at once,
real Claude or ChatGPT clients, Instagram reels (failed in the author's live tests, treat as unreliable),
YouTube frame capture. This route is unverified and unreliable: it failed closed in the author's live tests on a
datacenter server, it depends on third-party converter sites (below), and being able to reach them does not
guarantee a capture.

## Run

Needs Node 20+. Page screenshots need Playwright's Chromium: `npx playwright install chromium`. By default
(`OBSCURA` unset) the server uses this Chromium route, which is the route the author tested. Video frames also
need `ffmpeg` and `yt-dlp` on PATH. The optional Obscura engine is used only if you build it and set `OBSCURA=1`
(the Docker image contains the binary but does not turn it on).

```bash
npm install
npx playwright install chromium
npm start        # no login, listens on 127.0.0.1:8080 only
# MCP (Streamable HTTP): http://127.0.0.1:8080/mcp
```

Docker (builds the Obscura engine from source, takes a while; this build was not run by the author). Inside a
container the server must listen on all container interfaces, so no-login use needs two explicit opt-ins. Publish
the port to your own machine only:

```bash
docker build -t eye-mcp .
docker run -p 127.0.0.1:8080:8080 -e HOST=0.0.0.0 -e ALLOW_ANONYMOUS_REMOTE=1 eye-mcp
```

Here `127.0.0.1:` in `-p` is what keeps it local: only your machine can reach the port. Anything else that can
reach the container (other containers on the same Docker network, or a `-p 8080:8080` without `127.0.0.1:`) gets
open, login-free access. To expose it beyond your machine, use a token instead:
`-p 8080:8080 -e MCP_TOKEN=choose-a-long-random-token`. Add `-e OBSCURA=1` to use the Obscura engine.

Resources: a capture needs a real browser, so it needs real memory and CPU. The author has not benchmarked a
minimum; a small (about 512 MB) host is likely too tight for heavy pages, but that is an estimate. Captures run
one at a time with a short queue.

## Security (read before exposing it)

- Default: no login and loopback only. Anything on your own machine can use it.
- To reach it from a network, set `MCP_TOKEN` (every request then needs `Authorization: Bearer <token>`
  and the OAuth flow needed by some clients is served), or set `HOST` plus `ALLOW_ANONYMOUS_REMOTE=1`,
  which lets anyone who can reach the port spend your CPU, memory, bandwidth and IP reputation.
  There are no per-user abuse limits beyond the shared queue.
- Without a token every caller is one shared anonymous user: no kept sessions and no saved logins.
- Requests to private, loopback, link-local and non-http(s) targets are refused, including after DNS
  resolution and for browser subrequests. `PUBLIC=1` with `ALLOWED_HOSTS` pins direct video URLs to a
  list. A redirect or DNS change in the middle of ffmpeg/yt-dlp fetches is not pinned in non-public mode.
- Credentials page and saved logins are off unless `EYE_CREDENTIALS=1`. Nothing in this project requires
  an account or signup.
- Captures fetch whatever URL you give from your machine, so the target site sees your IP. Only point it
  at pages you are allowed to access.

## Browser behavior you should know about

With `OBSCURA=1` the engine is Obscura run with its `--stealth` flag (upstream describes it as fingerprint
randomization and tracker blocking). The default Chromium route also hides common automation signals
(`navigator.webdriver`, plugins, languages). Cookie banners are only rejected or closed, never accepted.
Captchas are detected, not solved. Sites' terms may restrict automated access: use this only where
you are allowed to, and respect each site's terms.

## Third-party services and components

- The YouTube route can send the video URL to third-party converter sites (ytmp3.nu and y2mate.is) and to
  YouTube. They are not run by this project, can change or disappear, and have their own terms and privacy
  policies.
- The Docker image downloads yt-dlp and the GPL-3.0 bgutil-ytdlp-pot-provider plugin at build time, and
  builds the Apache-2.0 Obscura engine from source with a patch. See NOTICE.

## Connecting a client

Remote MCP clients (for example Claude custom connectors) need a public HTTPS URL, so you must put your own
server behind your own HTTPS. Plan and availability rules for connectors change; check your client's current
documentation. Direct MCP calls were tested; real Claude and ChatGPT clients were not.

## License

MIT for this project's own code, see LICENSE. Third-party notices are in NOTICE.
