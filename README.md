# PIN Timing Lab

A working demonstration of a timing side-channel attack and its fix, built for CS-3002
Information Security.

**Team:** i242105, i242078, i242103

**Live demo:** https://t00ba.pythonanywhere.com/
**Repository:** https://github.com/whichlounge/PIN_Timing_Lab

## What we set out to show

A login check that compares a guess to a secret character-by-character, and stops at the first
mismatch, leaks information through *how long it takes to say no*. A guess that gets further
before failing takes marginally longer to reject. An attacker who can measure that difference
doesn't need to see the secret — they can recover it one character at a time, just from a
stopwatch.

We wanted to show this as something that actually happens, not just something we could describe:
a server with the flaw, a script that exploits it, and the same script failing against a server
that uses a constant-time comparison instead.

## What we built

We built five pieces that fit together:

1. **A benchmark** (`app/timing_benchmark.py`) that measures the two comparison functions
   in-process, with no network in the way, on three fixed public guesses. This is where the
   effect is easiest to see cleanly: the numbers are in nanoseconds.
2. **A small web demo** (`app/patched_server.py`, `app/index.html`) where anyone can try the
   public demo PIN, try a wrong one, and run the benchmark themselves from a browser.
3. **A vulnerable endpoint and an attack script** (`app/patched_server.py`'s `/check-vulnerable`
   route, `attack/attack.py`) — the part that turns the idea into an actual exploit. The attack
   script never sees the secret. It only sends guesses over HTTP and times how long each one
   takes to come back, keeping the slowest guess at each position.
4. **The same attack against a patched endpoint** (`/check-attack-patched`, using
   `hmac.compare_digest`) to show the fix actually closes the gap, not just in theory.
5. **A session, activity log, and lockout layer on `/check-patched`** — the one route styled as
   a realistic login. The first time you open the page we set a session cookie, every check
   against that route is written to a small SQLite log (`app/activity.db`), and the live feed at
   the bottom of the page reads it back in real time. Five wrong PINs in a row from the same
   session locks it out for 30 seconds. This is deliberately a separate layer from points 3–4
   above: it never touches the two attack routes, so it can't add even a fraction of a
   millisecond to the one signal we're claiming is reliably measurable. See "Session, storage,
   and the lockout we added" below for why it's scoped this way, and what it does and doesn't
   defend against.

## What we found

We ran the attack against our own server and recorded the result (`attack/attack_results.csv`,
charted in `app/attack_chart.svg` and shown on the demo page):

- Against **`/check-vulnerable`**, the median response time climbed steadily as the attack locked
  in more correct digits — from about 4 ms to about 20 ms across the six positions. The script
  recovered the full 6-digit PIN in 420 requests (about 3.9 seconds), and the server accepted it.
- Against **`/check-attack-patched`**, the same script, run the same way, saw latency stay flat
  at roughly 0.6–0.8 ms regardless of position. With no timing signal to follow, its "best guess"
  at each position was just noise, and the recovered PIN was rejected.

We didn't trust this on one run. We reran it independently several times over the course of
building this, most recently just before packaging this folder, against a freshly generated
random secret each time, and the attack succeeded every time. It is not a guaranteed result on every
machine — under heavy CPU load or a very noisy connection, the signal can get partly buried, and
raising `SAMPLES_PER_GUESS` in `attack.py` or the delay in the server would restore it — but it is
not a one-off fluke either.

We also didn't just trust the server's JSON responses. We drove the actual web page with a
headless browser — typed the correct PIN and saw "PIN accepted", typed a wrong one and saw
"Incorrect PIN", clicked **Run benchmark** and watched the bars and table render — and kept a
screenshot of that run (`report/browser_verification.png`) as evidence the front end works, not
just the API behind it.

## Session, storage, and the lockout we added

A constant-time comparison fixes exactly one thing: it stops an attacker from *measuring* their
way to the PIN. It does nothing about an attacker who just tries PINs one after another — that's
a different problem (brute force), with a different fix (rate limiting), and we'd called that
out as a known limitation in an earlier pass of this project. Rather than leave it as a footnote,
we built the fix for `/check-patched`, the one route meant to look like a real login:

- **Session identity.** The first time you load the page, the server sets a `pinlab_session`
  cookie (a random id from `secrets.token_hex`). Every later request from that browser carries
  it, so the server can tell "five wrong guesses from the same visitor" apart from "five
  different visitors guessing once each." One deliberate, disclosed trade-off: this cookie is
  *not* `HttpOnly`, so the page's own JavaScript can read it and show it to you in step 05. A
  real login cookie should be `HttpOnly`; we left this one script-readable on purpose, because a
  session you can't see isn't "tangible," and showing you your own session id is the whole point
  of that section.
- **Persistence.** Every attempt against `/check-patched` — accepted or not, correct format or
  not reaching the comparison at all — is written to `app/activity.db`, a plain SQLite file that
  survives a server restart. The live feed in step 05 is reading that file back, not holding
  state in memory; open the page in a **private window** (or a different browser) and you'll see
  a second session's rows arrive in the same feed — two ordinary tabs in the same browser share
  one cookie jar, so they're still the same session, not two.
- **Lockout.** Five wrong PINs in a row from one session locks that session out of
  `/check-patched` for 30 seconds, regardless of whether the PIN it's now sending is correct. The
  server returns `429` with a `retry_after`, and the page counts down live. This is a per-session
  demo, keyed by that browser's cookie, not a global rate limit. One behavior worth knowing: the
  fail counter only resets on a **correct** PIN — it never decays on its own. So once you've hit
  five misses, the lockout clears after 30 seconds, but the very next wrong guess re-arms another
  30-second lock immediately; only a correct PIN actually clears the slate.
- **Why the attack routes are excluded.** `/check-vulnerable` and `/check-attack-patched` are
  never logged and never rate-limited. That's not an oversight — attack.py's whole method is
  hundreds of rapid, repeated requests, which is exactly the traffic pattern a login route should
  throttle. Mixing that defense into the two routes we use to teach timing leaks would also mean
  every logged request pays a small, roughly-fixed write cost, which is a bad trade against a
  signal that's only 0.6–0.8&nbsp;ms wide on the patched side to begin with. We checked this
  empirically before deciding — a version with logging on all three routes still produced a
  correct attack, but the patched endpoint's noise floor rose by about 0.4&nbsp;ms, which is a
  real cost for no real benefit. So the mitigations stay where they're meaningful, and the
  measurement routes stay exactly as fast as the numbers above describe. We also leave these two
  routes reachable on the public hosted copy, not just locally, on purpose: the thing behind them
  is a random 6-digit number regenerated every time the process starts, never reused anywhere else,
  and nothing a real account depends on — so there's no real secret at risk in leaving it
  attackable, and an attack that only ever worked on `localhost` would be a far less convincing
  live demo than one that works against the actual deployed server.
- **What this still doesn't cover.** 30 seconds is a demo-friendly number, not a hardened one; a
  real system would want slower backoff, a cooldown that survives a restart, and per-IP limits in
  front of per-session ones. `app/activity.db` has no secrets in it, but if this were deployed for
  real it would want its own access controls rather than sitting next to the app code.

## Frontend stack

The static chrome — the hero, the mission copy, the attack write-up, the footer — is plain
HTML/CSS, since none of it holds state and a framework would add nothing but overhead. The parts
that actually have state and talk to the backend are built as **React** components (loaded from a
CDN, no build step, transpiled in-browser with Babel standalone): the PIN checker and its lockout
countdown, the benchmark runner, the live activity feed (polling `/activity` every 2.5s), the
guided tour's step/highlight state machine, and the toast notifications. Each is mounted into its
own root (`#checker-root`, `#bench-root`, `#activity-root`, `#tour-root`, `#toast-host`) and they
talk to each other over two tiny `CustomEvent`s rather than a shared store, since there are only
two cross-component signals (push a toast, refresh the feed) and a full state-management layer
would be overkill for that. `app/index.html` has the full implementation if you want to see how a
component is wired up.

## Guiding a first-time visitor

The project brief asks for onboarding, not just a working interface, so the page does two things
beyond the write-up above: a short guided tour runs automatically the first time anyone opens it
(skippable, and replayable later from the link in the footer), stepping through what each section
does and pointing out step 05's live feed; and a few inline **?** buttons next to the terms doing
the most work — *early-exit*, *constant-time*, *session* — open a one-line explanation in place,
so a reader doesn't have to already know the vocabulary to follow along.

## Why there's a small added delay

On real hardware, a *real* early-exit comparison only differs by a few nanoseconds per
character — enough for our in-process benchmark to see, since there's no network in that
measurement, but far too small to survive an actual HTTP round trip once ordinary network and OS
jitter are in the picture. So on the vulnerable route only, `leaky_compare()` adds a small, fixed
3&nbsp;ms delay for every character it gets through before failing. That delay doesn't invent a
leak that isn't there — it scales up a real one by the same fixed amount regardless of which
digit we're trying, so the effect still depends only on *how many characters matched*, never on
which guess we send. The attack script has no way to see this delay or any other server-side
timing value; it only measures the external round trip, exactly as a real attacker outside the
server would have to.

## Project structure

```
PIN_Timing_Lab/
├── README.md                    this file
├── app/                         the live demo — run this
│   ├── patched_server.py        the server: every route, the session/lockout layer, the DB
│   ├── wsgi_app.py              same routes, as a WSGI app — for hosts like PythonAnywhere
│   ├── pythonanywhere_wsgi_example.py   the two lines to paste into PythonAnywhere's config
│   ├── timing_benchmark.py      in-process nanosecond benchmark
│   ├── index.html               the web page (React components for the interactive parts, CDN, no build step)
│   ├── attack_chart.svg         chart of our recorded attack run
│   └── activity.db              created the first time you run the server — not shipped
├── attack/                      the exploit
│   ├── attack.py                recovers a PIN from timing alone
│   └── attack_results.csv       raw data from our recorded run
├── tests/
│   ├── test_demo.py             13 unit tests covering every route, the lockout, and the feed
│   └── test_wsgi.py             6 more tests proving the WSGI entry point matches it exactly
└── report/                      write-up material
    ├── data_flow.svg            diagram of every route and what it guards
    ├── slides.html              short slide deck (open in a browser, or print to PDF)
    └── browser_verification.png screenshot of the demo working end-to-end
```

## How to run it

We tested all of this with Python 3.8+ and no dependencies outside the standard library.
Run every command from inside the extracted `PIN_Timing_Lab` folder.

**1. Start the server:**
```
python3 app/patched_server.py
```
It prints the two hidden attack secrets to the console (for our own grading/verification only —
never shown anywhere a real attacker could see them) and starts listening on port 8000.

**2. Open the demo:** visit `http://127.0.0.1:8000` and try the PIN form and the benchmark button.

**3. Run the attack**, in another terminal, while the server is still running:
```
python3 attack/attack.py --endpoint /check-vulnerable
python3 attack/attack.py --endpoint /check-attack-patched
```

**4. Run the tests:**
```
python3 -m unittest tests.test_demo -v
```

## Threat model

**Assets.** Three secrets: the public demo PIN (`482617` — deliberately not secret, anyone can try
it), and two hidden 6-digit PINs behind `/check-vulnerable` and `/check-attack-patched`, generated
fresh each time the server starts. The `pinlab_session` cookie is not a secret in the
confidentiality sense — it's an identifier, not a credential that grants access on its own.

**Adversary.** We assume a remote network attacker who can send HTTP requests to the server and
measure how long each one takes to come back, nothing more. They cannot read server memory, the
server's source, its console output, or `app/activity.db` directly — if they could, there would be
no need for a timing side channel at all. This is the realistic position of someone attacking a
real login endpoint over the internet: outside the box, stopwatch in hand.

**Trust boundaries.** The server itself is trusted — we are not modeling a malicious or compromised
server, only an honest server with a comparison bug. The browser belongs to an honest user, with
one deliberate exception: the `pinlab_session` cookie is not `HttpOnly`, so any script running in
that browser (including, hypothetically, an injected one) could read it. We accept that because
this demo has no XSS surface of its own to exploit it through, and because showing the session id
to the user is a project requirement; a real deployment would make this cookie `HttpOnly` and
accept that it can no longer be displayed back to the user directly.

**Guarantees.** `/check-attack-patched` guarantees that comparison time doesn't depend on how much
of the guess is right — that's the whole fix, and our data backs it up (flat 0.6–0.8 ms, no
trend). It does **not** guarantee anything about total request time, which still varies with JSON
parsing, the OS scheduler, and the network. It also does not, by itself, protect against brute
force — an attacker with no lockout in front of them could still try all 10⁶ PINs given enough
time. That's a separate concern with a separate mitigation (see "Session, storage, and the lockout
we added" above), deliberately scoped to `/check-patched` only so it never touches the two routes
whose job is to stay exactly as fast and exactly as measurable as the numbers in this README
describe.

**Out of scope.** This runs over plain HTTP on `127.0.0.1` for a classroom demo, so network-layer
attacks (TLS stripping, a man-in-the-middle reading or altering traffic) are not addressed and are
not the point of this project — the vulnerability under test is in the comparison function, not
the transport.

## Key and secret lifecycle

- **Generation.** All three secrets (`DEMO_PIN` is fixed and public by design; the two attack
  secrets) are generated with `secrets.choice`/`secrets.token_hex` — a CSPRNG, not `random` — at
  server startup for the attack secrets, and per-browser for the session id.
- **Distribution.** The attack secrets are never distributed anywhere; they exist only inside the
  running server process, which is exactly what makes them suitable as something to attack
  "blind." The session id is the one thing we do distribute, to the one browser that owns it, via
  a standard `Set-Cookie` on first visit.
- **Storage.** The attack secrets live only in process memory — never written to disk, never
  logged, never returned in any response body. `app/activity.db` stores session ids and
  accept/reject outcomes for `/check-patched` only, never a PIN value itself.
- **Revocation and rotation.** Restarting the server immediately rotates both attack secrets —
  there's no manual revocation flow because there are no accounts to revoke access from, which is
  the right amount of key management for a stateless classroom demo and not something we'd claim
  is production-ready. Session cookies expire on their own after `Max-Age=86400` (24 hours); we
  don't implement a server-side "log out everywhere" endpoint, since that's outside this project's
  topic.
- **What production would add.** A real deployment would want scheduled key rotation instead of
  "restart to rotate," `HttpOnly` + `Secure` cookies, secrets held in a proper secret store rather
  than process memory, and a revocation list rather than relying on process restarts.

## Deploying to PythonAnywhere

`patched_server.py` opens its own listening socket (`ThreadingHTTPServer`), which works great
locally but doesn't fit PythonAnywhere's free tier: a free account can't bind an arbitrary port,
it can only hand PythonAnywhere a **WSGI application object** that their own server calls per
request. So we added `app/wsgi_app.py` — not a second copy of the demo, just a thin adapter that
calls the exact same functions (`leaky_compare`, `compare_digest`, the session/lockout layer, the
SQLite log) through WSGI's calling convention instead of a raw socket. `tests/test_wsgi.py` checks
that every route behaves identically through both entry points.

Steps, assuming a free PythonAnywhere account:

1. **Get the code onto PythonAnywhere.** Open a Bash console there and run
   `git clone <your-repo-url>` (outbound access to github.com is allowed on the free tier).
2. **Web tab → Add a new web app → Manual configuration → Python 3.1x** (skip the
   Django/Flask options — this project doesn't use a framework).
3. **Set the working directory** to the repo's `app/` folder.
4. **Edit the WSGI configuration file** (the link is on the same Web tab page). Replace its
   contents with the two real lines from `app/pythonanywhere_wsgi_example.py` — point
   `project_app_dir` at your actual path (something like
   `/home/yourusername/PIN_Timing_Lab/app`), then `from wsgi_app import application`.
5. **Reload the web app** (green button, top of the Web tab). Your demo is now live at
   `yourusername.pythonanywhere.com`. (Ours is live at https://t00ba.pythonanywhere.com/.)

Two things worth knowing about this path:

- A reload restarts the process, so the **in-memory lockout state** (`FAILS`) resets — anyone
  who was locked out gets a clean slate. `activity.db` is a file, not memory, so it does **not**
  reset on reload; it keeps accumulating across reloads until you delete it yourself. (Both are
  still fine to lose at any point, per "a convenience feed, not a security record" above — just
  worth knowing they don't reset at the same time.)
- The attack secrets normally printed to the console on startup (for our own grading/verification)
  won't appear anywhere on a WSGI host, since nothing calls `patched_server.py` as `__main__` here.
  That's fine for the hosted copy — we still have the printed secrets from our local runs, and the
  routes behave identically either way.

We also considered Render, which needs no code changes (the socket server already reads `HOST`
and `PORT` from the environment), but its free web services now require a card on file, which is
why we went with PythonAnywhere instead.

## What's left before submission

A GitHub repository and the PythonAnywhere deployment above are the last two pieces.

## Questions we made sure we could answer

We put together a short list of the questions we'd expect to be asked about this, so everyone in
the group can answer any of them, not just whoever wrote that part:

- **Why do all the guesses have the same length?** So the only thing that can vary between
  guesses is *where* the mismatch is, not whether length itself leaks something.
- **Why take a median instead of a single timing sample, or a mean?** A handful of unusually
  slow samples (a GC pause, a scheduling hiccup) pull a mean off badly; the median shrugs them off.
- **Why do the benchmark's bars share one scale?** So the two bars in every pair are visually
  comparable to each other and to every other pair on the page.
- **Why can a browser request feel slower than the benchmark's own numbers?** The benchmark times
  only the comparison call, in-process. A browser request adds HTTP, JSON parsing, and the
  response round trip on top of that.
- **Why does `/check-vulnerable` need an artificial delay to be attackable at all?** Because the
  real signal is nanoseconds, and that's invisible once a request goes over HTTP. The delay is
  fixed, disclosed, and the same regardless of which digit is tried — it's amplifying a real
  effect, not manufacturing one.
- **Why is `/check-attack-patched` a separate secret from the public demo PIN?** The public PIN
  (`482617`) is deliberately not secret — it's what anyone can try in the form. The attack needs
  something genuinely unknown to fail against, so it gets its own independently generated secret.
- **What would happen on a much noisier network?** The 3 ms signal could get buried in jitter,
  the same way the *real* nanosecond-scale signal already is over ordinary HTTP — which is
  exactly why we needed the disclosed amplification in the first place.
