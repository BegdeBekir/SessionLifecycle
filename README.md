<div align="center">

# SessionLifecycle

**Prove whether sessions and tokens actually stop working when they should — logout, password change, expiry, fixation and refresh-token rotation.**

[![build](https://github.com/BegdeBekir/SessionLifecycle/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/SessionLifecycle/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/SessionLifecycle?label=release&color=orange)](https://github.com/BegdeBekir/SessionLifecycle/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

SessionLifecycle answers one question the scanner does not: when the server has a reason to end a session —
the user logged out, changed their password, or the token expired — does the session **actually stop working**? It
works for cookie sessions and bearer tokens (JWT or opaque) alike; the token format does not matter, only its
lifecycle. In Burp it is listed as **SessionLifecycle – Session Termination Tester**. Every check is decided by a **probe** (a tester-chosen authenticated request), and the tool logs in by
itself to mint fresh sessions, so your own session is never killed while testing.

## Features

- **Logout invalidation**: captures a session, sends your logout request, and re-sends the probe — if the session still authenticates, logout was client-side only (Medium; High for stateless bearer tokens).
- **Password-change invalidation**: changes the password from one session and checks whether other sessions issued before the change still work (High).
- **Session fixation**: logs in while presenting a session id chosen *before* login and checks whether that id is valid afterwards; also flags passively when the session id is not regenerated at login (High).
- **Refresh-token rotation & reuse**: replays the refresh flow (use R, reuse R, then the rotated token) to detect missing single-use rotation and missing reuse detection, per the OAuth 2.0 Security BCP (Medium).
- **Expired token accepted**: sends the probe with an expired JWT (exp in the past) and reports if it still authenticates (High); passively notes JWTs with a very long declared lifetime.
- **Concurrent sessions**: reports (informational) whether two fresh logins are valid at the same time.
- **Calibrated oracle, not status codes**: proves the probe can tell authenticated from unauthenticated first, and reports **UNVERIFIABLE** instead of guessing when it cannot — including when a decisive request gets no response, which is never read as "session rejected".
- **Settings checked as you type**: a malformed target, request or expired JWT is flagged in red next to the field, and a check skipped because of it says so in the results; failures are logged with the target and phase and counted in the tab.
- Results table with full evidence (login, before, action, after), Burp scanner issues for confirmed findings, HTML/Markdown report export, settings saved in the project.

## Compared with similar extensions

The nearest BApp Store extension, **Session Timeout Test**, only measures idle/absolute **timeout** — it does not test logout, password change, fixation, expiry enforcement or refresh rotation, which are what SessionLifecycle proves. **Autorize**, **Auth Analyzer**, **AuthMatrix** and **Multi Session Replay** replay traffic with another session to compare authorization between users; none of them verify that a credential is *destroyed* when it should be. The JWT extensions — **JWT Editor**, **JWT Scanner**, **JSON Web Tokens** and **JOSEPH** — forge, sign, crack and edit tokens; SessionLifecycle deliberately does none of that and instead tests only a token's lifecycle, so it is useful for opaque tokens and cookies too.

- It **mints its own sessions** from a login request, so testing never kills the tester's session, and it auto-detects the session carrier.
- It decides every verdict from a **calibrated probe** (authenticated vs stripped), never from a status code, and reports **UNVERIFIABLE** rather than guessing.
- It covers the full lifecycle in one place: logout, password-change, fixation, expiry and OAuth refresh-token rotation/reuse.

## How it works

1. Give SessionLifecycle a **login request** (it replays this to mint fresh sessions) and an authenticated **probe request** (e.g. `GET /api/me`).
2. **Calibrate**: the tool logs in, sends the probe with the fresh session and with it stripped, and confirms the two responses differ — so no verdict ever rests on a status code alone.
3. Run any check. Each one mints its own session(s), performs the lifecycle action, and re-sends the probe.

| Check | Finding when… |
|---|---|
| **Logout invalidation** | the session still authenticates after logout |
| **Password-change invalidation** | a pre-change session still works after the password is changed |
| **Session fixation** | a session id set before login is valid after login |
| **Refresh rotation / reuse** | a refresh token is reusable, or a rotated token is not revoked on reuse |
| **Expired token accepted** | a JWT whose `exp` is in the past still authenticates |
| **Concurrent sessions** | (info) two fresh logins are valid at once |

## Installation

### Prebuilt JAR (recommended)

1. Download **`SessionLifecycle.jar`** from the [latest release](https://github.com/BegdeBekir/SessionLifecycle/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **SessionLifecycle** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Browse the target through Burp while logged in. Right-click your login request → **SessionLifecycle: use as login request**, and an authenticated request → **use as probe request** (set the logout / password-change / refresh requests the same way if you want those checks).
2. Open the **SessionLifecycle** tab, check the **Target**, and click **Calibrate probe**. If it reports *not calibrated*, pick a probe whose response clearly changes when authenticated.
3. Click the check you want (or **Run all checks**). Each button first explains exactly what it will send.
4. Fix anything shown in red under the fields first: a check whose settings are invalid is skipped and reported as UNVERIFIABLE with the reason. Red rows are confirmed findings; open the evidence tabs to see the login, the before/after probes and the lifecycle action that prove the verdict.
5. For the expired-token check, paste an already-expired JWT or use a probe whose `Authorization` carries one.

## Settings

- **Target** and **HTTPS** — where the requests are sent.
- **Login request** — replayed to mint fresh sessions (so your own session is never affected).
- **Probe request** — the authenticated oracle; calibrate it before running checks.
- **Logout / Password-change / Refresh requests** — optional, enable the matching checks.
- **Expired JWT to test** — optional; otherwise the JWT in the probe's `Authorization` header is used.
- **Report confirmed findings as Burp issues**.

Invalid values (a target with a scheme or path, a request without a `METHOD /path HTTP/1.1` line, a refresh request without `refresh_token`, a JWT that is not expired) are shown in red under the fields when you edit or save them. Nothing runs automatically except passive observation; every button confirms what it will send first. Scanner issues need Burp Suite Professional; everything else works in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

Session not invalidated on logout (Medium/High), Sessions not invalidated on password change (High), Session fixation (High), Expired token still accepted (High), Refresh token is not rotated / reuse not detected (Medium), and passive notes for a session id not regenerated and a long-lived JWT.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| SessionLifecycle tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/SessionLifecycle.jar`.

```bash
git clone https://github.com/BegdeBekir/SessionLifecycle.git
cd SessionLifecycle
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/SessionLifecycle.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.sessionlifecycle` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/SessionLifecycle/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/sessionlifecycle/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| **SessionLifecycle** (this one) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
