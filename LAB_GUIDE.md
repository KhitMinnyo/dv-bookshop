# Bookshop Lab Guide

This project contains the intentionally vulnerable Flask and SQLite bookshop plus isolated companion and infrastructure exercises. Use it only on a machine or private lab network you control. The main app binds to `0.0.0.0:5005`, enables Flask debug mode, and exposes an unauthenticated instructor panel at `/lab`.

## Start and reset

```sh
./install.sh
./run.sh
```

Open <http://127.0.0.1:5005>. Stop the server with Ctrl+C. Restore seed users, shop and race databases, uploaded files, and default vulnerability toggles with `./reset.sh`. Reset the lab while the server is stopped because open SQLite connections and active requests can interfere with database replacement.

For development checks, install the same requirements and run `python -m pytest`. The test fixtures redirect databases, config and uploads into a temporary directory; they do not use the checked-in databases.

## Linux architecture support

The main application and Docker based labs support both **Linux amd64** (including amd64 Kali Linux) and **Linux arm64/aarch64**. The Dockerfiles use official multi-architecture Python, Debian, Alpine, PostgreSQL, Redis, Nginx, Varnish, Mosquitto and Moto images; no `platform: linux/amd64` override is required.

On a native Linux host, install Python 3.12 or newer, Docker Engine with the Compose plugin, and Git. Then use the same commands on either architecture:

```sh
./install.sh
./run.sh
```

For the containerized main app:

```sh
docker compose up --build
```

To build an image for both architectures from a Docker Buildx host, use:

```sh
docker buildx build --platform linux/amd64,linux/arm64 -t your-registry/dv-bookshop:tag --push .
```

The Android reversing fixture is separate: it requires an Android SDK, JDK and Gradle installation compatible with the installed toolchain. The Python and Docker labs are the cross-architecture supported set; Android emulator images and native reversing tools depend on the host and emulator architecture.

## Suggested learning sequence

1. Read the application routes and templates, then map user input to database queries, output contexts and authorization checks.
2. Work through the main app by category: authentication and SQL injection; XSS and output handling; CSRF and state changes; IDOR and ownership; uploads and file paths; command execution and URL fetching; data exposure; business logic; tokens and JWT.
3. Use `/lab` to switch its six supported controls between insecure and secure behavior, changing one control at a time. These controls are demonstrations, not a complete remediation layer for the application.
4. Compare the main app with companion labs, which model additional protocols and deployment scenarios. Follow each lab's README and cleanup steps before starting it.
5. Use `infra-labs/README.md` and its sub-lab guides to compare gateway and hardening configurations.
6. Reset seeded data between exercises and record evidence, affected route, impact and a concrete remediation in your own notes.

## Lab inventory

The README's 13-category table describes the main bookshop application. `app.py` currently exposes six independently persisted difficulty controls: `A5_sqli_login`, `A7_sqli_search`, `B1_xss_search`, `D1_idor_profile`, `E2_rate_limit`, and `JWT_verify`. Other exercises in the application are fixed behavior and are not switched by the panel.

Additional exercises live in `companion-labs/` and `infra-labs/`. Their dependencies, runtime requirements and cleanup vary by lab; consult the local README before use. Some need Docker, Android tooling, or other services.

## Safety and state

The main app is deliberately unsafe and is unsuitable for public or production use. Debug mode, the unauthenticated lab panel, predictable secrets, and vulnerable routes make network isolation essential. The included seed accounts and data are training fixtures. `./reset.sh` removes files inside the main app's upload directory and recreates its three main databases and clears learning progress; it does not reset optional or companion labs. Back up any student work stored in the upload directory before resetting.

## Learning workspace

Sign in with a seeded account and open `/learn`. Six exercises correspond to the six supported lab controls. Guided mode includes expandable hints; challenge mode shows the objectives without hints. Mode selection does not change vulnerability controls. Instructors still use `/lab` to change those shared settings.

Each account can save a status and up to 4000 characters of notes per exercise. These are self-reported learning records, not automatically verified findings or grades. Progress persists in `learning.db`; the selected mode lives in the browser session. Full reset clears all progress and the resetting browser's session. As elsewhere in this intentionally vulnerable app, session identity is not a production security boundary. Do not store private data in notes.

## Docker (main application only)

With Docker Engine and the Compose plugin installed:

```sh
docker compose up --build
```

Open <http://127.0.0.1:5005>. Compose publishes only on host loopback. The image runs as a non-root user with debug mode disabled. Named volumes preserve databases, lab controls, progress and uploaded files across restarts. Companion and infrastructure labs are not started by this Compose file.

Stop with `docker compose down`. To reset the main app while it is stopped:

```sh
docker compose stop bookshop
docker compose run --rm --no-deps bookshop python -c 'from app import full_lab_reset; print(full_lab_reset())'
docker compose up -d
```

To remove all container lab data, including saved notes, use `docker compose down --volumes`. Container isolation does not make the vulnerable application suitable for public deployment. Some command-execution exercises need tools that are not installed in the slim image. Docker build and runtime have not been verified in the current development environment because Docker is unavailable.

For direct Python startup, `BOOKSHOP_DATA_DIR` overrides the database/config/progress directory, `BOOKSHOP_HOST` overrides the bind address, and `BOOKSHOP_DEBUG=0` disables debug mode. Uploads retain the `static/uploads` path. Direct startup retains the original lab defaults when these variables are absent.
