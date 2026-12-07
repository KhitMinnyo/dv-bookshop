# Bookshop Lab Guide

This project contains the intentionally vulnerable Flask and SQLite bookshop plus isolated companion and infrastructure exercises. Use it only on a machine or private lab network you control. The main app binds to `0.0.0.0:5005`, enables Flask debug mode, and exposes an unauthenticated instructor panel at `/lab`.

## Start and reset

```sh
./install.sh
./run.sh
```

Open <http://127.0.0.1:5005>. Stop the server with Ctrl+C. Restore seed users, shop and race databases, uploaded files, and default vulnerability toggles with `./reset.sh`. Reset the lab while the server is stopped because open SQLite connections and active requests can interfere with database replacement.

For development checks, install the same requirements and run `python -m pytest`. The test fixtures redirect databases, config and uploads into a temporary directory; they do not use the checked-in databases.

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

The main app is deliberately unsafe and is unsuitable for public or production use. Debug mode, the unauthenticated lab panel, predictable secrets, and vulnerable routes make network isolation essential. The included seed accounts and data are training fixtures. `./reset.sh` removes files inside the main app's upload directory and recreates its three main databases; it does not reset optional or companion labs. Back up any student work stored in the upload directory before resetting.
