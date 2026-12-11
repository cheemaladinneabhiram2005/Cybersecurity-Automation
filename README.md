# Cyber Security Automation Dashboard

A Python/Flask portfolio project for manually initiated, authorized defensive checks. It brings several small security utilities, per-user history, and basic administration into one web application.

## Problem

Basic security checks are often performed with separate utilities, and their results can be difficult to organize or revisit. Small teams and learners need a simple way to run approved checks and keep a record of what was reviewed.

## Solution

The dashboard gives authenticated users one place to run selected checks, view results, and review their own activity. Port checks stream progress as each selected port is checked. The project is a learning and demonstration prototype; it is not a full security monitoring platform.

## How it works

1. A user signs in and selects a check from the dashboard.
2. Flask validates the submitted input and calls the matching scanner or analyzer.
3. The result is displayed in the browser and recorded in the configured database.
4. The dashboard and history page show activity belonging to the signed-in user.

For port checks, the browser receives newline-delimited progress updates from a user-started request. The scan is not continuous or scheduled.

## Features

- TCP port checks for a user-selected list of at most 100 ports, with live per-port progress
- Private-network host discovery limited to `/24` or smaller networks
- Optional Nmap integration when the executable is installed
- Password-strength heuristics and text/file log analysis
- File integrity hashes (MD5, SHA-1, and SHA-256)
- Local heuristic threat-indicator lookup and heuristic exposure analysis
- Sign-in, role-based administration, audit logs, notifications, and per-user history
- SQLite by default, with PostgreSQL support
- PDF reports when ReportLab is installed
- Demo billing callback only; no real payments are processed

## Technology

- Python 3 and Flask
- SQLite or PostgreSQL
- Jinja templates, HTML, CSS, and browser JavaScript
- Optional Nmap executable
- Pytest

## Run locally on Windows

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
python app.py
```

Open `http://127.0.0.1:5000`. The local server binds to this computer by default. The first registered account becomes the administrator.

Run the test suite:

```powershell
python -m pytest -q
```

## Docker

Copy `.env.example` to `.env`, set `SECRET_KEY` to a random value, then run:

```powershell
docker compose up --build
```

The local Compose setup binds to `127.0.0.1:5000` and stores its SQLite database under `data/`. Do not use a placeholder secret or expose the development setup publicly.

## Safety and current limitations

- Only run checks against systems you own or are explicitly authorized to assess.
- Port checks are limited to 100 selected ports per request; network discovery is limited to private `/24` networks or smaller.
- Results from exposure analysis and indicator lookup are heuristics, not confirmed vulnerabilities or proof that a system is safe.
- Port checks show live progress only after a user starts a check. There is no background or continuous network scanning.
- Billing is demonstration-only. It does not collect card details or process real charges.
- This project does not currently include enterprise SSO, a background job queue, a production alert pipeline, or a full payment integration.

## Explain it in an interview

**Problem:** Basic security checks and their results can be scattered across tools, making it harder for a small team to review activity consistently.

**Solution:** I built an authenticated Flask dashboard that brings selected defensive checks and per-user history together. Users start a check, see its result (with live progress for port checks), and can revisit their activity later.

**30-second introduction:**

> “I built a Cyber Security Automation Dashboard as a portfolio project. It helps organize a few basic, authorized defensive checks in one place, including selected-port checks, log analysis, password-strength checks, and file hashing. I used Flask and Python for the application, SQLite for local data, and browser JavaScript to stream port-check progress. I added sign-in, roles, and per-user history. It is a prototype, not a production monitoring product, and I designed the network checks to be manually started and bounded.”

## Resume entry

**Cyber Security Automation Dashboard** | Python, Flask, SQLite, HTML/CSS/JavaScript

- Built an authenticated Flask dashboard that combines selected-port checks, private-network discovery, log analysis, password-strength heuristics, file hashing, and local indicator lookups.
- Added per-user activity history, role-based administration, and incremental progress/results for user-started port checks.
- Kept network checks bounded and documented the limitations of heuristic findings; billing remains a demo-only callback.
