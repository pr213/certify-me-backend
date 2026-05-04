# CertifyMe Backend Setup Guide

If you are opening this project for the first time, follow these steps.

## What is in this project

- Backend server in `app.py` (Flask)
- Frontend files in `sky/`
- Local SQLite database file `app.db` (created automatically)

## Requirements

- Python 3.10 or newer
- Git
- VS Code or any editor

## Step 1: Clone the repository

```bash
git clone https://github.com/pr213/certify-me-backend.git
cd certify-me-backend
```

## Step 2: Create and activate virtual environment (recommended)

### Windows (PowerShell)

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation:

```bash
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then run the activation command again.

### macOS/Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
```

## Step 3: Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Step 4: Run the app

```bash
python app.py
```

Open this in your browser:

`http://127.0.0.1:5000`

## First run checklist

1. Open the app URL.
2. Sign up with a new account.
3. Log in.
4. Open Opportunity Management and create an opportunity.

## Useful notes

- `app.db` is created on the first run.
- User session is cookie-based.
- Forgot password returns the same success message for all emails.
- Opportunities are stored per admin account.

## Common problems

### `python` is not recognized

Try:

```bash
py app.py
```

If that also fails, install Python and restart terminal.

### Port 5000 is already in use

- Stop the app/process already using port 5000, or
- Change the port in `app.py` in `app.run(...)`.

### Install errors while running pip

Try:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Virtual environment activation is blocked on Windows

Run:

```bash
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then activate `.venv` again.

## Stop the app

Press `Ctrl + C` in the terminal where the app is running.

## Quick run without virtual environment

```bash
python -m pip install -r requirements.txt
python app.py
```
