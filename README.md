# Phishing Email Detection and Risk Scoring Tool

A Django web application that uses transparent, deterministic rules to identify
common phishing indicators. Users can paste an email, receive a score and risk
level, review the evidence, and revisit previous scans stored in SQLite.

This project does not use artificial intelligence or machine learning.

## Features

- Rule-based phishing analysis with a maximum score of 100
- Low, Medium, and High risk classifications
- Evidence for every triggered rule
- Recommended safety actions
- SQLite-backed scan history
- Responsive HTML and CSS interface
- Django admin support
- Automated tests for rules, models, and views

## Project Structure

```text
Phishing Website/
|-- manage.py
|-- requirements.txt
|-- README.md
|-- phishing_detector_project/
|   |-- __init__.py
|   |-- settings.py
|   |-- urls.py
|   |-- asgi.py
|   `-- wsgi.py
`-- detector/
    |-- migrations/
    |   |-- __init__.py
    |   `-- 0001_initial.py
    |-- static/
    |   `-- detector/css/styles.css
    |-- templates/
    |   `-- detector/
    |       |-- base.html
    |       |-- home.html
    |       |-- results.html
    |       `-- history.html
    |-- __init__.py
    |-- admin.py
    |-- apps.py
    |-- forms.py
    |-- models.py
    |-- phishing_rules.py
    |-- tests.py
    |-- urls.py
    `-- views.py
```

## Setup in VS Code

Open the project folder in VS Code, then run these commands in its terminal.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

### macOS or Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

Visit `http://127.0.0.1:8000/` in a browser.

## Useful Commands

Run the automated tests:

```powershell
python manage.py test
```

Create an administrator account:

```powershell
python manage.py createsuperuser
```

Then visit `http://127.0.0.1:8000/admin/`.

## Scoring Rules

| Indicator | Points |
| --- | ---: |
| Urgent language | 15 |
| Credential request | 25 |
| Generic greeting | 10 |
| Suspicious link or URL | 25 |
| Shortened URL | 20 |
| Payment or personal information request | 20 |
| Threatening language | 15 |
| Reward or prize language | 10 |

Scores are capped at 100:

- `0-29`: Low Risk
- `30-59`: Medium Risk
- `60-100`: High Risk

The rules and phrases can be extended in `detector/phishing_rules.py`.

## Important Note

This educational tool highlights common warning signs but cannot guarantee that an
email is safe or malicious. Verify unexpected requests through an independent,
trusted channel.
