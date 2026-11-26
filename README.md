# AI Email Scam Detector (Starter Web App)

A beginner-friendly Flask application that screens pasted email text for common phishing/scam warning signs. It includes a dashboard, risk score, explanation list, and SQLite analysis history.

## Important limitation
This starter uses transparent keyword and URL-pattern rules. It is **not a trained AI/ML classifier**, cannot verify sender identity, cannot establish whether a URL is malicious, and must not be used as the sole basis for security decisions. "Lower Risk" does not mean safe. Never paste real passwords, OTPs, bank details, or confidential emails into a demo app.

## Requirements
- Windows 10/11, macOS, or Linux
- Python 3.10 or newer
- Internet connection only for the first installation of Flask

## Run on Windows
1. Extract the ZIP.
2. Open the `AI_Email_Scam_Detector` folder in VS Code.
3. Double-click `run_windows.bat`, or run these commands in the terminal:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

If PowerShell blocks activation, you can skip activation and run:
```powershell
py -m pip install -r requirements.txt
py app.py
```

4. Open `http://127.0.0.1:5000` in your browser.
5. Press `Ctrl+C` in the terminal to stop the server.

## Project structure

```text
AI_Email_Scam_Detector/
│── app.py
│── detector.py
│── requirements.txt
│── run_windows.bat
│── README.md
│── history.db          # created automatically on first run
│
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── history.html
│   ├── detail.html
│   └── about.html
│
└── static/
    └── style.css
```

## How it works
1. User pastes an email subject and body.
2. Flask sends the text to `detector.py`.
3. The detector checks for pressure language, credential requests, prize claims, unusual payment requests, threats, and basic suspicious URL patterns.
4. It calculates a transparent heuristic score from 0 to 100.
5. The result and reasons are saved locally in SQLite.

## Good next improvements
- Replace the rules with a properly trained classifier using a verified, licensed phishing-email dataset.
- Add sender-domain checks using a trusted threat-intelligence service (with appropriate privacy controls).
- Add unit tests and validation against a held-out test set.
- Add user authentication before deploying for multiple users.
- Use HTTPS, secure secrets, CSRF protection, rate limiting, and production WSGI hosting before deployment.

This app does not fetch or open URLs found in email text.
