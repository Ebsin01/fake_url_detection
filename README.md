# Fake Website Detector

Lightweight Flask-based UI for analyzing URLs and detecting fake/impersonating websites.

## What this repo contains
- `app.py` - Flask application (main server entry).
- `detector.py` - analysis helpers (project logic).
- `templates/index.html` - main page (now links external CSS/JS).
- `static/css/style.css` - site styles (dark + light theme support).
- `static/js/script.js` - frontend logic and theme toggle.
- `test_server.py` - small test helper (if present in repo).
- `requirements.txt` - Python dependencies.

## Prerequisites
- Python 3.8+ installed
- Windows PowerShell (examples below use PowerShell syntax)

## Setup (PowerShell)
Open PowerShell in the project root and run:

```powershell
cd "d:\dani project\cyberSecurity_project\fake-website-detector-main"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Notes:
- If Activation is blocked by execution policy, run PowerShell as Administrator and allow scripts, or use `cmd` activation: `.\.venv\Scripts\activate.bat`.

## Run the dev server (PowerShell)
Set environment variables and start Flask:

```powershell
$env:FLASK_APP = 'app.py'
$env:FLASK_ENV = 'development'
python -m flask run --host=127.0.0.1 --port=5000
```

Then open http://127.0.0.1:5000/ in your browser.

## How to use
- Enter a URL in the input and click `Analyze URL` to POST to the API endpoint.
- The frontend sends a `POST` to `/api/analyze` with JSON: `{ "url": "https://example.com" }`.
- The results panel shows verdict, risk score, and analysis cards.

## Theme (Dark/Light)
- There's a theme toggle button in the top-right corner.
- The theme preference is saved to `localStorage` so it persists between visits.
- CSS variables for both dark (default) and light themes live in `static/css/style.css` under the `body[data-theme="light"]` overrides.

## Development notes
- The inline CSS/JS were moved into `static/css/style.css` and `static/js/script.js`.
- If you modify the CSS or JS, refresh the browser. In dev you may need to clear cache or use hard refresh.

## API (basic)
- POST `/api/analyze`
  - Request: `Content-Type: application/json`
  - Body: `{ "url": "https://example.com" }`
  - Response: JSON with fields like `verdict`, `overall_risk_score`, `is_original`, `matched_brand`, `official_domain`, `domain_analysis`, `ssl_analysis`, `whois_analysis`, `reputation_analysis`, `content_analysis`, `recommendations`.

Example curl (for quick API test):

```powershell
curl -X POST "http://127.0.0.1:5000/api/analyze" -H "Content-Type: application/json" -d '{"url":"https://example.com"}'
```

## Tests
- If `test_server.py` exists and is a runnable test helper, you can run:

```powershell
python test_server.py
```

Adjust per the repository test instructions if different.

## Troubleshooting
- If static assets (CSS/JS) don't load, ensure Flask `static_folder` is configured normally (default) and that `{{ url_for('static', filename='...') }}` is rendered correctly by Flask when serving templates.
- If `app.py` is not the Flask runner, use the file the project expects (check `app.py` contents).

## Want me to verify?
I can start the dev server here and verify the page and the theme toggle if you'd like — tell me to start it and I will. Otherwise, run the commands above locally and report any errors you see.
