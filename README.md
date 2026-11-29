# PhishGuard — AI-Based Phishing URL Detection

A lightweight machine-learning web application that checks URLs for common phishing patterns. It uses a local Random Forest classifier built with Python and scikit-learn. **No paid AI API, external inference service, or GPU is required.**

## Features
- Enter a URL with or without `https://`.
- Extract lexical and structural URL features, including URL length, hostname structure, suspicious terms, IP addresses, punycode, shorteners, and unusual symbols.
- Classify a URL as **Potential phishing** or **Likely legitimate**.
- Display model confidence and explainable inspection signals.
- Evaluate the classifier with a stratified hold-out test split.
- Run locally or deploy as a small Flask web service.

## Technology
Python 3.11+, Flask, scikit-learn (Random Forest), pandas, joblib, HTML, CSS, and JavaScript.

## Run locally
```bash
git clone https://github.com/Elvmeen/phishing-detection.git
cd phishing-detection
python -m venv .venv

# Windows PowerShell
.venv\\Scripts\\Activate.ps1

# macOS / Linux
# source .venv/bin/activate

pip install -r requirements.txt
python train_model.py
python app.py
```
Open http://127.0.0.1:5000 in your browser.

The model is trained from `data/urls.csv` when `model.joblib` does not exist. The generated model file is excluded from Git; the app recreates it at startup.

## API
`POST /api/analyze`
```json
{"url":"https://example.com/login"}
```
`GET /api/health` returns service and model status.

## Dataset and evaluation note
The included CSV is a small, curated educational sample of legitimate-looking and phishing-style URLs. It is included so the project can run offline and demonstrate the full machine-learning workflow. It is **not** a verified, production-grade threat-intelligence feed. The reported hold-out score measures performance only on this small sample and must not be presented as real-world detection accuracy. For a stronger research evaluation, replace or extend the CSV with a larger, dated, independently verified dataset such as a properly licensed PhishTank or URLhaus export, document its collection date, remove duplicates, and use a time-based test split.

## Safety limitations
- This is an educational prototype, not a browser security product.
- A high confidence score does not prove that a site is malicious or safe.
- The app analyses the URL string only. It does not visit the site, inspect page content, check certificate reputation, or query live threat feeds.
- Do not enter passwords, payment details, or other sensitive information based only on this tool's result.

## Deployment
The repository includes `render.yaml` for deployment on Render. Connect the repository to Render and create a web service from the included blueprint. The free service may take time to wake after inactivity.

## License
MIT
