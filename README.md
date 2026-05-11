# PhishGuard

A Chrome browser extension + Flask backend that detects phishing URLs using a heuristic feature-scoring engine. Fully standalone — no external APIs or ML models required.

---

## Project Structure

```
phishguard/
├── backend/
│   ├── app.py          # Flask API (3 endpoints)
│   ├── detector.py     # Heuristic URL analyser
│   └── requirements.txt
└── extension/
    ├── manifest.json   # Manifest V3
    ├── popup.html
    ├── popup.css
    ├── popup.js
    └── icons/
```

---

## How It Works

The detector extracts ~20 lexical and structural features from a URL:

| Feature | Signal |
|---|---|
| IP address as hostname | Bypasses DNS / hides real destination |
| URL shortener detected | Masks the real destination |
| `@` in netloc | Classic redirect trick: `http://safe@evil.com` |
| Excessive subdomains | Brand impersonation (`paypal.com.evil.xyz`) |
| Suspicious TLD (`.tk`, `.xyz`, etc.) | Free/abused TLDs common in phishing |
| Phishing keywords in URL | `login`, `verify`, `secure`, `account`, etc. |
| High domain entropy | Randomly generated / DGA domains |
| Long URL | Obfuscation by padding |
| Percent-encoding | Obfuscation of path/query |
| HTTP (no TLS) | Weak signal, still worth flagging |

Each feature contributes a weighted score (0–100):

- **0–30** → 🟢 Safe  
- **31–60** → 🟡 Suspicious  
- **61–100** → 🔴 Phishing

---

## Setup & Running

### Backend

```bash
cd backend
pip install -r requirements.txt
python app.py
# → Running on http://127.0.0.1:5000
```

### Chrome Extension

1. Open Chrome → `chrome://extensions`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the `extension/` directory

The extension icon will appear in your toolbar.

---

## API Reference

### `GET /ping`
Health check.
```json
{ "status": "ok", "service": "PhishGuard" }
```

### `POST /predict`
```json
// Request
{ "url": "http://paypal-login.tk/verify" }

// Response
{
  "url": "http://paypal-login.tk/verify",
  "score": 57,
  "label": "suspicious",
  "reasons": [
    "Phishing keyword(s): paypal, login, verify",
    "High-risk TLD: .tk",
    "HTTP (no encryption) — not necessarily phishing but a risk signal",
    "Hyphen in domain name (brand spoofing signal)"
  ],
  "features": { ... }
}
```

### `POST /batch`
```json
// Request
{ "urls": ["https://...", "https://..."] }  // max 20

// Response
{ "results": [ { ... }, { ... } ] }
```

---

## Extending

- **Swap in ML:** Replace `score_url()` in `detector.py` with a trained classifier. The `features` dict maps directly to a feature vector — pass `list(features.values())` to a model.
- **Allowlist/blocklist:** Add a lookup step in `analyse()` before the heuristic scorer.
- **VirusTotal integration:** Add a fallback call to the VT URL scan API when the score is in the 30–60 "suspicious" band.
- **Background auto-scan:** Replace the popup scan button with a `background.js` service worker that fires on `chrome.tabs.onUpdated` and badges the icon.

---

## Limitations

- Heuristic-only — can be evaded by a well-crafted URL with no obvious signals.
- No WHOIS / domain-age lookups (requires external API).
- HTTPS alone does not make a URL safe (many phishing sites use valid TLS certs).
