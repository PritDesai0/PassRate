# PassRate — Password Security Analysis & Generation Platform

**PassRate** is an enterprise-grade, privacy-first password security analysis and generation platform. Built with modular ES Modules (`/js/`), it features real-time spatial pattern entropy estimation, false-positive resistant personal information analysis, k-Anonymity live password breach lookups, custom passphrase and phonetic password generators, bulk generation with CSV formula injection protection, and a side-by-side comparison engine.

---

## 🔒 Core Architecture & Privacy Model

1. **100% Local Password Analysis**: All password strength analysis, spatial pattern detection, entropy calculations, passphrase generation, and comparison diffs execute locally in the user's browser using JavaScript ES Modules. Passwords are **never transmitted, saved, or logged**.
2. **Accurate Privacy Terminology**:
   - **Password Analysis**: Fully offline & local.
   - **Password Breach Check**: Employs **k-Anonymity** via HaveIBeenPwned (HIBP) by hashing the password with Web Crypto SHA-1 and transmitting only the first **5 characters** of the hash (`/range/{prefix}`). The actual password or full hash never leaves your browser. Result is labeled **"Not Found in Known Breaches"** (acknowledging database coverage limitations).
   - **Email Breach Check**: Queries local Express backend proxy (`/api/breach/email`) over encrypted HTTPS to check public breach datasets (XposedOrNot / official HIBP V3 API key) for metadata on exposed databases (Passwords, Financial Data, DOB, IP addresses) and actionable recovery steps.

---

## 📁 Modular Directory Structure

```text
password-strength-checker/
├── index.html               # Main single-page application UI layout
├── style.css                # Bento grid layout & theme CSS system
├── server.js                # Express backend proxy with HIBP API Key support & static file server
├── package.json             # Node dependencies and npm scripts
├── .env.example             # Environment variable template
├── .gitignore               # Git exclusion rules
├── js/                      # ES Modules directory (Application Entry Point: js/app.js)
│   ├── utils.js             # Rejection sampling, HTML escaper, CSV cell sanitizer, toast engine
│   ├── patterns.js          # Password blocklist, leetspeak decoder, keyboard/seq pattern detectors
│   ├── personal-info.js     # Token-boundary personal data analyzer (eliminates short false positives)
│   ├── entropy.js           # Spatial pattern-based Estimated Entropy math engine (no artificial floor)
│   ├── analyzer.js          # 6-Factor Weighted Scoring Model (NIST 800-63B aligned)
│   ├── breach.js            # k-Anonymity 5-char SHA-1 prefix HIBP lookup
│   ├── generator.js         # Cryptographically secure random password generator
│   ├── passphrase.js        # EFF/Cyber/Nature passphrase generator with custom anchor word warning
│   ├── phonetic.js          # Syllable & NATO pronounceable password generator with spoken guides
│   ├── comparison.js        # Side-by-side password strength comparison & diff engine
│   ├── export.js            # TXT & CSV exporter with formula injection protection & UTF-8 BOM
│   ├── ui.js                # DOM rendering, toast notifications, tab switcher, theme manager
│   └── app.js               # Application Entry Point: DOM event listener binder
└── test/                    # Verification & automated test suite
    ├── test-security.js     # Comprehensive test runner for core engine logic
    ├── test-runner.html     # Web-based unit test runner for browser execution
    └── verify-modules.py    # Python structural integrity auditor
```

---

## 🧠 Security Models & Scoring Math

### 1. Spatial Pattern-Based Entropy Estimation (`js/entropy.js`)
Rather than assuming passwords use pure random uniform distributions ($E = L \times \log_2(\text{charset})$), PassRate estimates **Effective Bit Entropy** by analyzing spatial patterns without artificial floors:
- Base character pool bit value ($\log_2(|S|)$)
- Penalties for sequential keyboard walks (e.g. `qwerty`, `zxcv`)
- Penalties for repeating characters and sequential numbers/letters (e.g. `123456`, `abc`)
- Penalties for dictionary words, common leetspeak substitutions, and years (e.g. `p@ssword2024`)

$$\text{Estimated Entropy} = \max\left(0, \sum_{i=1}^{L} \log_2(|S_i|) - \text{Pattern Penalties}\right)$$

### 2. Weighted Scoring Model (`js/analyzer.js`)
PassRate uses a balanced 6-factor scoring formula aligned with NIST 800-63B guidelines:

| Metric | Weight | Description |
| :--- | :---: | :--- |
| **Password Length** | **25%** | Scaled logarithmically up to 64+ characters |
| **Estimated Entropy** | **30%** | Spatial pattern-adjusted entropy bits |
| **Common Dictionary Blocklist** | **20%** | Deductions for top common leaked passwords |
| **Spatial Patterns & Repeats** | **10%** | Penalties for keyboard walks & runs |
| **Personal Info Match** | **10%** | Deductions for name, nickname, or birthdate inclusion |
| **Character Diversity** | **5%** | Mix of character types (optional per NIST 800-63B) |

---

## 🛡️ False Positive Elimination & CSV Protection

### Personal Information Token Boundaries (`js/personal-info.js`)
Short 2-3 letter character substrings (e.g. matching `al` from `Rahul` inside `Crystal`) previously caused misleading false positives. PassRate enforces a **minimum 4-character token boundary rule**:
- Tokens $< 4$ characters are ignored.
- Only exact name tokens, nicknames, or full birthdates ($\ge 4$ chars) trigger personal information deductions.

### CSV Formula Injection Protection (`js/export.js`)
Exported batch passwords in CSV format are protected against spreadsheet formula execution attacks (Excel, Google Sheets, LibreOffice Calc):
- Any cell starting with `=`, `+`, `-`, `@`, `\t`, or `\r` is automatically prepended with a single quote (`'`).
- UTF-8 Byte Order Mark (`\uFEFF`) is prepended to preserve international character encoding.

---

## 🚀 Running the Project

Because PassRate uses ES Modules (`<script type="module" src="js/app.js"></script>`), web browsers require an HTTP server environment:

### Option A: Node.js / Express Server (Recommended)
1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
2. (Optional) Add your HaveIBeenPwned API Key:
   ```env
   HIBP_API_KEY=your_hibp_key_here
   ```
3. Start the server:
   ```bash
   npm start
   ```
   Open `http://localhost:3000` in your web browser.

### Option B: Python Static HTTP Server
```bash
python3 -m http.server 3000
```
Open `http://localhost:3000` in your web browser.

---

## 🧪 Testing & Verification

PassRate includes automated test runners to verify structural integrity and core logic:

- **Structural Integrity Auditor** (Python):
  ```bash
  python3 test/verify-modules.py
  ```
- **Browser Unit Test Suite**:
  Open `http://localhost:3000/test/test-runner.html` in your browser to run live Web Crypto unit tests.
