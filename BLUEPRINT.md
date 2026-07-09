# CyberShield Full Project Blueprint

## Project Title

CyberShield - AI-Powered Phishing & URL Risk Analyzer

## Project Abstract

CyberShield is a defensive cybersecurity web application that helps users analyze suspicious URLs and email messages before interacting with them. The system accepts a URL or email body, extracts security indicators, calculates a phishing risk score, and generates an explainable report. Instead of giving only a binary safe/unsafe output, CyberShield shows why a URL or message is risky by highlighting indicators such as non-HTTPS links, raw IP hosts, typo-squatting patterns, suspicious keywords, redirect-like parameters, risky top-level domains, and urgency-based email language.

The first version is implemented as a free browser-based project using HTML, CSS, and JavaScript. It runs locally without paid APIs, backend hosting, or database setup. For future extension, the same design can be upgraded into a full-stack application with authentication, persistent database storage, REST APIs, ML model integration, and a browser extension.

## Problem Statement

Phishing attacks are one of the most common cyber threats. Attackers create fake URLs, urgent emails, and deceptive domains to trick users into revealing passwords, payment details, or personal information. Many users do not know how to manually inspect domains, URL paths, redirects, or suspicious wording. CyberShield solves this problem by providing a simple analyzer that detects common phishing indicators and explains the reason behind each warning.

## Objectives

- Detect phishing indicators in URLs and email content.
- Generate an easy-to-understand risk score from 0 to 100.
- Provide explainable findings for each detected signal.
- Extract useful indicators such as domains, keywords, and suspicious phrases.
- Store scan history locally for review.
- Export scan reports for documentation or investigation.
- Keep version 1 fully free, local, and safe for academic use.

## Scope

### In Scope

- URL scanning
- Email text scanning
- Link extraction from email body
- Rule-based phishing scoring
- Explainable risk report
- Local scan history
- Downloadable text report
- Browser-only deployment

### Out of Scope For Version 1

- Real-time browser extension warnings
- Live WHOIS or domain-age lookup
- External threat intelligence APIs
- Backend authentication
- Cloud database
- Real malware or phishing execution

## Modules

### 1. User Interface Module

Provides the web interface for selecting URL or email scanning mode, entering suspicious content, viewing score, reading findings, and downloading reports.

### 2. URL Parsing Module

Normalizes and parses the input URL using the browser URL parser. It extracts protocol, hostname, path, query string, and domain-based signals.

### 3. Email Extraction Module

Extracts links from email text and checks suspicious language such as urgency, account blocking, verification pressure, and attachment bait.

### 4. Risk Scoring Engine

Calculates a score from 0 to 100 based on weighted phishing indicators. Higher scores indicate higher phishing risk.

### 5. Explanation Engine

Converts technical detections into clear explanations that a normal user can understand.

### 6. Indicator Extraction Module

Shows useful artifacts such as domains, suspicious keywords, and risky phrases found during the scan.

### 7. Local History Module

Stores the latest scan reports in browser LocalStorage so users can revisit previous scans.

### 8. Report Export Module

Generates a text-based security report containing date, scan type, score, risk level, indicators, and findings.

## Architecture Diagram

```mermaid
flowchart TD
    A["User enters URL or email"] --> B["Scanner UI"]
    B --> C{"Scan Mode"}
    C -->|URL| D["URL Parser"]
    C -->|Email| E["Email Link and Text Extractor"]
    E --> D
    D --> F["Risk Scoring Engine"]
    E --> F
    F --> G["Explanation Engine"]
    G --> H["Risk Score and Findings"]
    H --> I["LocalStorage History"]
    H --> J["Downloadable Report"]
```

## Data Flow

1. User selects URL Scanner or Email Scanner.
2. User enters suspicious content.
3. Application validates input.
4. URL scanner parses the target URL.
5. Email scanner extracts URLs and suspicious phrases.
6. Risk engine assigns scores to detected indicators.
7. Explanation engine generates findings.
8. UI displays score, risk level, findings, and indicators.
9. Report is saved in LocalStorage.
10. User can download the report as a text file.

## Risk Scoring Rules

| Indicator | Example | Risk Impact |
|---|---|---:|
| Non-HTTPS URL | `http://example.com` | High |
| Raw IP host | `http://192.168.1.10/login` | High |
| Long domain | `secure-login-update-bank-example.com` | Medium |
| Multiple subdomains | `login.secure.bank.example.com` | Medium |
| Account keywords | login, verify, password, blocked | Medium |
| Nested redirect URL | `redirect=http://...` | High |
| Typo-squatting | `paypa1`, `g00gle` | High |
| Suspicious TLD | `.ru`, `.tk`, `.xyz` | Medium |
| Urgent email language | act now, blocked, immediately | Medium |
| Attachment bait | invoice, document, `.exe`, `.zip` | Medium |

## Risk Levels

| Score Range | Level | Meaning |
|---:|---|---|
| 0-14 | Likely Safe | No major local warning signs |
| 15-39 | Low Risk | Minor warning signs found |
| 40-69 | Medium Risk | Suspicious indicators found |
| 70-100 | High Risk | Multiple strong phishing indicators |

## Database Design

Version 1 uses browser LocalStorage instead of a server database. The logical database design is below for future full-stack expansion.

### Table: users

| Field | Type | Description |
|---|---|---|
| id | UUID | Unique user ID |
| name | VARCHAR | User full name |
| email | VARCHAR | Login email |
| password_hash | VARCHAR | Hashed password |
| created_at | DATETIME | Account creation time |

### Table: scans

| Field | Type | Description |
|---|---|---|
| id | UUID | Unique scan ID |
| user_id | UUID | Owner user ID |
| scan_type | VARCHAR | `url` or `email` |
| input_text | TEXT | Submitted URL or email text |
| score | INTEGER | Risk score from 0 to 100 |
| risk_level | VARCHAR | Likely Safe, Low, Medium, High |
| summary | TEXT | Human-readable summary |
| created_at | DATETIME | Scan time |

### Table: findings

| Field | Type | Description |
|---|---|---|
| id | UUID | Unique finding ID |
| scan_id | UUID | Related scan |
| type | VARCHAR | `safe`, `warn`, or `risk` |
| title | VARCHAR | Finding title |
| detail | TEXT | Explanation |

### Table: indicators

| Field | Type | Description |
|---|---|---|
| id | UUID | Unique indicator ID |
| scan_id | UUID | Related scan |
| indicator_type | VARCHAR | domain, keyword, phrase, URL |
| value | TEXT | Extracted indicator value |

## LocalStorage Design

Key: `cybershield-history`

Example object:

```json
{
  "id": "uuid",
  "mode": "url",
  "input": "https://secure-paypa1-login.example.com",
  "score": 74,
  "label": "High Risk",
  "summary": "This URL contains multiple strong phishing indicators.",
  "findings": [],
  "indicators": ["domain: secure-paypa1-login.example.com"],
  "urlCount": 1,
  "safeSignals": 1,
  "riskySignals": 4,
  "createdAt": "2026-07-09T10:00:00.000Z"
}
```

## API Design For Future Backend

Version 1 does not need APIs. These endpoints can be implemented later using FastAPI or Node.js.

### POST `/api/scans/url`

Analyze a URL.

Request:

```json
{
  "url": "https://secure-paypa1-login.example.com/verify"
}
```

Response:

```json
{
  "score": 74,
  "riskLevel": "High Risk",
  "summary": "Multiple phishing indicators found.",
  "findings": [],
  "indicators": []
}
```

### POST `/api/scans/email`

Analyze email text.

Request:

```json
{
  "emailText": "Dear customer, verify your account immediately..."
}
```

Response:

```json
{
  "score": 67,
  "riskLevel": "Medium Risk",
  "extractedUrls": [],
  "findings": [],
  "indicators": []
}
```

### GET `/api/scans`

Return scan history for the logged-in user.

### GET `/api/scans/:id`

Return a single saved scan report.

### DELETE `/api/scans/:id`

Delete a saved scan report.

## UI Screens

### 1. URL Scanner Screen

- Text area for suspicious URL
- Analyze button
- Sample button
- Clear button
- Risk score card
- Explanation list
- Extracted indicators

### 2. Email Scanner Screen

- Text area for suspicious email content
- Link extraction
- Urgency and attachment-language detection
- Risk score card
- Findings and indicators

### 3. Scan Result Screen

- Risk score from 0 to 100
- Risk level label
- Short summary
- Number of links, flags, and safe signals
- Download and copy report buttons

### 4. History Screen

- Recent local scans
- Score and timestamp
- View previous report
- Clear history button

### 5. Report Export

- Text report containing score, risk level, summary, indicators, and findings.

## GitHub Folder Structure

```text
CyberShield/
  .gitignore
  index.html
  styles.css
  app.js
  README.md
  PROJECT_NOTES.md
  BLUEPRINT.md
```

## One-Week Timeline

| Day | Work |
|---:|---|
| Day 1 | Finalize requirements, project title, and phishing indicators |
| Day 2 | Build UI layout and scanner mode switching |
| Day 3 | Implement URL parsing and rule-based scoring |
| Day 4 | Implement email scanner and link extraction |
| Day 5 | Add explanation report, indicators, history, and export |
| Day 6 | Test samples, improve UI, prepare screenshots |
| Day 7 | Prepare README, report, PPT, GitHub upload, and viva practice |

## Testing Plan

### Safe URL Tests

- `https://google.com`
- `https://github.com`
- `https://www.wikipedia.org`

### Suspicious URL Tests

- `http://192.168.1.10/login`
- `https://secure-paypa1-login.example.com/verify`
- `http://bank-login-security.example.ru/verify?id=123`

### Suspicious Email Test

```text
Dear Customer,
Your account will be blocked today. Verify your KYC immediately:
http://bank-login-security.example.ru/verify?id=8891
Failure to act now may suspend your account.
```

## Future Enhancements

- Chrome extension for real-time warnings
- FastAPI backend
- Login and database storage
- Machine learning phishing URL classifier
- WHOIS/domain-age lookup
- Threat intelligence API integration
- PDF report generation
- Admin analytics dashboard

## Conclusion

CyberShield is a practical, safe, and explainable cybersecurity project. It is suitable for a final-year CSE project because it combines web development, cybersecurity concepts, rule-based detection, risk scoring, report generation, and a clear path for future AI or ML improvements.
