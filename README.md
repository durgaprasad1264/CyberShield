# CyberShield - AI-Powered Phishing & URL Risk Analyzer

CyberShield is a free, defensive cybersecurity project that analyzes suspicious URLs and email text. It produces a risk score, explains every warning signal, stores local scan history, and exports a report for review.

## Why This Project Is Unique

- Explainable security report instead of only safe/unsafe output
- Works fully offline in the browser with no paid API
- Includes URL analysis and email phishing analysis
- Stores scan history locally using browser storage
- Useful for demos, viva, and cybersecurity portfolio discussion

## Features

- URL risk scoring from 0 to 100
- Email text scanner with link extraction
- Suspicious keyword detection
- Typo-squatting checks like `paypa1` or `g00gle`
- HTTP vs HTTPS check
- IP-address URL detection
- Redirect/nested URL detection
- Suspicious TLD warning
- Explainable findings list
- Extracted indicators list
- Local scan history
- Downloadable text report

## Tech Stack

- HTML
- CSS
- JavaScript
- Browser LocalStorage

No backend, database, paid API, or installation is required for version 1.

## How To Run

Open `index.html` in a browser.

## Suggested One-Week Plan

Day 1: Understand phishing indicators and run the project locally.

Day 2: Improve URL rules and add more suspicious keywords.

Day 3: Test with safe and suspicious sample URLs.

Day 4: Improve UI and dashboard screenshots.

Day 5: Prepare project report and PPT.

Day 6: Record demo video and create GitHub README.

Day 7: Practice viva explanation and final polishing.

## Future Enhancements

- Chrome extension for real-time URL warnings
- Backend API using Python FastAPI
- Machine learning classifier using a phishing URL dataset
- WHOIS/domain-age lookup
- Safe browser screenshot preview
- Admin dashboard with analytics

## Safety Note

This project is for defensive learning only. Do not collect passwords, clone login pages, or execute suspicious files.
