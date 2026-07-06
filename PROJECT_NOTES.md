# Project Notes

## Abstract

CyberShield is a browser-based cybersecurity tool that helps users identify phishing risk in URLs and email content. The system analyzes technical and language-based indicators such as insecure HTTP links, raw IP hosts, long domains, account-verification keywords, typo-squatting patterns, suspicious top-level domains, and urgent message language. It generates a risk score and a clear explanation report so users understand why a link or message may be dangerous.

## Problem Statement

Phishing attacks trick users into clicking fake links and sharing sensitive information. Many users cannot manually inspect URLs, sender language, redirects, or suspicious domains. CyberShield solves this by providing an easy-to-use analyzer that explains phishing warning signs in simple language.

## Modules

1. URL Scanner
2. Email Scanner
3. Risk Scoring Engine
4. Explanation Report Generator
5. Indicator Extraction
6. Local Scan History
7. Report Export

## Architecture

User Input -> Scanner UI -> JavaScript Analysis Engine -> Risk Score -> Explanation Report -> LocalStorage History

## Algorithm

1. Accept URL or email text from the user.
2. Extract URLs if email mode is selected.
3. Parse each URL using the browser URL parser.
4. Check security indicators:
   - HTTPS availability
   - IP address host
   - long domain
   - multiple subdomains
   - suspicious keywords
   - nested URL redirects
   - typo-squatting pattern
   - suspicious top-level domain
5. Check email language indicators:
   - urgency
   - account blocking
   - verification pressure
   - attachment bait
6. Calculate score from 0 to 100.
7. Display risk level and explanation.
8. Save report in browser LocalStorage.

## Viva Explanation

CyberShield is not an offensive hacking tool. It is a defensive awareness and detection tool. The main innovation is explainability: instead of only classifying a URL, it tells the user which security signals were found and why each one matters.

## Reminder For Next Projects

After completing CyberShield, build these two cybersecurity projects:

1. Personal Data Leak Scanner
2. Attack Path Visualizer for Web Apps
