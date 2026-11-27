# PrivacyShield — Intelligent Client-Side PII Detection & Data Sanitization Platform

**PrivacyShield** is a 100% browser-based Personally Identifiable Information (PII) detection and data sanitization platform built with **HTML5, CSS3, and Vanilla JavaScript**. All scanning, Luhn validation, masking, and file exports run locally on your device—no data is ever uploaded to any server or external API.

---

## Problem Statement
Organizations, students, and developers frequently share support tickets, server logs, resumes, and CSV exports that accidentally contain sensitive PII (emails, phone numbers, IP addresses, Indian PAN/Aadhaar numbers, and credit cards). Sharing raw data creates privacy, security, and compliance risks.

## Proposed Solution
PrivacyShield provides an instant, zero-backend workspace where users can paste text or upload `.txt` / `.csv` files, inspect color-coded PII detections, choose from three redaction strategies, review an audit trail, and download sanitized files—all locally in the browser.

---

## Technology Stack
- **HTML5**: Semantic, accessible dashboard layout
- **CSS3**: Responsive Flexbox/Grid design, custom properties, and category highlight badges
- **Vanilla JavaScript**: Modular detection engine (`piiEngine.js`) separated from UI logic (`app.js`)
- **Browser File API**: `FileReader` and `Blob` for local `.txt` / `.csv` upload and download

---

## Architecture
```text
PrivacyShield/
├── index.html          # Main dashboard UI & controls
├── styles.css          # Responsive security-dashboard styling
├── piiEngine.js        # Pure local PII detection, Luhn check, masking & CSV engine
├── app.js              # DOM state, live comparison, chart, audit log & file I/O
├── test.html           # Automated browser test suite
├── README.md           # Documentation & hackathon presentation guide
└── assets/
    └── logo.svg        # Custom PrivacyShield vector logo
```

---

## Key Features
1. **7 PII Detectors**: Email, Phone (Indian `+91` & international), IPv4 (valid `0–255` octets), IPv6 (full & compressed `::`, excluding timestamps), Indian PAN (`ABCDE1234F`), Aadhaar (12-digit grouped/ungrouped), and Credit Cards (13–19 digits with **Luhn checksum validation**).
2. **3 Redaction Modes**:
   - **Full Mask**: Masks all characters with `*`.
   - **Partial Mask**: Preserves minimal context (e.g., `pr***@techcorp.in`, `**** **** **** 6464`, `XXXX XXXX 1098`, `192.168.***.***`).
   - **Consistent Pseudonymization**: Maps recurring values to deterministic tokens (`[EMAIL_01]`, `[PHONE_01]`) across the document and CSV rows.
3. **Live Side-by-Side Comparison**: Edit raw text or toggle **Highlights** on the left while viewing real-time sanitized output on the right.
4. **Analytics & Distribution Chart**: Live counters for Total PII + each category, plus a visual distribution bar chart.
5. **Audit Log System**: Filter by PII type, search entries, toggle raw value visibility, and export metadata-only **Audit JSON** (never exports unredacted PII).
6. **TXT & CSV Support**: Drag-and-drop or browse `.txt`/`.csv` files, preserve quoted CSV commas, and download `*_sanitized.txt` / `*_sanitized.csv`.

---

## Privacy & Security Approach
- **Zero network calls**: No backend, no cloud APIs, no analytics trackers.
- **No persistent raw PII**: Session mappings live only in memory and are cleared on **Clear**.
- **XSS-safe rendering**: All user-provided text is escaped before DOM insertion.
- *Disclaimer*: Automated regex and Luhn checks assist with data sanitization but do not guarantee 100% regulatory compliance or zero false negatives.

---

## How to Run
- **Option 1 (Direct):** Double-click `index.html` to open it in Chrome, Edge, or Firefox.
- **Option 2 (Local Server):**
  ```powershell
  cd C:\Users\Tushar\.gemini\antigravity\scratch\PrivacyShield
  python -m http.server 8080
  ```
  Visit `http://127.0.0.1:8080` (and `http://127.0.0.1:8080/test.html` for the automated test suite).

---

## Hackathon Presentation Guide (2-Minute Demo)
1. **The Problem**: Show how support tickets and CSV exports leak emails, PAN, Aadhaar, and card numbers.
2. **Why Client-Side Matters**: Point to the **Offline & Local Processing** badge—sensitive data never leaves the browser.
3. **Live Demo**: Click **Load Sample Data**, show the **Highlights** view, and point out how `14:35:20` (timestamp) and `4532-1488-0343-6460` (invalid Luhn checksum) are *not* falsely flagged.
4. **3 Modes**: Switch between **Full Mask**, **Partial Mask**, and **Pseudonymize** (showing `priya.sharma@techcorp.in` mapping consistently to `[EMAIL_01]`).
5. **Audit & Export**: Filter the audit table, show **Export Audit JSON** (metadata-only), and **Download** the sanitized file.

## Future Improvements
- Custom user-defined regex rules
- PDF/DOCX client-side text extraction
- Configurable pseudonym format templates
