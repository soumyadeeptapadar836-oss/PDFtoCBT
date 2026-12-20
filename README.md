# PDF2CBT Studio — Secure PDF-to-MCQ CBT Web App

A zero-build, crash-resilient web application that converts **1 to 10 PDFs** into a full **Computer-Based Test (CBT)** exam experience with embedded answer extraction, optional **Gemini + Google Search** answer lookup, malware/active-content scanning, **4-day consented auto-deletion**, and hardened **Firebase Security Rules**.

## Features

- **Multi-PDF Upload (up to 10 PDFs together):** Drag & drop or browse PDFs, max 15 MB per file.
- **Smart Answer Handling:**
  - Uses answers embedded inside the PDF (inline `Answer: B` or trailing `Answer Key` section) automatically.
  - For unanswered MCQs, click **Find Missing Answers (Gemini + Search)** to verify answers using `gemini-4-hydrogen` with `google_search` grounding (`store: false`).
- **Flexible CBT Exam Configuration:**
  - **1 PDF uploaded:** Take the exam with optional question & option shuffling.
  - **2–10 PDFs uploaded:** Choose **All PDFs Combined**, **Single PDF Wise** (PDF 1, PDF 2, ...), or **Selected PDFs Wise**.
  - **Timer:** Set any time limit in minutes (or `0` for Unlimited) with auto-submit when time expires.
  - **Feedback Mode:** Choose **Instant Check** (correct/incorrect immediately on click) or **Show at the End** (real exam mode with full review after submission).
  - **Marking Scheme:** Standard (`+1 / 0`) or negative marking (`-0.25`, `-0.33`).
- **Live CBT Workspace:** Question palette, Mark for Review, Clear Response, keyboard shortcuts (`1–4` / `A–D`, `← / →`, `M`), and crash-safe session recovery.
- **Results & Analytics:** Accuracy ring, KPI cards, per-PDF breakdown, filterable question review (`All`, `Correct`, `Wrong`, `Unattempted`), and JSON report export.
- **Security & 4-Day Retention:**
  - Verifies `%PDF-` magic bytes and scans raw bytes for risky active content (`/JavaScript`, `/JS`, `/Launch`, `/OpenAction`, `/EmbeddedFile`, `/RichMedia`, `/XFA`).
  - Zero unsafe `innerHTML` usage (all PDF text rendered via `textContent` / safe DOM builder) + strict CSP headers.
  - Explicit **4-day retention consent** gate, automatic expiry purge on load, instant **Delete All My Data Now** button, and scheduled Firebase cleanup function.
  - Hardened `firebase/firestore.rules` and `firebase/storage.rules`.

## Quick Start (Local)

No build tools are required. Simply open [index.html](file:///c:/Users/Lenovo/OneDrive/Desktop/Projects_Antigravity/cbt/index.html) in a modern browser, or serve the folder with any static server (recommended so ES modules work cleanly):

```bash
# If you have Python:
python -m http.server 8080

# Or if you have Node.js:
npx serve .
```

Then visit `http://localhost:8080` and click **Try Demo (3 Sample PDFs)** to test immediately!

## Firebase Production Deployment

1. Install Firebase CLI (`npm i -g firebase-tools`) and sign in.
2. Review and validate the rules inside `firebase/`:
   - `firebase/firestore.rules` (owner-only, default-deny, strict schema/type validation, 4-day expiry enforcement)
   - `firebase/storage.rules` (PDF-only, max 15 MB, immutable uploads, owner-only delete)
   - `firebase/firebase.json` (CSP, HSTS, X-Frame-Options, API rewrite)
3. Deploy `functions/index.js` after setting your secret:
   ```bash
   firebase functions:secrets:set GEMINI_API_KEY
   firebase deploy --config firebase/firebase.json
   ```
4. Remember: client Firestore list queries must filter `where('expiresAt', '>', Timestamp.now())` to match the read rule.

## Note on Local Environment

Node.js / npm and Firebase CLI were not detected on this Windows machine, so automated local browser tests and `firebase deploy --dry-run` should be run after installing Node.js / Firebase CLI (or by opening `index.html` through a static server in Chrome DevTools).
