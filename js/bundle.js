(function () {
  "use strict";
  // --- js\security.js ---
/**
 * Security, PDF integrity scanning, XSS-safe DOM helpers, and crash guards.
 */

const MAX_PDF_FILES = 10;
const MAX_FILE_BYTES = 15 * 1024 * 1024; // 15 MB per file
const RETENTION_DAYS = 4;

const SUSPICIOUS_PDF_MARKERS = [
  { token: '/JavaScript', severity: 'high', label: 'Embedded JavaScript' },
  { token: '/JS', severity: 'high', label: 'Embedded JS stream' },
  { token: '/Launch', severity: 'high', label: 'External launch action' },
  { token: '/OpenAction', severity: 'medium', label: 'Automatic OpenAction trigger' },
  { token: '/AA', severity: 'medium', label: 'Additional auto-action' },
  { token: '/EmbeddedFile', severity: 'medium', label: 'Embedded attachment' },
  { token: '/RichMedia', severity: 'medium', label: 'RichMedia payload' },
  { token: '/XFA', severity: 'medium', label: 'XFA dynamic form' },
];

function sanitizeText(value, maxLen = 4000) {
  if (typeof value !== 'string') return '';
  // Remove null bytes and unsafe ASCII control chars while keeping tabs/newlines
  const cleaned = value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

function sanitizeFileName(name) {
  const base = sanitizeText(name || 'document.pdf', 180);
  return base.replace(/[<>:"/\\|?*]+/g, '_') || 'document.pdf';
}

function isSafeHttpUrl(url) {
  if (typeof url !== 'string' || !url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

/**
 * Safe DOM element builder — always sets text via textContent/createTextNode (zero innerHTML).
 */
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs)) {
    if (val === null || val === undefined || val === false) continue;
    if (key === 'className') {
      node.className = val;
    } else if (key === 'text') {
      node.textContent = String(val);
    } else if (key.startsWith('on') && typeof val === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), val);
    } else if (val === true) {
      node.setAttribute(key, '');
    } else {
      node.setAttribute(key, String(val));
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === 'string' || typeof child === 'number'
      ? document.createTextNode(String(child))
      : child);
  }
  return node;
}

async function sha256Hex(arrayBuffer) {
  if (!window.crypto?.subtle) {
    return '0'.repeat(64);
  }
  const hashBuffer = await window.crypto.subtle.digest('SHA-256', arrayBuffer);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Validate extension, MIME, size, %PDF- magic bytes, and scan for risky active PDF tokens.
 */
async function validateAndScanPdfFile(file) {
  const errors = [];
  const warnings = [];
  const safeName = sanitizeFileName(file?.name);

  if (!file || typeof file.arrayBuffer !== 'function') {
    return { ok: false, safeName, errors: ['Invalid file object.'], warnings, status: 'blocked', sha256: '' };
  }

  if (!safeName.toLowerCase().endsWith('.pdf')) {
    errors.push('Only .pdf files are allowed.');
  }
  if (file.type && file.type !== 'application/pdf' && file.type !== 'application/x-pdf') {
    warnings.push(`Unexpected MIME type (${file.type}); verifying magic bytes.`);
  }
  if (file.size <= 0) {
    errors.push('File is empty.');
  }
  if (file.size > MAX_FILE_BYTES) {
    errors.push(`File exceeds maximum size of ${(MAX_FILE_BYTES / (1024 * 1024)).toFixed(0)} MB.`);
  }

  if (errors.length > 0) {
    return { ok: false, safeName, errors, warnings, status: 'blocked', sha256: '' };
  }

  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);

  // Verify %PDF- header within the first 1024 bytes (strict spec allows minor leading whitespace)
  const headerLen = Math.min(bytes.length, 1024);
  let headerText = '';
  for (let i = 0; i < headerLen; i++) {
    headerText += String.fromCharCode(bytes[i]);
  }
  if (!headerText.includes('%PDF-')) {
    return {
      ok: false,
      safeName,
      errors: ['Magic-byte check failed: file is not a genuine PDF (%PDF- signature missing).'],
      warnings,
      status: 'blocked',
      sha256: '',
    };
  }

  // Scan raw bytes (capped sample for very large PDFs) for suspicious active content markers
  const scanLen = Math.min(bytes.length, 4 * 1024 * 1024);
  const decoder = new TextDecoder('latin1');
  const rawSample = decoder.decode(bytes.subarray(0, scanLen));
  const detectedHigh = [];

  for (const marker of SUSPICIOUS_PDF_MARKERS) {
    // Match PDF name tokens with non-letter boundary to avoid false positives inside words
    const escaped = marker.token.replace('/', '\\/');
    const regex = new RegExp(`${escaped}(?![A-Za-z])`, 'g');
    if (regex.test(rawSample)) {
      if (marker.severity === 'high') {
        detectedHigh.push(marker.label);
      } else {
        warnings.push(`Contains ${marker.label} (ignored safely during text-only parsing).`);
      }
    }
  }

  if (detectedHigh.length > 0) {
    return {
      ok: false,
      safeName,
      errors: [`Blocked for safety: detected ${detectedHigh.join(', ')}.`],
      warnings,
      status: 'blocked',
      sha256: '',
    };
  }

  const sha256 = await sha256Hex(buffer);
  return {
    ok: true,
    safeName,
    buffer,
    sha256,
    errors: [],
    warnings,
    status: warnings.length > 0 ? 'warning' : 'clean',
  };
}

/**
 * Global crash protection so unhandled exceptions never silently kill the exam.
 */
function installCrashGuards(onCrash) {
  window.addEventListener('error', (event) => {
    console.error('[PDF2CBT ErrorGuard]', event.error || event.message);
    if (typeof onCrash === 'function') {
      onCrash(event.message || 'Unexpected runtime error.');
    }
  });
  window.addEventListener('unhandledrejection', (event) => {
    console.error('[PDF2CBT RejectionGuard]', event.reason);
    if (typeof onCrash === 'function') {
      const msg = event.reason?.message || String(event.reason || 'Unexpected async error.');
      onCrash(msg);
    }
  });
}

/**
 * Cryptographically strong Fisher-Yates shuffle.
 */
function secureShuffle(items) {
  const arr = items.slice();
  const rand = new Uint32Array(arr.length);
  if (window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(rand);
  } else {
    for (let i = 0; i < arr.length; i++) rand[i] = Math.floor(Math.random() * 0xffffffff);
  }
  for (let i = arr.length - 1; i > 0; i--) {
    const j = rand[i] % (i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

  // --- js\pdf-parser.js ---
/**
 * Client-side PDF text extractor (via Mozilla PDF.js CDN) and multi-format MCQ parser.
 * Never executes scripts or renders embedded PDF HTML; strictly extracts plain text.
 */

const PDFJS_VERSION = '3.11.174';
const PDFJS_URL = `https://cdnjs.cloudflare.com/ajax/libs/pdf.js/${PDFJS_VERSION}/pdf.min.js`;
const PDFJS_WORKER_URL = `https://cdnjs.cloudflare.com/ajax/libs/pdf.js/${PDFJS_VERSION}/pdf.worker.min.js`;

let pdfJsLoadPromise = null;

function loadPdfJs() {
  if (window.pdfjsLib) {
    window.pdfjsLib.GlobalWorkerOptions.workerSrc = PDFJS_WORKER_URL;
    return Promise.resolve(window.pdfjsLib);
  }
  if (pdfJsLoadPromise) return pdfJsLoadPromise;

  pdfJsLoadPromise = new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = PDFJS_URL;
    script.async = true;
    script.crossOrigin = 'anonymous';
    script.onload = () => {
      if (window.pdfjsLib) {
        window.pdfjsLib.GlobalWorkerOptions.workerSrc = PDFJS_WORKER_URL;
        resolve(window.pdfjsLib);
      } else {
        reject(new Error('PDF.js loaded but failed to initialize.'));
      }
    };
    script.onerror = () => {
      pdfJsLoadPromise = null;
      reject(new Error('Could not load PDF.js from CDN. Check internet access or use the Paste Text fallback.'));
    };
    document.head.appendChild(script);
  });

  return pdfJsLoadPromise;
}

/**
 * Extract structured plain text lines from every page of a verified PDF ArrayBuffer.
 */
async function extractTextFromPdfBuffer(arrayBuffer, onProgress) {
  const pdfjsLib = await loadPdfJs();
  let pdf;
  try {
    const loadingTask = pdfjsLib.getDocument({
      data: new Uint8Array(arrayBuffer.slice(0)),
      // Hardening flags: disable script eval & external font fetches where unsupported
      isEvalSupported: false,
      disableFontFace: true,
      useSystemFonts: true,
      disableWorker: window.location.protocol === 'file:',
    });
    pdf = await loadingTask.promise;
  } catch (workerErr) {
    console.warn('[PDF2CBT] Retrying PDF parse without worker:', workerErr);
    const fallbackTask = pdfjsLib.getDocument({
      data: new Uint8Array(arrayBuffer.slice(0)),
      isEvalSupported: false,
      disableFontFace: true,
      useSystemFonts: true,
      disableWorker: true,
    });
    pdf = await fallbackTask.promise;
  }
  const pageTexts = [];

  for (let pageNum = 1; pageNum <= pdf.numPages; pageNum++) {
    const page = await pdf.getPage(pageNum);
    const content = await page.getTextContent({ normalizeWhitespace: true });
    // Group items by approximate Y coordinate to preserve line breaks accurately
    const lines = [];
    let currentLine = [];
    let lastY = null;

    for (const item of content.items) {
      if (!item || typeof item.str !== 'string') continue;
      const y = item.transform ? Math.round(item.transform[5]) : null;
      if (lastY !== null && y !== null && Math.abs(y - lastY) > 4) {
        const joined = currentLine.join(' ').replace(/\s+/g, ' ').trim();
        if (joined) lines.push(joined);
        currentLine = [];
      }
      if (item.str.trim()) currentLine.push(item.str);
      if (y !== null) lastY = y;
    }
    if (currentLine.length > 0) {
      const joined = currentLine.join(' ').replace(/\s+/g, ' ').trim();
      if (joined) lines.push(joined);
    }

    pageTexts.push(lines.join('\n'));
    if (typeof onProgress === 'function') {
      onProgress(pageNum / pdf.numPages);
    }
  }

  return {
    pageCount: pdf.numPages,
    text: pageTexts.join('\n\n'),
  };
}

const LETTER_TO_INDEX = { A: 0, B: 1, C: 2, D: 3, E: 4, F: 5 };

/**
 * Extract an Answer Key map ({ questionNumber: optionIndex }) from the tail of a document.
 */
function parseAnswerKeyMap(text) {
  const map = new Map();
  const keyHeaderMatch = text.search(/\b(answer\s*key|correct\s*answers|solutions?|answers)\s*[:\-]?\s*(\n|$)/i);
  if (keyHeaderMatch === -1) return map;

  const tail = text.slice(keyHeaderMatch);
  // Matches: "1. B", "1) (c)", "Q2 - D", "3: A", "12 B"
  const pairRegex = /(?:^|[\s,;|])(?:Q\.?\s*)?(\d{1,4})\s*(?:[\.\):\-–])\s*\(?([A-Fa-f])\)?(?=$|[\s,;|])/gm;
  let m;
  while ((m = pairRegex.exec(tail)) !== null) {
    const qNum = Number(m[1]);
    const idx = LETTER_TO_INDEX[m[2].toUpperCase()];
    if (Number.isInteger(qNum) && idx !== undefined) {
      map.set(qNum, idx);
    }
  }
  return map;
}

/**
 * Split inline options like "(A) One (B) Two (C) Three (D) Four" into individual lines.
 */
function expandInlineOptions(line) {
  // Insert newline before option markers B-F when they appear inline after whitespace
  return line.replace(/\s+(?=(?:\([B-Fb-f]\)|[B-Fb-f][\)\.])\s+)/g, '\n');
}

/**
 * Parse MCQs from plain text extracted from a PDF or pasted by the user.
 */
function parseMcqsFromText(rawText, setId, setLabel) {
  const cleanText = sanitizeText(rawText, 2_000_000);
  if (!cleanText) return [];

  const answerKeyMap = parseAnswerKeyMap(cleanText);

  // Stop scanning questions once we hit a standalone Answer Key section
  const keySplitIdx = cleanText.search(/\n\s*(?:answer\s*key|answers\s*sheet|correct\s*answers)\s*[:\-]?\s*\n/i);
  const bodyText = keySplitIdx !== -1 ? cleanText.slice(0, keySplitIdx) : cleanText;

  const rawLines = bodyText
    .split(/\r?\n/)
    .flatMap((line) => expandInlineOptions(line.trim()).split('\n'))
    .map((l) => l.trim())
    .filter(Boolean);

  const qStartRegex = /^(?:Q(?:uestion)?\.?\s*)?(\d{1,4})\s*[\.\)\-:]\s+(.+)/i;
  const optRegex = /^(?:\(([A-Fa-f])\)|([A-Fa-f])[\)\.\-])\s+(.+)/;
  const ansRegex = /^(?:correct\s+)?(?:ans(?:wer)?|solution)\s*[:\-\.]?\s*\(?([A-Fa-f])\)?(?:\s*[\-\–\.]\s*(.*))?$/i;

  const questions = [];
  let current = null;
  let lastOptionIdx = -1;

  const finalizeCurrent = () => {
    if (!current) return;
    if (current.options.length >= 2 && current.text.length >= 3) {
      let correctIndex = current.correctIndex;
      let answerSource = current.answerSource;

      if (correctIndex === -1 && current.qNum !== null && answerKeyMap.has(current.qNum)) {
        const mapped = answerKeyMap.get(current.qNum);
        if (mapped < current.options.length) {
          correctIndex = mapped;
          answerSource = 'pdf';
        }
      }

      if (correctIndex >= current.options.length) {
        correctIndex = -1;
        answerSource = 'unknown';
      }

      questions.push({
        id: `${setId}_q${questions.length + 1}`,
        setId,
        setLabel,
        number: current.qNum ?? questions.length + 1,
        text: sanitizeText(current.text, 4000),
        options: current.options.slice(0, 6).map((o) => sanitizeText(o, 1000)),
        correctIndex,
        answerSource,
        explanation: sanitizeText(current.explanation, 4000),
        sourceUrl: '',
      });
    }
    current = null;
    lastOptionIdx = -1;
  };

  for (const line of rawLines) {
    const ansMatch = line.match(ansRegex);
    if (ansMatch && current) {
      const idx = LETTER_TO_INDEX[ansMatch[1].toUpperCase()];
      if (idx !== undefined) {
        current.correctIndex = idx;
        current.answerSource = 'pdf';
      }
      if (ansMatch[2]) {
        current.explanation = ansMatch[2].trim();
      }
      continue;
    }

    const qMatch = line.match(qStartRegex);
    if (qMatch) {
      // Avoid mistaking short continuation lines for a new question while collecting options
      const looksLikeNewQuestion = !current || current.options.length >= 2 || Number(qMatch[1]) === (current.qNum || 0) + 1;
      if (looksLikeNewQuestion) {
        finalizeCurrent();
        current = {
          qNum: Number(qMatch[1]),
          text: qMatch[2].trim(),
          options: [],
          correctIndex: -1,
          answerSource: 'unknown',
          explanation: '',
        };
        continue;
      }
    }

    const optMatch = line.match(optRegex);
    if (optMatch && current) {
      const letter = (optMatch[1] || optMatch[2]).toUpperCase();
      const idx = LETTER_TO_INDEX[letter];
      const optText = optMatch[3].trim();
      if (idx !== undefined && optText) {
        current.options[idx] = optText;
        lastOptionIdx = idx;
        continue;
      }
    }

    if (current) {
      if (lastOptionIdx >= 0 && current.options[lastOptionIdx]) {
        current.options[lastOptionIdx] += ` ${line}`;
      } else {
        current.text += ` ${line}`;
      }
    }
  }

  finalizeCurrent();
  // Clean sparse option arrays if any PDF skipped a letter
  return questions.filter((q) => q.options.filter(Boolean).length >= 2).map((q) => ({
    ...q,
    options: q.options.filter(Boolean),
  }));
}

  // --- js\gemini-solver.js ---
/**
 * Gemini Interactions API client for solving unanswered MCQs.
 * Uses `gemini-4-hydrogen` with optional `google_search` grounding and `store: false`.
 * Supports a secure server-side proxy URL for production Firebase/Cloudflare deployments.
 */

const GEMINI_INTERACTIONS_URL = 'https://generativelanguage.googleapis.com/v1/interactions';
const DEFAULT_MODEL = 'gemini-4-hydrogen';
const BATCH_SIZE = 8;

const SOLVE_SCHEMA = {
  type: 'array',
  description: 'Solved MCQ answers matching the provided ids.',
  items: {
    type: 'object',
    properties: {
      id: { type: 'string' },
      correctIndex: { type: 'integer', description: 'Zero-based index of the correct option' },
      explanation: { type: 'string', description: 'Concise factual explanation' },
      sourceUrl: { type: 'string', description: 'Verified HTTPS source URL if found via search' },
    },
    required: ['id', 'correctIndex', 'explanation'],
  },
};

function extractJsonArray(text) {
  if (!text) return [];
  const trimmed = text.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : trimmed;
  try {
    const parsed = JSON.parse(candidate);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    const start = candidate.indexOf('[');
    const end = candidate.lastIndexOf(']');
    if (start !== -1 && end > start) {
      return JSON.parse(candidate.slice(start, end + 1));
    }
    throw new Error('Model did not return a valid JSON array.');
  }
}

async function fetchWithRetry(url, options, maxRetries = 2) {
  let lastError;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      const res = await fetch(url, options);
      if (res.ok) return res;
      if (res.status === 429 || res.status >= 500) {
        lastError = new Error(`HTTP ${res.status}: ${await res.text()}`);
        await new Promise((r) => setTimeout(r, 800 * (attempt + 1)));
        continue;
      }
      throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
    } catch (err) {
      lastError = err;
      if (attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 800 * (attempt + 1)));
      }
    }
  }
  throw lastError || new Error('Network request failed.');
}

/**
 * Solve an array of unanswered MCQ objects via proxy endpoint or direct Gemini Interactions API.
 */
async function solveMissingAnswers(questions, config, onProgress) {
  const { apiKey, proxyEndpoint, enableWebGrounding = true } = config || {};
  const unanswered = questions.filter((q) => q.correctIndex < 0 || q.answerSource === 'unknown');
  if (unanswered.length === 0) return { solvedCount: 0, updates: new Map() };

  if (!proxyEndpoint && !apiKey) {
    throw new Error('Provide a Gemini API key or a secure backend proxy URL in Answer Lookup Settings.');
  }

  const updates = new Map();
  let solvedCount = 0;

  for (let i = 0; i < unanswered.length; i += BATCH_SIZE) {
    const batch = unanswered.slice(i, i + BATCH_SIZE);
    const payloadQuestions = batch.map((q) => ({
      id: q.id,
      question: q.text,
      options: q.options.map((opt, idx) => `${idx}: ${opt}`),
    }));

    const prompt = [
      'You are an accurate exam verifier. For each multiple-choice question below, determine the single best verified correct answer.',
      enableWebGrounding
        ? 'Use Google Search when needed to confirm factual accuracy and include the HTTPS sourceUrl when available.'
        : '',
      'Return ONLY a JSON array with objects: { "id": string, "correctIndex": integer (0-based), "explanation": string, "sourceUrl": string }.',
      JSON.stringify(payloadQuestions),
    ].filter(Boolean).join('\n\n');

    let results = [];
    if (proxyEndpoint) {
      if (!isSafeHttpUrl(proxyEndpoint)) {
        throw new Error('Proxy URL must use http:// or https://.');
      }
      const res = await fetchWithRetry(proxyEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          questions: payloadQuestions,
          enableWebGrounding,
          model: DEFAULT_MODEL,
        }),
      });
      const data = await res.json();
      results = Array.isArray(data.answers) ? data.answers : (Array.isArray(data) ? data : []);
    } else {
      const body = {
        model: DEFAULT_MODEL,
        input: prompt,
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: SOLVE_SCHEMA,
        },
      };
      if (enableWebGrounding) {
        body.tools = [{ type: 'google_search' }];
      }

      const res = await fetchWithRetry(GEMINI_INTERACTIONS_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': apiKey.trim(),
        },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      const outputText =
        data.output_text ||
        (data.steps || [])
          .filter((s) => s.type === 'model_output')
          .flatMap((s) => s.content || [])
          .filter((c) => c.type === 'text')
          .map((c) => c.text)
          .join('');
      results = extractJsonArray(outputText);
    }

    for (const item of results) {
      const target = batch.find((q) => q.id === item?.id);
      if (!target) continue;
      const idx = Number(item.correctIndex);
      if (Number.isInteger(idx) && idx >= 0 && idx < target.options.length) {
        updates.set(target.id, {
          correctIndex: idx,
          answerSource: 'gemini_search',
          explanation: sanitizeText(item.explanation || 'Verified via Gemini + Search.', 1500),
          sourceUrl: isSafeHttpUrl(item.sourceUrl) ? item.sourceUrl : '',
        });
        solvedCount++;
      }
    }

    if (typeof onProgress === 'function') {
      onProgress(Math.min(1, (i + batch.length) / unanswered.length), solvedCount);
    }
  }

  return { solvedCount, updates };
}

  // --- js\storage.js ---
/**
 * Local storage manager with explicit 4-day user-consented retention,
 * automatic expiry cleanup, and crash-safe active exam snapshots.
 */

const STORAGE_KEY_SETS = 'pdf2cbt_sets_v1';
const STORAGE_KEY_CONSENT = 'pdf2cbt_consent_v1';
const STORAGE_KEY_ACTIVE_EXAM = 'pdf2cbt_active_exam_v1';
const FOUR_DAYS_MS = RETENTION_DAYS * 24 * 60 * 60 * 1000;

function safeReadJson(key) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : null;
  } catch (err) {
    console.warn('[PDF2CBT Storage] Failed reading', key, err);
    return null;
  }
}

function safeWriteJson(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
    return true;
  } catch (err) {
    console.warn('[PDF2CBT Storage] Failed writing', key, err);
    return false;
  }
}

function getConsentState() {
  const data = safeReadJson(STORAGE_KEY_CONSENT);
  if (!data || !data.accepted) return { accepted: false, acceptedAt: null, expiresAt: null };
  if (Date.now() > data.expiresAt) {
    purgeAllUserData();
    return { accepted: false, acceptedAt: null, expiresAt: null };
  }
  return data;
}

function setConsentAccepted(accepted) {
  if (!accepted) {
    try {
      localStorage.removeItem(STORAGE_KEY_CONSENT);
    } catch { /* ignore */ }
    return { accepted: false, acceptedAt: null, expiresAt: null };
  }
  const now = Date.now();
  const payload = {
    accepted: true,
    acceptedAt: now,
    expiresAt: now + FOUR_DAYS_MS,
    retentionDays: RETENTION_DAYS,
  };
  safeWriteJson(STORAGE_KEY_CONSENT, payload);
  return payload;
}

/**
 * Remove any stored PDF sets or exam snapshots past their 4-day expiresAt timestamp.
 */
function purgeExpiredData() {
  const now = Date.now();
  let removedCount = 0;

  const sets = safeReadJson(STORAGE_KEY_SETS);
  if (Array.isArray(sets)) {
    const kept = sets.filter((s) => s && Number(s.expiresAt) > now);
    removedCount += sets.length - kept.length;
    if (kept.length !== sets.length) {
      safeWriteJson(STORAGE_KEY_SETS, kept);
    }
  }

  const active = safeReadJson(STORAGE_KEY_ACTIVE_EXAM);
  if (active && Number(active.expiresAt) <= now) {
    try {
      localStorage.removeItem(STORAGE_KEY_ACTIVE_EXAM);
      removedCount++;
    } catch { /* ignore */ }
  }

  return removedCount;
}

function loadPdfSets() {
  purgeExpiredData();
  const sets = safeReadJson(STORAGE_KEY_SETS);
  return Array.isArray(sets) ? sets : [];
}

function savePdfSets(sets) {
  const consent = getConsentState();
  if (!consent.accepted) return false;
  const now = Date.now();
  const normalized = sets.map((s) => ({
    ...s,
    createdAt: s.createdAt || now,
    expiresAt: s.expiresAt || now + FOUR_DAYS_MS,
  }));
  return safeWriteJson(STORAGE_KEY_SETS, normalized);
}

function saveActiveExamSnapshot(examState) {
  const consent = getConsentState();
  if (!consent.accepted || !examState) return false;
  return safeWriteJson(STORAGE_KEY_ACTIVE_EXAM, {
    ...examState,
    savedAt: Date.now(),
    expiresAt: examState.expiresAt || Date.now() + FOUR_DAYS_MS,
  });
}

function loadActiveExamSnapshot() {
  purgeExpiredData();
  return safeReadJson(STORAGE_KEY_ACTIVE_EXAM);
}

function clearActiveExamSnapshot() {
  try {
    localStorage.removeItem(STORAGE_KEY_ACTIVE_EXAM);
  } catch { /* ignore */ }
}

function purgeAllUserData() {
  try {
    localStorage.removeItem(STORAGE_KEY_SETS);
    localStorage.removeItem(STORAGE_KEY_CONSENT);
    localStorage.removeItem(STORAGE_KEY_ACTIVE_EXAM);
  } catch (err) {
    console.warn('[PDF2CBT Storage] Error purging user data:', err);
  }
}

function formatRemainingRetention(expiresAt) {
  if (!expiresAt) return `${RETENTION_DAYS}d`;
  const diff = Math.max(0, expiresAt - Date.now());
  const days = Math.floor(diff / (24 * 60 * 60 * 1000));
  const hours = Math.floor((diff % (24 * 60 * 60 * 1000)) / (60 * 60 * 1000));
  if (days > 0) return `${days}d ${hours}h`;
  const mins = Math.floor((diff % (60 * 60 * 1000)) / (60 * 1000));
  return hours > 0 ? `${hours}h ${mins}m` : `${mins}m`;
}

  // --- js\cbt-engine.js ---
/**
 * CBT Exam Engine: builds exam sessions, handles option/question shuffling,
 * instant vs end-of-exam evaluation, negative marking, and per-PDF analytics.
 */

function buildExamSession(pdfSets, options) {
  const {
    scopeMode = 'all',
    selectedSetIds = [],
    shuffleQuestions = true,
    shuffleOptions = false,
    feedbackMode = 'end',
    timeLimitMinutes = 30,
    negativeMark = 0,
  } = options;

  let activeSets = pdfSets;
  if (pdfSets.length === 1) {
    activeSets = pdfSets;
  } else if (scopeMode === 'single' && selectedSetIds.length >= 1) {
    activeSets = pdfSets.filter((s) => s.id === selectedSetIds[0]);
  } else if (scopeMode === 'selected') {
    const idSet = new Set(selectedSetIds);
    activeSets = pdfSets.filter((s) => idSet.has(s.id));
  }

  let pool = activeSets.flatMap((s) =>
    (s.questions || []).map((q) => ({
      ...q,
      setId: s.id,
      setLabel: s.label,
      fileName: s.fileName,
    }))
  );

  if (shuffleQuestions) {
    pool = secureShuffle(pool);
  }

  const questions = pool.map((q, idx) => {
    let optionsList = q.options.slice();
    let correctIndex = q.correctIndex;

    if (shuffleOptions && optionsList.length >= 2) {
      const tagged = optionsList.map((text, origIdx) => ({ text, isCorrect: origIdx === correctIndex }));
      const shuffled = secureShuffle(tagged);
      optionsList = shuffled.map((t) => t.text);
      correctIndex = shuffled.findIndex((t) => t.isCorrect);
    }

    return {
      ...q,
      examIndex: idx,
      options: optionsList,
      correctIndex,
    };
  });

  const timeLimitSeconds = Math.max(0, Math.round(Number(timeLimitMinutes) || 0)) * 60;
  const title = activeSets.length === 1
    ? `${activeSets[0].label}: ${activeSets[0].fileName}`
    : scopeMode === 'all'
      ? `All PDFs Combined (${activeSets.length} PDFs)`
      : `Selected PDFs (${activeSets.length} PDFs)`;

  return {
    title,
    scopeMode: pdfSets.length === 1 ? 'single' : scopeMode,
    selectedSetIds: activeSets.map((s) => s.id),
    shuffleQuestions,
    shuffleOptions,
    feedbackMode,
    negativeMark: Number(negativeMark) || 0,
    timeLimitSeconds,
    remainingSeconds: timeLimitSeconds,
    startedAt: Date.now(),
    elapsedSeconds: 0,
    currentIndex: 0,
    questions,
    answers: {},      // { questionId: chosenOptionIndex }
    markedReview: {}, // { questionId: true }
    submitted: false,
  };
}

function gradeExamSession(session) {
  const { questions, answers, negativeMark = 0, elapsedSeconds = 0 } = session;
  let correctCount = 0;
  let wrongCount = 0;
  let unattemptedCount = 0;
  let unknownKeyCount = 0;

  const byPdf = new Map();

  const detailed = questions.map((q) => {
    const chosen = answers[q.id];
    const hasAnswer = Number.isInteger(chosen) && chosen >= 0;
    let outcome = 'unattempted';

    if (!byPdf.has(q.setId)) {
      byPdf.set(q.setId, {
        setId: q.setId,
        label: q.setLabel || q.fileName || 'PDF',
        total: 0,
        correct: 0,
        wrong: 0,
        unattempted: 0,
      });
    }
    const bucket = byPdf.get(q.setId);
    bucket.total++;

    if (!hasAnswer) {
      unattemptedCount++;
      bucket.unattempted++;
      outcome = 'unattempted';
    } else if (q.correctIndex < 0) {
      unknownKeyCount++;
      outcome = 'unverified';
    } else if (chosen === q.correctIndex) {
      correctCount++;
      bucket.correct++;
      outcome = 'correct';
    } else {
      wrongCount++;
      bucket.wrong++;
      outcome = 'wrong';
    }

    return {
      ...q,
      chosenIndex: hasAnswer ? chosen : null,
      outcome,
    };
  });

  const gradable = Math.max(1, questions.length - unknownKeyCount);
  const rawScore = correctCount - wrongCount * negativeMark;
  const score = Math.round(Math.max(0, rawScore) * 100) / 100;
  const accuracy = Math.round((correctCount / gradable) * 100);

  return {
    totalQuestions: questions.length,
    correctCount,
    wrongCount,
    unattemptedCount,
    unknownKeyCount,
    score,
    accuracy,
    elapsedSeconds,
    negativeMark,
    byPdf: Array.from(byPdf.values()),
    detailed,
    completedAt: Date.now(),
  };
}

function formatDuration(totalSeconds) {
  const sec = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) {
    return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

  // --- js\demo-data.js ---
/**
 * Built-in sample PDF sets so users can test single/multi-PDF CBT mode immediately.
 */

function createDemoPdfSets() {
  const now = Date.now();
  const expiresAt = now + RETENTION_DAYS * 24 * 60 * 60 * 1000;

  return [
    {
      id: 'demo_pdf_1',
      label: 'PDF 1',
      fileName: 'Physics_Fundamentals_Set1.pdf',
      fileSize: 245760,
      pageCount: 2,
      sha256: 'a'.repeat(64),
      securityStatus: 'clean',
      warnings: [],
      hasEmbeddedAnswers: true,
      createdAt: now,
      expiresAt,
      questions: [
        {
          id: 'demo_p1_q1',
          setId: 'demo_pdf_1',
          setLabel: 'PDF 1',
          number: 1,
          text: 'What is the SI unit of electrical resistance?',
          options: ['Volt', 'Ampere', 'Ohm', 'Watt'],
          correctIndex: 2,
          answerSource: 'pdf',
          explanation: 'Ohm (Ω) is the SI derived unit of electrical resistance, defined as one volt per ampere.',
          sourceUrl: '',
        },
        {
          id: 'demo_p1_q2',
          setId: 'demo_pdf_1',
          setLabel: 'PDF 1',
          number: 2,
          text: 'Which law states that force equals mass multiplied by acceleration?',
          options: ["Newton's First Law", "Newton's Second Law", "Newton's Third Law", "Hooke's Law"],
          correctIndex: 1,
          answerSource: 'pdf',
          explanation: "Newton's Second Law of Motion states F = ma.",
          sourceUrl: '',
        },
        {
          id: 'demo_p1_q3',
          setId: 'demo_pdf_1',
          setLabel: 'PDF 1',
          number: 3,
          text: 'What is the approximate speed of light in a vacuum?',
          options: ['3 × 10^6 m/s', '3 × 10^8 m/s', '1.5 × 10^8 m/s', '3 × 10^5 m/s'],
          correctIndex: 1,
          answerSource: 'pdf',
          explanation: 'Light travels at approximately 299,792,458 m/s (≈ 3 × 10^8 m/s) in vacuum.',
          sourceUrl: '',
        },
      ],
    },
    {
      id: 'demo_pdf_2',
      label: 'PDF 2',
      fileName: 'Computer_Science_Basics.pdf',
      fileSize: 312400,
      pageCount: 3,
      sha256: 'b'.repeat(64),
      securityStatus: 'clean',
      warnings: [],
      hasEmbeddedAnswers: true,
      createdAt: now,
      expiresAt,
      questions: [
        {
          id: 'demo_p2_q1',
          setId: 'demo_pdf_2',
          setLabel: 'PDF 2',
          number: 1,
          text: 'Which data structure follows the Last-In, First-Out (LIFO) principle?',
          options: ['Queue', 'Stack', 'Linked List', 'Binary Heap'],
          correctIndex: 1,
          answerSource: 'pdf',
          explanation: 'A stack pushes and pops elements from the same end (LIFO).',
          sourceUrl: '',
        },
        {
          id: 'demo_p2_q2',
          setId: 'demo_pdf_2',
          setLabel: 'PDF 2',
          number: 2,
          text: 'What is the average time complexity of binary search on a sorted array of n items?',
          options: ['O(1)', 'O(log n)', 'O(n)', 'O(n log n)'],
          correctIndex: 1,
          answerSource: 'pdf',
          explanation: 'Binary search halves the search interval at every step, yielding O(log n).',
          sourceUrl: '',
        },
        {
          id: 'demo_p2_q3',
          setId: 'demo_pdf_2',
          setLabel: 'PDF 2',
          number: 3,
          text: 'Which HTTP status code indicates that a request succeeded and created a new resource?',
          options: ['200 OK', '201 Created', '204 No Content', '304 Not Modified'],
          correctIndex: 1,
          answerSource: 'pdf',
          explanation: '201 Created confirms that the request resulted in one or more new resources.',
          sourceUrl: '',
        },
      ],
    },
    {
      id: 'demo_pdf_3',
      label: 'PDF 3',
      fileName: 'General_Knowledge_Unanswered.pdf',
      fileSize: 184320,
      pageCount: 2,
      sha256: 'c'.repeat(64),
      securityStatus: 'warning',
      warnings: ['Demo set includes 2 unanswered MCQs — use "Find Missing Answers (Gemini + Search)" or leave for unverified demo.'],
      hasEmbeddedAnswers: false,
      createdAt: now,
      expiresAt,
      questions: [
        {
          id: 'demo_p3_q1',
          setId: 'demo_pdf_3',
          setLabel: 'PDF 3',
          number: 1,
          text: 'Which planet in our solar system has the largest ring system?',
          options: ['Mars', 'Jupiter', 'Saturn', 'Neptune'],
          correctIndex: -1,
          answerSource: 'unknown',
          explanation: '',
          sourceUrl: '',
        },
        {
          id: 'demo_p3_q2',
          setId: 'demo_pdf_3',
          setLabel: 'PDF 3',
          number: 2,
          text: 'Which gas makes up roughly 78% of Earth’s atmosphere?',
          options: ['Oxygen', 'Nitrogen', 'Carbon Dioxide', 'Argon'],
          correctIndex: -1,
          answerSource: 'unknown',
          explanation: '',
          sourceUrl: '',
        },
      ],
    },
  ];
}

  // --- js\app.js ---
/**
 * Main application controller for PDF2CBT Studio.
 */






const LETTERS = ['A', 'B', 'C', 'D', 'E', 'F'];

const state = {
  view: 'upload',
  pdfSets: [],
  activeSession: null,
  lastResult: null,
  reviewFilter: 'all',
  timerHandle: null,
  config: {
    scopeMode: 'all',
    selectedSetIds: [],
    shuffleQuestions: true,
    shuffleOptions: false,
    timeLimitMinutes: 30,
    negativeMark: 0,
    feedbackMode: 'end',
  },
};

const $ = (id) => document.getElementById(id);

function showToast(message, type = 'info') {
  const container = $('toast-container');
  const toast = el('div', {
    className: `toast ${type === 'error' ? 'toast-error' : type === 'success' ? 'toast-success' : ''}`,
    text: message,
  });
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 4200);
}

function setView(viewName) {
  state.view = viewName;
  document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
  const target = $(`view-${viewName}`);
  if (target) target.classList.add('active');

  document.querySelectorAll('.step-pill').forEach((pill) => {
    const step = pill.dataset.step;
    pill.classList.toggle('active', step === viewName);
    if (step === 'config') pill.disabled = state.pdfSets.length === 0;
    if (step === 'exam') pill.disabled = !state.activeSession;
    if (step === 'results') pill.disabled = !state.lastResult;
  });

  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function refreshRetentionBadge() {
  const consent = getConsentState();
  const badge = $('retention-badge');
  if (consent.accepted && consent.expiresAt) {
    badge.classList.remove('hidden');
    $('retention-countdown').textContent = formatRemainingRetention(consent.expiresAt);
  } else {
    badge.classList.add('hidden');
  }
}

function persistSets() {
  if (getConsentState().accepted) {
    savePdfSets(state.pdfSets);
  }
  refreshRetentionBadge();
}

function relabelSets() {
  state.pdfSets = state.pdfSets.map((s, idx) => {
    const label = `PDF ${idx + 1}`;
    return {
      ...s,
      label,
      questions: (s.questions || []).map((q) => ({ ...q, setLabel: label })),
    };
  });
}

function getTotalQuestions() {
  return state.pdfSets.reduce((sum, s) => sum + (s.questions?.length || 0), 0);
}

function getMissingAnswerCount() {
  return state.pdfSets.reduce(
    (sum, s) => sum + (s.questions || []).filter((q) => q.correctIndex < 0 || q.answerSource === 'unknown').length,
    0
  );
}

function renderPdfList() {
  const section = $('uploaded-section');
  const list = $('pdf-list');
  list.replaceChildren();

  if (state.pdfSets.length === 0) {
    section.classList.add('hidden');
    $('proceed-config-btn').disabled = true;
    return;
  }

  section.classList.remove('hidden');
  const totalQ = getTotalQuestions();
  const missingQ = getMissingAnswerCount();
  $('pdf-count').textContent = String(state.pdfSets.length);
  $('total-questions-summary').textContent = missingQ > 0
    ? `${totalQ} MCQs extracted • ${missingQ} missing answer(s)`
    : `${totalQ} MCQs extracted • All answers ready from PDF/Search`;

  const solveBtn = $('solve-missing-btn');
  solveBtn.classList.toggle('hidden', missingQ === 0);
  solveBtn.textContent = `Find ${missingQ} Missing Answer${missingQ === 1 ? '' : 's'} (Gemini + Search)`;

  $('proceed-config-btn').disabled = totalQ === 0;

  for (const set of state.pdfSets) {
    const qCount = set.questions?.length || 0;
    const missing = (set.questions || []).filter((q) => q.correctIndex < 0).length;
    const badgeClass = set.securityStatus === 'clean' ? 'chip-safe' : 'chip-warn';
    const badgeText = set.securityStatus === 'clean' ? 'Scan Clean' : 'Scan Warning';

    const card = el('div', { className: 'pdf-card' }, [
      el('div', { className: 'pdf-card-head' }, [
        el('div', {}, [
          el('span', { className: 'status-chip chip-primary', text: set.label }),
          el('div', { className: 'pdf-card-title', text: set.fileName }),
        ]),
        el('button', {
          type: 'button',
          className: 'btn btn-ghost btn-sm',
          text: 'Remove',
          onClick: () => {
            state.pdfSets = state.pdfSets.filter((x) => x.id !== set.id);
            relabelSets();
            persistSets();
            renderPdfList();
          },
        }),
      ]),
      el('div', { className: 'pdf-card-meta' }, [
        el('span', { text: `${qCount} MCQs` }),
        el('span', { text: `${formatBytes(set.fileSize || 0)}` }),
        set.pageCount ? el('span', { text: `${set.pageCount} pg` }) : null,
      ]),
      el('div', { className: 'inline-actions' }, [
        el('span', { className: `status-chip ${badgeClass}`, text: badgeText }),
        missing > 0
          ? el('span', { className: 'status-chip chip-warn', text: `${missing} need answer` })
          : el('span', { className: 'status-chip chip-safe', text: 'Answers Ready' }),
      ]),
      ...(set.warnings || []).map((w) => el('p', { className: 'hint', text: w })),
    ]);

    list.appendChild(card);
  }
}

async function handlePdfFiles(fileList) {
  const files = Array.from(fileList || []);
  if (files.length === 0) return;

  if (!getConsentState().accepted) {
    showToast('Tip: Check the 4-day retention box above to save your PDFs across refreshes. Parsing in session memory now.', 'info');
  }

  const remainingSlots = MAX_PDF_FILES - state.pdfSets.length;
  if (remainingSlots <= 0) {
    showToast(`Maximum of ${MAX_PDF_FILES} PDFs reached. Remove one before adding more.`, 'error');
    return;
  }

  const batch = files.slice(0, remainingSlots);
  if (files.length > remainingSlots) {
    showToast(`Only the first ${remainingSlots} PDF(s) were added (max ${MAX_PDF_FILES} total).`, 'info');
  }

  const progressWrap = $('upload-progress-bar');
  const progressFill = $('upload-progress-fill');
  const progressLabel = $('upload-progress-label');
  progressWrap.classList.remove('hidden');

  for (let i = 0; i < batch.length; i++) {
    const file = batch[i];
    progressFill.style.width = `${Math.round((i / batch.length) * 100)}%`;
    progressLabel.textContent = `Security scanning & parsing ${file.name} (${i + 1}/${batch.length})...`;

    const scan = await validateAndScanPdfFile(file);
    if (!scan.ok) {
      showToast(`${scan.safeName}: ${scan.errors.join(' ')}`, 'error');
      continue;
    }

    try {
      const extracted = await extractTextFromPdfBuffer(scan.buffer, (p) => {
        const overall = ((i + p) / batch.length) * 100;
        progressFill.style.width = `${Math.round(overall)}%`;
      });

      const setId = `set_${Date.now()}_${i}`;
      const label = `PDF ${state.pdfSets.length + 1}`;
      const questions = parseMcqsFromText(extracted.text, setId, label);

      if (questions.length === 0) {
        showToast(`${scan.safeName}: No structured MCQs found (may be a scanned image PDF). Try the Paste Text fallback.`, 'error');
        continue;
      }

      const now = Date.now();
      state.pdfSets.push({
        id: setId,
        label,
        fileName: scan.safeName,
        fileSize: file.size,
        pageCount: extracted.pageCount,
        sha256: scan.sha256,
        securityStatus: scan.status,
        warnings: scan.warnings,
        hasEmbeddedAnswers: questions.some((q) => q.answerSource === 'pdf'),
        createdAt: now,
        expiresAt: now + RETENTION_DAYS * 24 * 60 * 60 * 1000,
        questions,
      });

      showToast(`Added ${scan.safeName} (${questions.length} MCQs)`, 'success');
    } catch (err) {
      console.error(err);
      showToast(`Failed parsing ${scan.safeName}: ${err.message}`, 'error');
    }
  }

  progressFill.style.width = '100%';
  setTimeout(() => progressWrap.classList.add('hidden'), 600);
  relabelSets();
  persistSets();
  renderPdfList();
}

async function handleSolveMissing() {
  const apiKey = $('gemini-api-key').value.trim();
  const proxyEndpoint = $('proxy-endpoint').value.trim();
  const enableWebGrounding = $('enable-web-grounding').checked;

  if (!apiKey && !proxyEndpoint) {
    $('solver-settings').open = true;
    $('gemini-api-key').focus();
    showToast('Enter a Gemini API key or secure proxy URL in Answer Lookup Settings.', 'error');
    return;
  }

  const allQuestions = state.pdfSets.flatMap((s) => s.questions || []);
  const btn = $('solve-missing-btn');
  btn.disabled = true;
  const originalText = btn.textContent;
  btn.textContent = 'Searching verified answers...';

  try {
    const { solvedCount, updates } = await solveMissingAnswers(
      allQuestions,
      { apiKey, proxyEndpoint, enableWebGrounding },
      (ratio, count) => {
        btn.textContent = `Solving ${Math.round(ratio * 100)}% (${count} found)...`;
      }
    );

    for (const set of state.pdfSets) {
      set.questions = (set.questions || []).map((q) => {
        const upd = updates.get(q.id);
        return upd ? { ...q, ...upd } : q;
      });
    }

    persistSets();
    renderPdfList();
    showToast(`Found verified answers for ${solvedCount} question(s) via Gemini + Search.`, 'success');
  } catch (err) {
    console.error(err);
    showToast(`Answer lookup failed: ${err.message}`, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = originalText;
  }
}

function renderConfigView() {
  const count = state.pdfSets.length;
  const isSingle = count === 1;

  $('multi-pdf-modes').classList.toggle('hidden', isSingle);
  $('single-pdf-only-msg').classList.toggle('hidden', !isSingle);

  if (isSingle) {
    state.config.scopeMode = 'single';
    state.config.selectedSetIds = [state.pdfSets[0].id];
    $('scope-hint').textContent = `Single PDF detected (${state.pdfSets[0].fileName}).`;
  } else {
    $('scope-hint').textContent = `${count} PDFs uploaded. Test all PDFs together, pick one PDF, or select multiple PDFs.`;
    if (state.config.selectedSetIds.length === 0) {
      state.config.selectedSetIds = [state.pdfSets[0].id];
    }
    const modeInput = document.querySelector(`input[name="pdfScopeMode"][value="${state.config.scopeMode}"]`);
    if (modeInput) modeInput.checked = true;
  }

  renderPdfSelectorList();
  updateConfigSummary();
}

function renderPdfSelectorList() {
  const list = $('pdf-selector-list');
  list.replaceChildren();
  const showList = state.pdfSets.length > 1 && state.config.scopeMode !== 'all';
  list.classList.toggle('hidden', !showList);
  if (!showList) return;

  const isRadio = state.config.scopeMode === 'single';
  for (const set of state.pdfSets) {
    const checked = state.config.selectedSetIds.includes(set.id);
    const input = el('input', {
      type: isRadio ? 'radio' : 'checkbox',
      name: 'selectedPdfPick',
      value: set.id,
      checked,
      onChange: (e) => {
        if (isRadio) {
          state.config.selectedSetIds = [set.id];
        } else if (e.target.checked) {
          state.config.selectedSetIds = [...new Set([...state.config.selectedSetIds, set.id])];
        } else {
          state.config.selectedSetIds = state.config.selectedSetIds.filter((id) => id !== set.id);
        }
        updateConfigSummary();
      },
    });

    list.appendChild(
      el('label', { className: 'selector-item' }, [
        el('span', { className: 'inline-actions' }, [
          input,
          el('strong', { text: set.label }),
          el('span', { className: 'muted', text: set.fileName }),
        ]),
        el('span', { className: 'status-chip chip-neutral', text: `${set.questions.length} Q` }),
      ])
    );
  }
}

function getSelectedQuestionCount() {
  if (state.pdfSets.length === 1 || state.config.scopeMode === 'all') {
    return getTotalQuestions();
  }
  const ids = new Set(state.config.selectedSetIds);
  return state.pdfSets
    .filter((s) => ids.has(s.id))
    .reduce((sum, s) => sum + s.questions.length, 0);
}

function updateConfigSummary() {
  const n = getSelectedQuestionCount();
  const mins = Number($('time-limit-input').value) || 0;
  const timeText = mins > 0 ? `${mins} min timer` : 'No time limit';
  const fbText = state.config.feedbackMode === 'instant' ? 'Instant feedback' : 'End-of-test feedback';
  const summary = $('config-summary');
  summary.replaceChildren(
    document.createTextNode('Ready to start: '),
    el('strong', { text: `${n} question${n === 1 ? '' : 's'}` }),
    document.createTextNode(` • ${timeText} • ${fbText}`)
  );
  $('start-exam-btn').disabled = n === 0;
}

function stopTimer() {
  if (state.timerHandle) {
    clearInterval(state.timerHandle);
    state.timerHandle = null;
  }
}

function startTimer() {
  stopTimer();
  const timerBox = $('exam-timer');
  const timerVal = $('timer-value');

  const updateDisplay = () => {
    const sess = state.activeSession;
    if (!sess) return;
    if (sess.timeLimitSeconds > 0) {
      timerVal.textContent = formatDuration(sess.remainingSeconds);
      timerBox.classList.toggle('timer-warn', sess.remainingSeconds <= 60);
    } else {
      timerVal.textContent = 'No Limit';
      timerBox.classList.remove('timer-warn');
    }
  };

  updateDisplay();
  state.timerHandle = setInterval(() => {
    const sess = state.activeSession;
    if (!sess || sess.submitted) {
      stopTimer();
      return;
    }
    sess.elapsedSeconds++;
    if (sess.timeLimitSeconds > 0) {
      sess.remainingSeconds = Math.max(0, sess.remainingSeconds - 1);
      updateDisplay();
      if (sess.remainingSeconds === 0) {
        stopTimer();
        showToast('Time is up! Submitting your exam automatically.', 'info');
        finalizeExam();
        return;
      }
    }
    if (sess.elapsedSeconds % 5 === 0) {
      saveActiveExamSnapshot(sess);
    }
  }, 1000);
}

function renderExamQuestion() {
  const sess = state.activeSession;
  if (!sess || sess.questions.length === 0) return;

  const idx = sess.currentIndex;
  const q = sess.questions[idx];
  const total = sess.questions.length;
  const chosen = sess.answers[q.id];
  const isAnswered = Number.isInteger(chosen) && chosen >= 0;
  const isInstant = sess.feedbackMode === 'instant';
  const showInstantFeedback = isInstant && isAnswered;

  $('exam-title').textContent = sess.title;
  $('exam-progress-text').textContent = `Question ${idx + 1} of ${total}`;
  $('exam-progress-fill').style.width = `${Math.round(((idx + 1) / total) * 100)}%`;
  $('question-number-badge').textContent = `Q${idx + 1}`;
  $('question-source-pdf').textContent = q.setLabel || 'PDF';

  const originEl = $('question-answer-origin');
  if (q.answerSource === 'pdf') {
    originEl.className = 'status-chip chip-safe';
    originEl.textContent = 'Answer: PDF';
  } else if (q.answerSource === 'gemini_search') {
    originEl.className = 'status-chip chip-primary';
    originEl.textContent = 'Answer: Gemini Search';
  } else {
    originEl.className = 'status-chip chip-warn';
    originEl.textContent = 'Answer: Unverified';
  }

  $('question-text').textContent = q.text;
  $('mark-review-btn').textContent = sess.markedReview[q.id] ? 'Unmark Review' : 'Mark for Review';

  const optsContainer = $('options-list');
  optsContainer.replaceChildren();

  q.options.forEach((optText, optIdx) => {
    const classes = ['option-btn'];
    if (isAnswered && chosen === optIdx) classes.push('selected');
    if (showInstantFeedback && q.correctIndex >= 0) {
      if (optIdx === q.correctIndex) classes.push('correct');
      else if (chosen === optIdx) classes.push('wrong');
    }

    const btn = el('button', {
      type: 'button',
      className: classes.join(' '),
      role: 'radio',
      'aria-checked': chosen === optIdx ? 'true' : 'false',
      onClick: () => selectOption(q.id, optIdx),
    }, [
      el('span', { className: 'option-key', text: LETTERS[optIdx] || String(optIdx + 1) }),
      el('span', { text: optText }),
    ]);

    optsContainer.appendChild(btn);
  });

  const fbBox = $('instant-feedback-box');
  if (showInstantFeedback) {
    fbBox.classList.remove('hidden', 'fb-correct', 'fb-wrong');
    const fbLink = $('instant-feedback-source');
    if (q.correctIndex < 0) {
      $('instant-feedback-title').textContent = 'Answer key not available for this question.';
      $('instant-feedback-detail').textContent = 'Use Gemini + Search in Upload settings to verify it.';
      fbLink.classList.add('hidden');
    } else if (chosen === q.correctIndex) {
      fbBox.classList.add('fb-correct');
      $('instant-feedback-title').textContent = 'Correct!';
      $('instant-feedback-detail').textContent = q.explanation || `Option ${LETTERS[q.correctIndex]} is correct.`;
      fbLink.classList.toggle('hidden', !isSafeHttpUrl(q.sourceUrl));
      if (isSafeHttpUrl(q.sourceUrl)) fbLink.href = q.sourceUrl;
    } else {
      fbBox.classList.add('fb-wrong');
      $('instant-feedback-title').textContent = `Incorrect — Correct Answer: ${LETTERS[q.correctIndex]}`;
      $('instant-feedback-detail').textContent = q.explanation || q.options[q.correctIndex];
      fbLink.classList.toggle('hidden', !isSafeHttpUrl(q.sourceUrl));
      if (isSafeHttpUrl(q.sourceUrl)) fbLink.href = q.sourceUrl;
    }
  } else {
    fbBox.classList.add('hidden');
  }

  $('prev-q-btn').disabled = idx === 0;
  $('next-q-btn').textContent = idx === total - 1 ? 'Review / Submit' : 'Next →';

  renderPalette();
}

function renderPalette() {
  const sess = state.activeSession;
  if (!sess) return;
  const grid = $('palette-grid');
  grid.replaceChildren();

  let answeredCount = 0;
  let reviewCount = 0;

  sess.questions.forEach((q, idx) => {
    const chosen = sess.answers[q.id];
    const hasAns = Number.isInteger(chosen) && chosen >= 0;
    const isMarked = Boolean(sess.markedReview[q.id]);
    if (hasAns) answeredCount++;
    if (isMarked) reviewCount++;

    const classes = ['palette-btn'];
    if (idx === sess.currentIndex) classes.push('current');
    if (sess.feedbackMode === 'instant' && hasAns && q.correctIndex >= 0) {
      classes.push(chosen === q.correctIndex ? 'instant-correct' : 'instant-wrong');
    } else if (isMarked) {
      classes.push('review');
    } else if (hasAns) {
      classes.push('answered');
    }

    grid.appendChild(
      el('button', {
        type: 'button',
        className: classes.join(' '),
        text: String(idx + 1),
        'aria-label': `Jump to question ${idx + 1}`,
        onClick: () => {
          sess.currentIndex = idx;
          renderExamQuestion();
        },
      })
    );
  });

  $('stat-answered').textContent = String(answeredCount);
  $('stat-review').textContent = String(reviewCount);
  $('stat-remaining').textContent = String(sess.questions.length - answeredCount);
}

function selectOption(questionId, optionIndex) {
  const sess = state.activeSession;
  if (!sess || sess.submitted) return;
  sess.answers[questionId] = optionIndex;
  saveActiveExamSnapshot(sess);
  renderExamQuestion();
}

function finalizeExam() {
  const sess = state.activeSession;
  if (!sess) return;
  stopTimer();
  sess.submitted = true;
  clearActiveExamSnapshot();
  state.lastResult = gradeExamSession(sess);
  state.reviewFilter = 'all';
  renderResultsView();
  setView('results');
}

function renderResultsView() {
  const res = state.lastResult;
  if (!res) return;

  $('score-percent').textContent = `${res.accuracy}%`;
  $('score-circle').style.background = `conic-gradient(var(--primary) ${res.accuracy}%, var(--border) ${res.accuracy}%)`;
  $('res-score').textContent = `${res.score} / ${res.totalQuestions}`;
  $('res-correct').textContent = String(res.correctCount);
  $('res-wrong').textContent = String(res.wrongCount);
  $('res-unattempted').textContent = String(res.unattemptedCount);
  $('res-time').textContent = formatDuration(res.elapsedSeconds);
  $('results-subtitle').textContent = res.unknownKeyCount > 0
    ? `${res.unknownKeyCount} question(s) lacked an answer key. Add Gemini + Search in Upload settings to grade them.`
    : 'Complete score summary with PDF-verified and search-verified answers.';

  // Per-PDF breakdown
  const breakdownCard = $('pdf-breakdown-card');
  const breakdownList = $('pdf-breakdown-list');
  breakdownList.replaceChildren();
  if (res.byPdf.length > 1) {
    breakdownCard.classList.remove('hidden');
    for (const row of res.byPdf) {
      const pct = Math.round((row.correct / Math.max(1, row.total)) * 100);
      breakdownList.appendChild(
        el('div', { className: 'breakdown-row' }, [
          el('strong', { text: row.label }),
          el('div', { className: 'progress-track' }, [
            el('div', { className: 'progress-fill', style: `width:${pct}%` }),
          ]),
          el('span', { className: 'muted', text: `${row.correct}/${row.total} (${pct}%)` }),
        ])
      );
    }
  } else {
    breakdownCard.classList.add('hidden');
  }

  renderReviewList();
}

function renderReviewList() {
  const res = state.lastResult;
  if (!res) return;
  const container = $('review-list');
  container.replaceChildren();

  const items = res.detailed.filter((item) => {
    if (state.reviewFilter === 'all') return true;
    return item.outcome === state.reviewFilter;
  });

  if (items.length === 0) {
    container.appendChild(el('p', { className: 'muted', text: 'No questions match this filter.' }));
    return;
  }

  items.forEach((item) => {
    const cls = item.outcome === 'correct'
      ? 'rv-correct'
      : item.outcome === 'wrong'
        ? 'rv-wrong'
        : 'rv-unattempted';
    const badgeCls = item.outcome === 'correct' ? 'chip-safe' : item.outcome === 'wrong' ? 'chip-danger' : 'chip-warn';
    const badgeTxt = item.outcome.toUpperCase();

    const optNodes = item.options.map((optText, idx) => {
      const oCls = ['review-opt'];
      if (idx === item.correctIndex) oCls.push('is-correct');
      else if (idx === item.chosenIndex && item.chosenIndex !== item.correctIndex) oCls.push('is-wrong');
      const suffix = idx === item.correctIndex
        ? ' (Correct)'
        : idx === item.chosenIndex
          ? ' (Your Answer)'
          : '';
      return el('li', {
        className: oCls.join(' '),
        text: `${LETTERS[idx] || idx + 1}) ${optText}${suffix}`,
      });
    });

    const card = el('div', { className: `review-item ${cls}` }, [
      el('div', { className: 'review-meta' }, [
        el('span', { className: `status-chip ${badgeCls}`, text: badgeTxt }),
        el('span', { className: 'status-chip chip-neutral', text: `Q${item.examIndex + 1} • ${item.setLabel}` }),
        el('span', {
          className: 'status-chip chip-primary',
          text: item.answerSource === 'pdf' ? 'Source: PDF' : item.answerSource === 'gemini_search' ? 'Source: Gemini Search' : 'Source: Unverified',
        }),
      ]),
      el('p', { className: 'review-q', text: item.text }),
      el('ul', { className: 'review-options' }, optNodes),
      item.explanation ? el('p', { className: 'review-explanation', text: `Explanation: ${item.explanation}` }) : null,
      isSafeHttpUrl(item.sourceUrl)
        ? el('a', {
            href: item.sourceUrl,
            target: '_blank',
            rel: 'noopener noreferrer',
            className: 'source-link',
            text: 'Verify Source ↗',
          })
        : null,
    ]);

    container.appendChild(card);
  });
}

function wireEvents() {
  // Theme toggle
  $('theme-toggle-btn').addEventListener('click', () => {
    const html = document.documentElement;
    html.dataset.theme = html.dataset.theme === 'dark' ? 'light' : 'dark';
  });

  // Crash banner dismiss
  $('dismiss-crash-btn').addEventListener('click', () => $('crash-banner').classList.add('hidden'));

  // Step nav pills
  document.querySelectorAll('.step-pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      if (!pill.disabled) setView(pill.dataset.step);
    });
  });

  // Security modal
  $('security-info-btn').addEventListener('click', () => $('security-dialog').showModal());
  $('close-security-dialog-btn').addEventListener('click', () => $('security-dialog').close());

  // Consent checkbox
  $('consent-checkbox').addEventListener('change', (e) => {
    setConsentAccepted(e.target.checked);
    refreshRetentionBadge();
    if (e.target.checked) {
      persistSets();
      showToast('4-day consented auto-delete enabled.', 'success');
    }
  });

  // Delete all data immediately
  $('delete-all-data-btn').addEventListener('click', () => {
    stopTimer();
    purgeAllUserData();
    state.pdfSets = [];
    state.activeSession = null;
    state.lastResult = null;
    $('consent-checkbox').checked = false;
    $('recovery-banner').classList.add('hidden');
    refreshRetentionBadge();
    renderPdfList();
    setView('upload');
    showToast('All uploaded PDF data and exam sessions have been permanently deleted.', 'success');
  });

  // Demo PDFs
  $('load-demo-btn').addEventListener('click', () => {
    if (!getConsentState().accepted) {
      $('consent-checkbox').checked = true;
      setConsentAccepted(true);
    }
    state.pdfSets = createDemoPdfSets();
    persistSets();
    renderPdfList();
    showToast('Loaded 3 sample PDFs (Physics, CS, and unanswered GK).', 'success');
  });

  // Drop zone
  const dropZone = $('drop-zone');
  const fileInput = $('pdf-file-input');
  const browseBtn = $('browse-btn');
  if (browseBtn) {
    browseBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      if (browseBtn.tagName !== 'LABEL') {
        fileInput.click();
      }
    });
  }
  dropZone.addEventListener('click', (e) => {
    if (e.target === fileInput || (browseBtn && browseBtn.contains(e.target))) return;
    fileInput.click();
  });
  dropZone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });
  dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.classList.add('dragover');
  });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
  dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
    handlePdfFiles(e.dataTransfer?.files);
  });
  fileInput.addEventListener('change', (e) => {
    handlePdfFiles(e.target.files);
    fileInput.value = '';
  });

  // Paste fallback
  $('parse-paste-btn').addEventListener('click', () => {
    if (!getConsentState().accepted) {
      showToast('Please accept the 4-day data retention permission checkbox first.', 'error');
      return;
    }
    if (state.pdfSets.length >= MAX_PDF_FILES) {
      showToast(`Maximum ${MAX_PDF_FILES} PDF sets reached.`, 'error');
      return;
    }
    const title = sanitizeText($('paste-title').value, 100) || `Pasted_Set_${state.pdfSets.length + 1}.pdf`;
    const raw = $('paste-text').value;
    const setId = `paste_${Date.now()}`;
    const label = `PDF ${state.pdfSets.length + 1}`;
    const questions = parseMcqsFromText(raw, setId, label);
    if (questions.length === 0) {
      showToast('Could not detect any MCQ format. Use "1. Question", "A) Option", "Answer: B".', 'error');
      return;
    }
    const now = Date.now();
    state.pdfSets.push({
      id: setId,
      label,
      fileName: title,
      fileSize: new Blob([raw]).size,
      pageCount: 1,
      sha256: '0'.repeat(64),
      securityStatus: 'clean',
      warnings: [],
      hasEmbeddedAnswers: questions.some((q) => q.answerSource === 'pdf'),
      createdAt: now,
      expiresAt: now + RETENTION_DAYS * 24 * 60 * 60 * 1000,
      questions,
    });
    $('paste-text').value = '';
    $('paste-title').value = '';
    persistSets();
    renderPdfList();
    showToast(`Added ${questions.length} MCQs from pasted text.`, 'success');
  });

  $('solve-missing-btn').addEventListener('click', handleSolveMissing);
  $('clear-pdfs-btn').addEventListener('click', () => {
    state.pdfSets = [];
    persistSets();
    renderPdfList();
  });
  $('proceed-config-btn').addEventListener('click', () => {
    renderConfigView();
    setView('config');
  });

  // Config events
  $('back-to-upload-btn').addEventListener('click', () => setView('upload'));
  document.querySelectorAll('input[name="pdfScopeMode"]').forEach((r) => {
    r.addEventListener('change', (e) => {
      state.config.scopeMode = e.target.value;
      renderPdfSelectorList();
      updateConfigSummary();
    });
  });
  document.querySelectorAll('input[name="feedbackMode"]').forEach((r) => {
    r.addEventListener('change', (e) => {
      state.config.feedbackMode = e.target.value;
      updateConfigSummary();
    });
  });
  $('shuffle-questions-toggle').addEventListener('change', (e) => {
    state.config.shuffleQuestions = e.target.checked;
  });
  $('shuffle-options-toggle').addEventListener('change', (e) => {
    state.config.shuffleOptions = e.target.checked;
  });
  $('negative-marking-select').addEventListener('change', (e) => {
    state.config.negativeMark = Number(e.target.value) || 0;
  });
  $('time-limit-input').addEventListener('input', (e) => {
    state.config.timeLimitMinutes = Math.max(0, Math.min(240, Number(e.target.value) || 0));
    updateConfigSummary();
  });
  document.querySelectorAll('.chip-btn[data-minutes]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.chip-btn[data-minutes]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const mins = Number(btn.dataset.minutes) || 0;
      $('time-limit-input').value = String(mins);
      state.config.timeLimitMinutes = mins;
      updateConfigSummary();
    });
  });

  $('start-exam-btn').addEventListener('click', () => {
    state.activeSession = buildExamSession(state.pdfSets, state.config);
    saveActiveExamSnapshot(state.activeSession);
    renderExamQuestion();
    setView('exam');
    startTimer();
  });

  // Exam controls
  $('prev-q-btn').addEventListener('click', () => {
    if (!state.activeSession) return;
    if (state.activeSession.currentIndex > 0) {
      state.activeSession.currentIndex--;
      renderExamQuestion();
    }
  });
  $('next-q-btn').addEventListener('click', () => {
    const sess = state.activeSession;
    if (!sess) return;
    if (sess.currentIndex < sess.questions.length - 1) {
      sess.currentIndex++;
      renderExamQuestion();
    } else {
      openSubmitDialog();
    }
  });
  $('clear-response-btn').addEventListener('click', () => {
    const sess = state.activeSession;
    if (!sess) return;
    const q = sess.questions[sess.currentIndex];
    delete sess.answers[q.id];
    saveActiveExamSnapshot(sess);
    renderExamQuestion();
  });
  $('mark-review-btn').addEventListener('click', () => {
    const sess = state.activeSession;
    if (!sess) return;
    const q = sess.questions[sess.currentIndex];
    if (sess.markedReview[q.id]) delete sess.markedReview[q.id];
    else sess.markedReview[q.id] = true;
    saveActiveExamSnapshot(sess);
    renderExamQuestion();
  });
  $('toggle-palette-btn').addEventListener('click', () => {
    $('palette-sidebar').classList.toggle('open');
  });
  $('submit-exam-btn').addEventListener('click', openSubmitDialog);

  $('submit-dialog').addEventListener('close', () => {
    if ($('submit-dialog').returnValue === 'confirm') {
      finalizeExam();
    }
  });

  // Results controls
  document.querySelectorAll('.filter-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.filter-tab').forEach((t) => t.classList.remove('active'));
      tab.classList.add('active');
      state.reviewFilter = tab.dataset.filter;
      renderReviewList();
    });
  });
  $('retake-exam-btn').addEventListener('click', () => {
    renderConfigView();
    setView('config');
  });
  $('new-upload-btn').addEventListener('click', () => setView('upload'));
  $('export-results-btn').addEventListener('click', () => {
    if (!state.lastResult) return;
    const blob = new Blob([JSON.stringify(state.lastResult, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cbt-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  // Recovery banner
  $('resume-exam-btn').addEventListener('click', () => {
    const saved = loadActiveExamSnapshot();
    if (saved && !saved.submitted) {
      state.activeSession = saved;
      $('recovery-banner').classList.add('hidden');
      renderExamQuestion();
      setView('exam');
      startTimer();
    }
  });
  $('discard-recovery-btn').addEventListener('click', () => {
    clearActiveExamSnapshot();
    $('recovery-banner').classList.add('hidden');
  });

  // Keyboard shortcuts during live exam
  document.addEventListener('keydown', (e) => {
    if (state.view !== 'exam' || !state.activeSession) return;
    const tag = document.activeElement?.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;

    const sess = state.activeSession;
    const q = sess.questions[sess.currentIndex];
    const key = e.key.toLowerCase();

    if (key === 'arrowright') {
      if (sess.currentIndex < sess.questions.length - 1) {
        sess.currentIndex++;
        renderExamQuestion();
      }
    } else if (key === 'arrowleft') {
      if (sess.currentIndex > 0) {
        sess.currentIndex--;
        renderExamQuestion();
      }
    } else if (key === 'm') {
      if (sess.markedReview[q.id]) delete sess.markedReview[q.id];
      else sess.markedReview[q.id] = true;
      renderExamQuestion();
    } else if (['1', '2', '3', '4', '5', '6'].includes(key)) {
      const optIdx = Number(key) - 1;
      if (optIdx < q.options.length) selectOption(q.id, optIdx);
    } else if (['a', 'b', 'c', 'd', 'e', 'f'].includes(key)) {
      const optIdx = key.charCodeAt(0) - 97;
      if (optIdx < q.options.length) selectOption(q.id, optIdx);
    }
  });
}

function openSubmitDialog() {
  const sess = state.activeSession;
  if (!sess) return;
  const answered = Object.keys(sess.answers).length;
  const left = sess.questions.length - answered;
  $('submit-dialog-summary').textContent = `You answered ${answered} of ${sess.questions.length} questions (${left} unanswered). Submit now to see your score and review?`;
  $('submit-dialog').showModal();
}

function init() {
  installCrashGuards((msg) => {
    $('crash-banner-text').textContent = `Recovered from unexpected error: ${sanitizeText(msg, 180)}`;
    $('crash-banner').classList.remove('hidden');
  });

  const purged = purgeExpiredData();
  if (purged > 0) {
    showToast(`Auto-cleaned ${purged} expired item(s) older than ${RETENTION_DAYS} days.`, 'info');
  }

  const consent = getConsentState();
  $('consent-checkbox').checked = consent.accepted;
  refreshRetentionBadge();

  state.pdfSets = loadPdfSets();
  renderPdfList();

  const savedExam = loadActiveExamSnapshot();
  if (savedExam && !savedExam.submitted && Array.isArray(savedExam.questions) && savedExam.questions.length > 0) {
    $('recovery-banner').classList.remove('hidden');
    $('recovery-meta').textContent = `${savedExam.title} • ${Object.keys(savedExam.answers || {}).length}/${savedExam.questions.length} answered`;
  }

  wireEvents();
}

init();

})();
