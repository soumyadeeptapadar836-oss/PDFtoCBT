/**
 * Security, PDF integrity scanning, XSS-safe DOM helpers, and crash guards.
 */

export const MAX_PDF_FILES = 10;
export const MAX_FILE_BYTES = 15 * 1024 * 1024; // 15 MB per file
export const RETENTION_DAYS = 4;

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

export function sanitizeText(value, maxLen = 4000) {
  if (typeof value !== 'string') return '';
  // Remove null bytes and unsafe ASCII control chars while keeping tabs/newlines
  const cleaned = value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

export function sanitizeFileName(name) {
  const base = sanitizeText(name || 'document.pdf', 180);
  return base.replace(/[<>:"/\\|?*]+/g, '_') || 'document.pdf';
}

export function isSafeHttpUrl(url) {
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
export function el(tag, attrs = {}, children = []) {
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

export async function sha256Hex(arrayBuffer) {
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
export async function validateAndScanPdfFile(file) {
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
export function installCrashGuards(onCrash) {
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
export function secureShuffle(items) {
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

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
