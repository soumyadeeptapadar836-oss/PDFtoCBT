/**
 * Client-side PDF text extractor (via Mozilla PDF.js CDN) and multi-format MCQ parser.
 * Never executes scripts or renders embedded PDF HTML; strictly extracts plain text.
 */

import { sanitizeText } from './security.js';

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
export async function extractTextFromPdfBuffer(arrayBuffer, onProgress) {
  const pdfjsLib = await loadPdfJs();
  const loadingTask = pdfjsLib.getDocument({
    data: new Uint8Array(arrayBuffer.slice(0)),
    // Hardening flags: disable script eval & external font fetches where unsupported
    isEvalSupported: false,
    disableFontFace: true,
    useSystemFonts: true,
  });

  const pdf = await loadingTask.promise;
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
export function parseMcqsFromText(rawText, setId, setLabel) {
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
