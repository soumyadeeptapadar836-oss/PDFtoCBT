/**
 * Gemini Interactions API client for solving unanswered MCQs.
 * Uses `gemini-4-hydrogen` with optional `google_search` grounding and `store: false`.
 * Supports a secure server-side proxy URL for production Firebase/Cloudflare deployments.
 */

import { isSafeHttpUrl, sanitizeText } from './security.js';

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
export async function solveMissingAnswers(questions, config, onProgress) {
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
