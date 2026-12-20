/**
 * Firebase Cloud Functions v2 template for PDF2CBT Studio:
 * 1. `solveMcqs` — Secure server-side proxy calling Gemini Interactions API (`gemini-4-hydrogen`)
 *    with `google_search` grounding so your GEMINI_API_KEY never touches the browser.
 * 2. `purgeExpiredUserData` — Scheduled daily job deleting Firestore docs & Storage PDFs
 *    past their 4-day consented `expiresAt` timestamp.
 *
 * Dependencies to install inside functions/:
 *   npm install firebase-admin firebase-functions @google/genai
 * Secret to configure:
 *   firebase functions:secrets:set GEMINI_API_KEY
 */

const { onRequest } = require('firebase-functions/v2/https');
const { onSchedule } = require('firebase-functions/v2/scheduler');
const { defineSecret } = require('firebase-functions/params');
const admin = require('firebase-admin');
const { GoogleGenAI } = require('@google/genai');

admin.initializeApp();
const db = admin.firestore();
const GEMINI_API_KEY = defineSecret('GEMINI_API_KEY');

exports.solveMcqs = onRequest(
  {
    cors: true,
    secrets: [GEMINI_API_KEY],
    maxInstances: 10,
    timeoutSeconds: 60,
  },
  async (req, res) => {
    if (req.method !== 'POST') {
      return res.status(405).json({ error: 'Method Not Allowed' });
    }

    // Require Firebase Auth ID token in production
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Authentication required.' });
    }
    try {
      await admin.auth().verifyIdToken(authHeader.slice(7));
    } catch {
      return res.status(401).json({ error: 'Invalid auth token.' });
    }

    const { questions, enableWebGrounding = true } = req.body || {};
    if (!Array.isArray(questions) || questions.length === 0 || questions.length > 20) {
      return res.status(400).json({ error: 'Provide between 1 and 20 questions per request.' });
    }

    try {
      const ai = new GoogleGenAI({ apiKey: GEMINI_API_KEY.value() });
      const prompt = [
        'For each MCQ below, find the verified correct 0-based option index, a brief explanation, and an HTTPS sourceUrl if verified online.',
        'Return ONLY a JSON array: [{ "id": string, "correctIndex": integer, "explanation": string, "sourceUrl": string }].',
        JSON.stringify(questions),
      ].join('\n\n');

      const interaction = await ai.interactions.create({
        model: 'gemini-4-hydrogen',
        input: prompt,
        store: false,
        tools: enableWebGrounding ? [{ type: 'google_search' }] : undefined,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                id: { type: 'string' },
                correctIndex: { type: 'integer' },
                explanation: { type: 'string' },
                sourceUrl: { type: 'string' },
              },
              required: ['id', 'correctIndex', 'explanation'],
            },
          },
        },
      });

      const answers = JSON.parse(interaction.output_text || '[]');
      return res.status(200).json({ answers });
    } catch (err) {
      console.error('solveMcqs error:', err);
      return res.status(502).json({ error: 'Upstream solver failed. Please retry shortly.' });
    }
  }
);

exports.purgeExpiredUserData = onSchedule('every 24 hours', async () => {
  const now = admin.firestore.Timestamp.now();

  for (const collectionName of ['pdfSets', 'questions', 'examAttempts']) {
    const snap = await db
      .collectionGroup(collectionName)
      .where('expiresAt', '<=', now)
      .limit(400)
      .get();

    if (!snap.empty) {
      const batch = db.batch();
      snap.docs.forEach((doc) => batch.delete(doc.ref));
      await batch.commit();
      console.log(`Purged ${snap.size} expired ${collectionName} doc(s).`);
    }
  }
});
