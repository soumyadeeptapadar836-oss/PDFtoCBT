/**
 * CBT Exam Engine: builds exam sessions, handles option/question shuffling,
 * instant vs end-of-exam evaluation, negative marking, and per-PDF analytics.
 */

import { secureShuffle } from './security.js';

export function buildExamSession(pdfSets, options) {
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

export function gradeExamSession(session) {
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

export function formatDuration(totalSeconds) {
  const sec = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) {
    return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}
