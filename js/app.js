/**
 * Main application controller for PDF2CBT Studio.
 */

import {
  MAX_PDF_FILES,
  RETENTION_DAYS,
  el,
  formatBytes,
  installCrashGuards,
  isSafeHttpUrl,
  sanitizeText,
  validateAndScanPdfFile,
} from './security.js';
import { extractTextFromPdfBuffer, parseMcqsFromText } from './pdf-parser.js';
import { solveMissingAnswers } from './gemini-solver.js';
import {
  clearActiveExamSnapshot,
  formatRemainingRetention,
  getConsentState,
  loadActiveExamSnapshot,
  loadPdfSets,
  purgeAllUserData,
  purgeExpiredData,
  saveActiveExamSnapshot,
  savePdfSets,
  setConsentAccepted,
} from './storage.js';
import { buildExamSession, formatDuration, gradeExamSession } from './cbt-engine.js';
import { createDemoPdfSets } from './demo-data.js';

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
    showToast('Please accept the 4-day data retention permission checkbox first.', 'error');
    $('consent-checkbox').focus();
    return;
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
  $('browse-btn').addEventListener('click', (e) => {
    e.stopPropagation();
    fileInput.click();
  });
  dropZone.addEventListener('click', () => fileInput.click());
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
