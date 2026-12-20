/**
 * Local storage manager with explicit 4-day user-consented retention,
 * automatic expiry cleanup, and crash-safe active exam snapshots.
 */

import { RETENTION_DAYS } from './security.js';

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

export function getConsentState() {
  const data = safeReadJson(STORAGE_KEY_CONSENT);
  if (!data || !data.accepted) return { accepted: false, acceptedAt: null, expiresAt: null };
  if (Date.now() > data.expiresAt) {
    purgeAllUserData();
    return { accepted: false, acceptedAt: null, expiresAt: null };
  }
  return data;
}

export function setConsentAccepted(accepted) {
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
export function purgeExpiredData() {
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

export function loadPdfSets() {
  purgeExpiredData();
  const sets = safeReadJson(STORAGE_KEY_SETS);
  return Array.isArray(sets) ? sets : [];
}

export function savePdfSets(sets) {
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

export function saveActiveExamSnapshot(examState) {
  const consent = getConsentState();
  if (!consent.accepted || !examState) return false;
  return safeWriteJson(STORAGE_KEY_ACTIVE_EXAM, {
    ...examState,
    savedAt: Date.now(),
    expiresAt: examState.expiresAt || Date.now() + FOUR_DAYS_MS,
  });
}

export function loadActiveExamSnapshot() {
  purgeExpiredData();
  return safeReadJson(STORAGE_KEY_ACTIVE_EXAM);
}

export function clearActiveExamSnapshot() {
  try {
    localStorage.removeItem(STORAGE_KEY_ACTIVE_EXAM);
  } catch { /* ignore */ }
}

export function purgeAllUserData() {
  try {
    localStorage.removeItem(STORAGE_KEY_SETS);
    localStorage.removeItem(STORAGE_KEY_CONSENT);
    localStorage.removeItem(STORAGE_KEY_ACTIVE_EXAM);
  } catch (err) {
    console.warn('[PDF2CBT Storage] Error purging user data:', err);
  }
}

export function formatRemainingRetention(expiresAt) {
  if (!expiresAt) return `${RETENTION_DAYS}d`;
  const diff = Math.max(0, expiresAt - Date.now());
  const days = Math.floor(diff / (24 * 60 * 60 * 1000));
  const hours = Math.floor((diff % (24 * 60 * 60 * 1000)) / (60 * 60 * 1000));
  if (days > 0) return `${days}d ${hours}h`;
  const mins = Math.floor((diff % (60 * 60 * 1000)) / (60 * 1000));
  return hours > 0 ? `${hours}h ${mins}m` : `${mins}m`;
}
