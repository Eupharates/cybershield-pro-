(function () {
  const HISTORY_KEY = 'cybershield-pro-scan-history';
  const HISTORY_LIMIT = 120;

  function safeParse(rawValue, fallback) {
    try {
      return JSON.parse(rawValue);
    } catch (error) {
      return fallback;
    }
  }

  function getAuthenticity(entry) {
    if (entry && entry.authenticity) return entry.authenticity;
    const statusLabel = entry && entry.status ? entry.status.label : '';
    return statusLabel === 'Safe' ? 'Likely Safe' : 'Possibly Fake';
  }

  function normalizeHistoryEntry(entry) {
    if (!entry) return null;
    return {
      feature: entry.feature || entry.type || 'scan',
      featureLabel: entry.featureLabel || entry.type || 'Security Check',
      type: entry.type || entry.feature || 'scan',
      target: entry.target || entry.input || entry.summary || 'No input provided',
      input: entry.input || entry.target || entry.summary || 'No input provided',
      summary: entry.summary || entry.target || 'No summary available',
      score: typeof entry.score === 'number' ? Math.max(0, Math.min(100, entry.score)) : 0,
      status: entry.status || {
        label: entry.score >= 70 ? 'Dangerous' : entry.score >= 35 ? 'Suspicious' : 'Safe',
        className: entry.score >= 70 ? 'dangerous' : entry.score >= 35 ? 'suspicious' : 'safe'
      },
      authenticity: getAuthenticity(entry),
      warningMessage: entry.warningMessage || '',
      createdAt: entry.createdAt || new Date().toISOString(),
      userEmail: entry.userEmail || 'guest@local'
    };
  }

  function getHistory() {
    const saved = safeParse(localStorage.getItem(HISTORY_KEY), []);
    if (!Array.isArray(saved)) return [];
    return saved
      .map(normalizeHistoryEntry)
      .filter(Boolean)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  }

  function saveHistory(entries) {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(entries.slice(0, HISTORY_LIMIT)));
  }

  function addHistory(entry, limit) {
    const normalized = normalizeHistoryEntry(entry);
    if (!normalized) return null;
    const entries = getHistory().filter((item) => !(
      item.createdAt === normalized.createdAt &&
      item.target === normalized.target &&
      item.feature === normalized.feature
    ));
    entries.unshift(normalized);
    saveHistory(entries.slice(0, limit || HISTORY_LIMIT));
    return normalized;
  }

  function syncHistoryFromSearches(searches, limit) {
    const entries = Array.isArray(searches) ? searches : [];
    if (!entries.length) return getHistory();
    const merged = [...getHistory()];
    entries.map(normalizeHistoryEntry).filter(Boolean).forEach((entry) => {
      const exists = merged.some((item) => (
        item.createdAt === entry.createdAt &&
        item.target === entry.target &&
        item.feature === entry.feature
      ));
      if (!exists) merged.push(entry);
    });
    merged.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    saveHistory(merged.slice(0, limit || HISTORY_LIMIT));
    return merged.slice(0, limit || HISTORY_LIMIT);
  }

  function getVisibleHistory(userEmail, fallbackEntries) {
    const source = syncHistoryFromSearches(fallbackEntries || []);
    if (!userEmail) return source;
    return source.filter((entry) => entry.userEmail === userEmail);
  }

  function clearHistory() {
    localStorage.removeItem(HISTORY_KEY);
  }

  window.CSStorage = {
    HISTORY_KEY,
    HISTORY_LIMIT,
    getHistory,
    addHistory,
    syncHistoryFromSearches,
    getVisibleHistory,
    clearHistory
  };
})();
