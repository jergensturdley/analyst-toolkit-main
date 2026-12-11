// SOC Analyst Toolkit - Regex Tester worker.
// Runs user-supplied patterns off the popup's main thread so a catastrophic
// pattern such as (a+)+$ cannot freeze the UI. The popup terminates this
// worker when a run exceeds its time budget and reports "pattern timed out".
// Message in:  { id, pattern, flags, text, maxMatches }
// Message out: { id, matches: [{ text, index, groups }], truncated, error }
// Keep the matching loop in sync with SOCToolkit#runRegex in popup.js.
'use strict';

function runRegexCore(pattern, flags, text, maxMatches) {
  const matches = [];
  try {
    const re = new RegExp(pattern, flags || 'g');
    if (re.global) {
      let m;
      while ((m = re.exec(text)) !== null) {
        matches.push({ text: m[0], index: m.index, groups: m.slice(1) });
        if (m[0] === '') re.lastIndex++;
        if (matches.length >= maxMatches) break;
      }
    } else {
      const m = re.exec(text);
      if (m) matches.push({ text: m[0], index: m.index, groups: m.slice(1) });
    }
    return { matches, truncated: matches.length >= maxMatches, error: null };
  } catch (e) {
    return { matches: [], truncated: false, error: e && e.message ? e.message : String(e) };
  }
}

self.onmessage = (event) => {
  const d = (event && event.data) || {};
  const result = runRegexCore(String(d.pattern || ''), String(d.flags || 'g'), String(d.text || ''), Number(d.maxMatches) || 500);
  result.id = d.id;
  self.postMessage(result);
};
