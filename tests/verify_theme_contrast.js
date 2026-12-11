// Theme contrast + color-vision check for the popup design tokens.
//
// Parses every theme block in popup.html (:root is Arc, then each
// [data-theme="..."] block), resolves the tokens and checks:
//   - WCAG AA 4.5:1 for every text token on every surface it can sit on,
//     including the tinted verdict/severity chip fills (color-mix over a
//     surface) and the primary button (accent-fill-fg on accent-fill);
//   - 3:1 for UI: the focus ring and the accent against each surface;
//   - verdict colors stay apart under deuteranopia and protanopia
//     (Machado 2009 simulation, CIE76 distance and lightness spread), so
//     malicious / suspicious / clean never rely on red vs green alone:
//     danger also sits at least 8 L* away from warn and ok.
//
// `node tests/verify_theme_contrast.js --report` prints the minimum ratio
// per theme and the weakest pair.
'use strict';
const fs = require('fs');
const path = require('path');

const html = fs.readFileSync(path.join(__dirname, '..', 'popup.html'), 'utf8');
const REPORT = process.argv.includes('--report');

function parseBlocks() {
  const themes = {};
  const rootM = html.match(/:root\s*\{([\s\S]*?)\n\s*\}/);
  themes.arc = tokens(rootM[1]);
  // Palette blocks only (a multi-line body); one-line rules such as the
  // color-scheme switch for light themes are not palettes.
  const re = /\[data-theme="([a-z]+)"\]\s*\{\n([\s\S]*?)\n\s*\}/g;
  let m;
  while ((m = re.exec(html))) themes[m[1]] = Object.assign({}, themes.arc, themes[m[1]], tokens(m[2]));
  return themes;
}
function tokens(body) {
  const out = {};
  for (const m of body.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)) out[m[1]] = m[2].toLowerCase();
  return out;
}

const hex = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const lin = (c) => { c /= 255; return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
const lum = (rgb) => { const [r, g, b] = rgb.map(lin); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
// color-mix(in srgb, fg p%, transparent) composited over an opaque surface.
const mix = (fg, p, bg) => fg.map((c, i) => Math.round(c * p + bg[i] * (1 - p)));

// Machado, Oliveira & Fernandes 2009, severity 1.0, applied in linear RGB.
const CVD = {
  deuteranopia: [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]],
  protanopia: [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
};
const simulate = (rgb, m) => {
  const l = rgb.map(lin);
  return m.map((row) => {
    const v = Math.min(1, Math.max(0, row[0] * l[0] + row[1] * l[1] + row[2] * l[2]));
    return v <= 0.0031308 ? 12.92 * v * 255 : (1.055 * v ** (1 / 2.4) - 0.055) * 255;
  });
};
function lab(rgb) {
  const [r, g, b] = rgb.map(lin);
  const X = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.95047;
  const Y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  const Z = (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.08883;
  const f = (t) => (t > 216 / 24389 ? Math.cbrt(t) : (24389 / 27 * t + 16) / 116);
  return [116 * f(Y) - 16, 500 * (f(X) - f(Y)), 200 * (f(Y) - f(Z))];
}
const dE = (a, b) => { const p = lab(a); const q = lab(b); return Math.hypot(p[0] - q[0], p[1] - q[1], p[2] - q[2]); };

const TEXT = ['fg', 'fg-muted', 'fg-subtle', 'link', 'accent', 'danger', 'warn', 'ok',
  't-ip', 't-domain', 't-url', 't-email', 't-hash', 't-cve', 't-mitre', 't-crypto', 't-mac'];
const SURFACES = ['bg', 'surface', 'surface-2', 'surface-3'];
const MIN_TEXT = 4.5;
const MIN_UI = 3;
const MIN_CVD_DE = 12; // CIE76 between any two verdict colors after simulation
const MIN_CVD_DL = 8; // L* gap between danger and warn / ok after simulation

function checkTheme(name, t) {
  const pairs = [];
  const add = (label, fg, bg, min) => pairs.push({ label, r: ratio(fg, bg), min });
  for (const s of SURFACES) {
    const bg = hex(t[s]);
    for (const k of TEXT) add(`${k} on ${s}`, hex(t[k]), bg, MIN_TEXT);
  }
  // Verdict / severity / known-good chips: a 12% tint of the chip's own
  // color over whatever the row sits on (list surface, cmdline finding card,
  // hovered row, selected row), and a 20% tint on chip hover. Text is the
  // chip color itself. Unknown / low chips are fg-muted on opaque
  // surface-3, covered by the plain text-on-surface pairs below.
  const surf = hex(t.surface);
  const rowBgs = {
    bg: hex(t.bg), surface: surf, 'surface-2': hex(t['surface-2']),
    'hovered row': mix(hex(t['surface-3']), 0.55, surf),
    'selected row': mix(hex(t.accent), 0.14, surf),
  };
  for (const k of ['danger', 'warn', 'ok']) {
    for (const [where, bg] of Object.entries(rowBgs)) add(`${k} chip on ${where}`, hex(t[k]), mix(hex(t[k]), 0.12, bg), MIN_TEXT);
    add(`${k} chip hover on surface`, hex(t[k]), mix(hex(t[k]), 0.2, surf), MIN_TEXT);
  }
  for (const k of TEXT) add(`${k} on selected row`, hex(t[k]), rowBgs['selected row'], MIN_TEXT);
  for (const s of SURFACES) {
    const bg = hex(t[s]);
    add(`fg on accent-soft over ${s}`, hex(t.fg), mix(hex(t.accent), 0.14, bg), MIN_TEXT);
    add(`fg on selection over ${s}`, hex(t.fg), mix(hex(t.accent), 0.32, bg), MIN_TEXT);
    add(`focus ring on ${s}`, mix(hex(t.accent), 0.7, bg), bg, MIN_UI);
  }
  add('accent-fill-fg on accent-fill', hex(t['accent-fill-fg']), hex(t['accent-fill']), MIN_TEXT);
  const failures = pairs.filter((p) => p.r < p.min);
  const textPairs = pairs.filter((p) => p.min === MIN_TEXT);
  const minText = textPairs.reduce((a, b) => (b.r < a.r ? b : a));

  // Off-white / off-black: never pure #fff text or #000 background.
  if (t.fg === '#ffffff' || t.bg === '#000000' || t.fg === '#000000' || t.bg === '#ffffff') {
    failures.push({ label: 'pure white/black fg or bg', r: 0, min: 1 });
  }

  const cvd = [];
  const verdicts = ['danger', 'warn', 'ok'];
  for (const [kind, m] of Object.entries(CVD)) {
    for (let i = 0; i < verdicts.length; i++) {
      for (let j = i + 1; j < verdicts.length; j++) {
        const a = simulate(hex(t[verdicts[i]]), m);
        const b = simulate(hex(t[verdicts[j]]), m);
        const d = dE(a, b);
        const dL = Math.abs(lab(a)[0] - lab(b)[0]);
        cvd.push({ label: `${kind} ${verdicts[i]}/${verdicts[j]}`, d, dL });
        if (d < MIN_CVD_DE) failures.push({ label: `${kind} ${verdicts[i]} vs ${verdicts[j]} dE`, r: d, min: MIN_CVD_DE });
        // Danger must also differ from warn and ok in lightness, not just hue.
        if (i === 0 && dL < MIN_CVD_DL) failures.push({ label: `${kind} ${verdicts[i]} vs ${verdicts[j]} lightness`, r: dL, min: MIN_CVD_DL });
      }
    }
  }
  const minCvd = cvd.reduce((a, b) => (b.d < a.d ? b : a));
  return { name, failures, minText, minCvd };
}

const themes = parseBlocks();
const EXPECTED = ['arc', 'ember', 'graphite', 'dusk', 'paper', 'frost', 'contrast'];
let failed = 0;
const missing = EXPECTED.filter((n) => !themes[n]);
if (missing.length) { console.error('  ✗ missing theme blocks: ' + missing.join(', ')); failed++; }
for (const [name, t] of Object.entries(themes)) {
  const need = ['bg', 'surface', 'surface-2', 'surface-3', 'accent-fill', 'accent-fill-fg', ...TEXT];
  const absent = need.filter((k) => !t[k]);
  if (absent.length) { console.error(`  ✗ ${name}: missing tokens ${absent.join(', ')}`); failed++; continue; }
  const r = checkTheme(name, t);
  if (r.failures.length) {
    failed++;
    console.error(`  ✗ ${name}: ` + r.failures.map((f) => `${f.label} = ${f.r.toFixed(2)} (< ${f.min})`).join('; '));
  } else {
    console.log(`  ✓ ${name}: min text contrast ${r.minText.r.toFixed(2)}:1 (${r.minText.label})` +
      (REPORT ? `; weakest CVD pair ${r.minCvd.label} dE ${r.minCvd.d.toFixed(1)}, dL ${r.minCvd.dL.toFixed(1)}` : ''));
  }
}
if (failed) { console.error(`theme contrast: ${failed} theme(s) failed`); process.exit(1); }
console.log('theme contrast: all themes pass');
