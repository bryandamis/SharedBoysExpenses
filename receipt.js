// Reads a best guess for amount, date and provider out of a receipt's text.
// The parent always confirms each one before saving.
const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, sept: 9, oct: 10, nov: 11, dec: 12 };
function findDate(s) {
  let m = s.match(/\b(\d{4})-(\d{1,2})-(\d{1,2})\b/);
  if (m) return fmtDate(+m[1], +m[2], +m[3]);
  m = s.match(/\b(\d{1,2})[/.-](\d{1,2})[/.-](\d{2,4})\b/);
  if (m) { let y = +m[3]; if (y < 100) y += 2000; return fmtDate(y, +m[1], +m[2]); }
  m = s.match(/\b(jan|feb|mar|apr|may|jun|jul|aug|sept?|oct|nov|dec)[a-z]*\.?\s+(\d{1,2}),?\s+(\d{4})\b/i);
  if (m) return fmtDate(+m[3], MONTHS[m[1].toLowerCase()], +m[2]);
  return null;
}
function fmtDate(y, mo, d) {
  if (!(y >= 2000 && y <= 2100 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31)) return null;
  return `${y}-${String(mo).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
}
const AMOUNT_RE = /\$?\s?(\d{1,3}(?:,\d{3})*\.\d{2})\b/g;
const amountsIn = (s) => [...s.matchAll(AMOUNT_RE)].map((m) => Number(m[1].replace(/,/g, ''))).filter((n) => n > 0 && n < 100000);

// Pull a best guess for amount, date and provider out of the receipt's text. The parent confirms each one.
function parseReceipt(text) {
  const lines = String(text || '').split('\n').map((l) => l.trim()).filter(Boolean);
  let amount = null;
  const KEY = /(patient\s+responsibility|amount\s+due|balance\s+due|total\s+due|amount\s+paid|you\s+paid|patient\s+paid|payment\s+amount|grand\s+total|copay|co-pay|total)/i;
  for (let i = 0; i < lines.length && amount == null; i++) {
    if (!KEY.test(lines[i]) || /subtotal|sub-total/i.test(lines[i])) continue;
    const here = amountsIn(lines[i]);
    const next = here.length ? here : amountsIn(lines[i + 1] || '');
    if (next.length) amount = next[next.length - 1];
  }
  if (amount == null) { const all = amountsIn(lines.join('\n')); if (all.length) amount = Math.max(...all); }

  let date = null;
  const dateLine = lines.find((l) => /(date of service|service date|visit date|date)/i.test(l) && findDate(l));
  date = dateLine ? findDate(dateLine) : null;
  if (!date) for (const l of lines) { date = findDate(l); if (date) break; }

  const provider = (lines.find((l) => /[a-z]{3}/i.test(l) && !/receipt|invoice|statement|thank you|welcome/i.test(l)) || '').slice(0, 60) || null;
  return { amount, date, provider };
}

module.exports = { parseReceipt, findDate };
