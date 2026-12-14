// Small RFC 4180 CSV parser for bulk imports: quoted fields, "" escapes, commas and newlines
// inside quotes, CRLF or LF line ends. Returns rows as objects keyed by the header line.

export function parseCsv(text, { maxRows = 5000 } = {}) {
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  const source = String(text ?? '').replace(/^﻿/, '');
  for (let i = 0; i < source.length; i++) {
    const char = source[i];
    if (quoted) {
      if (char === '"' && source[i + 1] === '"') { field += '"'; i++; } else if (char === '"') quoted = false; else field += char;
    } else if (char === '"' && field === '') quoted = true;
    else if (char === ',') { row.push(field); field = ''; }
    else if (char === '\n' || char === '\r') {
      if (char === '\r' && source[i + 1] === '\n') i++;
      row.push(field); field = '';
      if (row.some((cell) => cell.trim() !== '')) rows.push(row);
      row = [];
      if (rows.length > maxRows + 1) throw new Error(`CSV has more than ${maxRows} rows; split it`);
    } else field += char;
  }
  if (quoted) throw new Error('CSV ends inside a quoted field');
  row.push(field);
  if (row.some((cell) => cell.trim() !== '')) rows.push(row);
  if (!rows.length) return { header: [], records: [] };
  const header = rows[0].map((name) => name.trim());
  const records = rows.slice(1).map((cells, index) => ({
    line: index + 2,
    values: Object.fromEntries(header.map((name, column) => [name, (cells[column] ?? '').trim()])),
  }));
  return { header, records };
}
