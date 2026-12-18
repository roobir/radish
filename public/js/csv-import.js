// "Import CSV" dialog for users, endpoints, devices and identity groups: shows the expected
// header, accepts a file or pasted text, runs a dry run (validate only) or the real import.
import { get, post } from './api.js';
import { h, modal, toast } from './dom.js';
import { invalidateHelpers } from './editor.js';

export const CSV_RESOURCES = ['users', 'endpoints', 'devices', 'identity_groups'];

export async function openCsvImport(resource, label, onDone) {
  const template = await get(`/api/import/csv/${resource}/template`);
  const text = h('textarea', { id: 'csv-text', rows: 10, placeholder: `${template.header}\n...` });
  const file = h('input', { type: 'file', accept: '.csv,text/csv', id: 'csv-file' });
  const output = h('div', { class: 'help', role: 'status' });
  file.addEventListener('change', async () => { if (file.files[0]) text.value = await file.files[0].text(); });

  const run = async (dryRun) => {
    output.textContent = dryRun ? 'Checking…' : 'Importing…';
    try {
      const result = await post(`/api/import/csv/${resource}`, { csv: text.value, dryRun });
      output.textContent = `${dryRun ? 'Dry run OK' : 'Imported'}: ${result.created} new, ${result.updated} updated.`;
      if (!dryRun) { invalidateHelpers(); toast(output.textContent, 'ok'); close(); onDone(); }
    } catch (error) {
      const lines = (error.data?.details ?? []).slice(0, 8).map((p) => `line ${p.line}: ${p.errors.join('; ')}`);
      output.replaceChildren(error.message, ...lines.map((line) => h('div', {}, line)));
    }
  };

  const close = modal(`Import CSV: ${label}`, h('div', {},
    h('p', { class: 'muted' }, 'First line is the header. Lists (groups, identity sources) use ; between names. Existing entries with the same name are updated; one bad row stops the whole import.'),
    h('pre', { class: 'snippet' }, template.header),
    h('label', { for: 'csv-file' }, 'CSV file'), file,
    h('label', { for: 'csv-text' }, 'or paste it here'), text, output),
  { footer: [h('button', { class: 'primary', onClick: () => run(false) }, 'Import'), h('button', { onClick: () => run(true) }, 'Dry run (check only)'), h('span', { class: 'spacer' }), h('button', { onClick: () => close() }, 'Cancel')] });
}
