// Reads the FreeRADIUS dictionaries (following $INCLUDE) so the GUI can suggest attribute names
// and values, and so a typo in a profile is caught on save instead of failing a live login.
import fs from 'node:fs';
import path from 'node:path';

export function loadDictionary(dictDir, localFiles = []) {
  const attributes = new Map();
  const seen = new Set();

  function readFile(file) {
    const resolved = path.resolve(file);
    if (seen.has(resolved) || !fs.existsSync(resolved)) return;
    seen.add(resolved);
    let vendor = '';
    for (const raw of fs.readFileSync(resolved, 'utf8').split('\n')) {
      const line = raw.replace(/#.*/, '').trim();
      if (!line) continue;
      const [keyword, ...parts] = line.split(/\s+/);
      if (keyword === '$INCLUDE') readFile(path.isAbsolute(parts[0]) ? parts[0] : path.join(path.dirname(resolved), parts[0]));
      else if (keyword === 'BEGIN-VENDOR') vendor = parts[0];
      else if (keyword === 'END-VENDOR') vendor = '';
      else if (keyword === 'ATTRIBUTE') {
        const [name, number, type] = parts;
        if (!attributes.has(name)) attributes.set(name, { name, number, type, vendor, values: [] });
      } else if (keyword === 'VALUE') {
        const [attribute, valueName] = parts;
        attributes.get(attribute)?.values.push(valueName);
      }
    }
  }

  readFile(path.join(dictDir, 'dictionary'));
  for (const file of localFiles) readFile(file);
  return {
    loaded: attributes.size > 0,
    has: (name) => attributes.has(name),
    get: (name) => attributes.get(name),
    // Names worth offering in the GUI: standard + the vendors Radish ships templates for.
    suggestions() {
      const vendors = new Set(['', 'Cisco', 'F5', 'PaloAlto', 'CheckPoint', 'Fortinet', 'Juniper', 'Arista', 'Cisco-VPN3000', 'Cisco-ASA']);
      return [...attributes.values()].filter((a) => vendors.has(a.vendor) && Number(a.number) < 256)
        .map(({ name, type, vendor, values }) => ({ name, type, vendor, values: values.slice(0, 40) }));
    },
  };
}
