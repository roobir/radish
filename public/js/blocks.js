// Splits one device paste block across guide steps. A step with `until: '<line>'` shows the block
// up to that line, a step with `from: '<line>'` shows it from that line on, so a device that has
// to take a block in two pastes (FortiOS asks for the admin's password in the middle) gets two
// steps from the same, possibly edited, configuration. No DOM here: the tests import it in Node.

// Returns the text the step shows, or '' when it shows none. Without the marker line (e.g. an
// edited block), `until` shows the whole block and `from` shows nothing, so nothing is lost.
export function blockPart(text, { until, from } = {}) {
  const marker = until ?? from;
  if (!text || !marker) return text ?? '';
  const lines = text.split('\n');
  const at = lines.findIndex((line) => line.trim() === marker);
  if (at < 0) return until ? text : '';
  return (until ? lines.slice(0, at) : lines.slice(at)).join('\n').trim();
}
