// TACACS+ command authorization against a command set.
// Rules are checked top-down: {action: permit|deny, command, arguments}. `command` matches the
// first word (a plain word, or a regular expression anchored to the whole word); `arguments`
// is an optional regular expression searched in the rest of the line. First match wins,
// otherwise the set's default action applies. No command set means every command is allowed.

const MAX_PATTERN = 200;

function safeRegex(pattern, anchored) {
  const text = String(pattern ?? '').trim();
  if (!text || text.length > MAX_PATTERN) return null;
  try {
    // Patterns come from admins only, are length-capped and run on one short command line.
    return new RegExp(anchored ? `^(?:${text})$` : text, 'i'); // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
  } catch {
    return null;
  }
}

export function splitCommand(args) {
  const command = args.find((arg) => arg.name === 'cmd')?.value ?? '';
  const commandArgs = args.filter((arg) => arg.name === 'cmd-arg' && arg.value !== '<cr>').map((arg) => arg.value);
  return { command, args: commandArgs.join(' '), line: [command, ...commandArgs].join(' ').trim() };
}

export function authorizeCommand(commandSet, command, args) {
  if (!commandSet) return { permit: true, rule: 'no command set: all commands allowed' };
  for (const [index, rule] of commandSet.rules.entries()) {
    const commandRegex = safeRegex(rule.command, true);
    if (!commandRegex || !commandRegex.test(command)) continue;
    if (rule.arguments) {
      const argsRegex = safeRegex(rule.arguments, false);
      if (!argsRegex || !argsRegex.test(args)) continue;
    }
    return { permit: rule.action === 'permit', rule: `rule ${index + 1}: ${rule.action} ${rule.command} ${rule.arguments ?? ''}`.trim() };
  }
  return { permit: commandSet.default_action === 'permit', rule: `default ${commandSet.default_action}` };
}

export function validateCommandRules(rules) {
  const errors = [];
  for (const [index, rule] of (rules ?? []).entries()) {
    if (!['permit', 'deny'].includes(rule.action)) errors.push(`rule ${index + 1}: action must be permit or deny`);
    if (!rule.command || !safeRegex(rule.command, true)) errors.push(`rule ${index + 1}: command is empty or not a valid pattern`);
    if (rule.arguments && !safeRegex(rule.arguments, false)) errors.push(`rule ${index + 1}: arguments is not a valid pattern`);
  }
  return errors;
}
