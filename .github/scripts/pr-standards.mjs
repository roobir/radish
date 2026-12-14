// pr-standards: the pull request check behind the "pr-standards" required status.
// Reads the pull request from the environment (PR_TITLE, PR_BODY, PR_HEAD, PR_BASE)
// and the repo profile from .repo-standards.json ({"profile": "home" | "enterprise"}),
// then fails with every problem listed: branch name, allowed source -> target,
// title, and that each required section of the PR template was really filled in.
// Node 24, no dependencies (house template from the home-githubrepo-standards skill).
//   node pr-standards.mjs            (exit 0 = compliant, 1 = problems listed)

import fs from 'node:fs';

const TYPES = 'feat|fix|hotfix|chore|docs|refactor|perf|test|ci|build|deps|revert';
// <type>/<optional ticket->short-kebab-description, e.g. feat/CRQ0001234-bgp-peer-groups
export const BRANCH = new RegExp(`^(${TYPES})/([A-Z][A-Z0-9]*-?[0-9]+-)?[a-z0-9]+(-[a-z0-9]+)*$`); // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
const BOTS = /^(renovate|dependabot)\//;
export const REQUIRED_SECTIONS = ['Why', 'What changed', 'How it was tested', 'Risk and rollback'];

// Which source branches may merge into which target, per profile.
export const FLOWS = {
  // Home: protected main, short-lived typed branches straight into it.
  // `release` is accepted while a repo still finishes the older release -> main flow.
  home: { main: (head) => BRANCH.test(head) || BOTS.test(head) || head === 'release' },
  // Enterprise: feature -> development -> release -> main; hotfixes go to main
  // (and release), then main is merged back down so no branch drifts.
  enterprise: {
    development: (head) => (BRANCH.test(head) && !head.startsWith('hotfix/')) || BOTS.test(head) || head === 'release',
    release: (head) => head === 'development' || head.startsWith('hotfix/') || head === 'main',
    main: (head) => head === 'release' || head.startsWith('hotfix/'),
  },
};

// Text of each "## Heading" section with HTML comments (template hints) removed.
export function sections(body) {
  const clean = String(body ?? '').replace(/<!--[\s\S]*?-->/g, '');
  const out = {};
  for (const part of clean.split(/^##\s+/m).slice(1)) {
    const [heading, ...rest] = part.split('\n');
    out[heading.trim().toLowerCase()] = rest.join('\n').trim();
  }
  return out;
}

export function checkPullRequest({ title = '', body = '', head = '', base = '' }, profile = 'home') {
  const problems = [];
  const flow = FLOWS[profile];
  if (!flow) return [`unknown profile '${profile}' in .repo-standards.json (home or enterprise)`];
  if (!flow[base]) problems.push(`pull requests may not target '${base}' (${profile} profile targets: ${Object.keys(flow).join(', ')})`);
  else if (!flow[base](head)) problems.push(`'${head}' may not merge into '${base}' in the ${profile} profile; see the branching model in CONTRIBUTING or the home-githubrepo-standards skill`);
  if ((base === 'main' && profile === 'home') || base === 'development') {
    if (!BRANCH.test(head) && !BOTS.test(head) && head !== 'release') problems.push(`branch '${head}' must look like <type>/<short-description> (types: ${TYPES.replaceAll('|', ', ')}), lower-case kebab case`);
  }
  const subject = title.trim();
  if (subject.length < 10 || subject.length > 72) problems.push(`title must be 10-72 characters (now ${subject.length})`);
  if (/^(wip|draft)\b|^\[?wip\]?/i.test(subject)) problems.push('title marks the pull request as work in progress: finish it or keep it as a draft');
  if (/\.$/.test(subject)) problems.push('title should not end with a full stop');
  const found = sections(body);
  for (const name of REQUIRED_SECTIONS) {
    const text = found[name.toLowerCase()];
    if (text === undefined) problems.push(`description is missing the "## ${name}" section (use the pull request template)`);
    else if (text.replace(/[-*\s[\]x]/gi, '').length < 10) problems.push(`"## ${name}" is empty: say it in a sentence or two`);
  }
  if (/^- \[ \]/m.test(found.checklist ?? '')) problems.push('the checklist has unticked items: tick them or explain under the item why it does not apply');
  return problems;
}

function profileOf(file = '.repo-standards.json') {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')).profile ?? 'home'; } catch { return 'home'; }
}

if (import.meta.main) {
  const pr = { title: process.env.PR_TITLE, body: process.env.PR_BODY, head: process.env.PR_HEAD, base: process.env.PR_BASE };
  const profile = profileOf();
  const problems = checkPullRequest(pr, profile);
  if (problems.length) {
    console.error(`Pull request does not meet the ${profile} repo standards:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
    process.exitCode = 1;
  } else {
    console.log(`Pull request meets the ${profile} repo standards (${pr.head} -> ${pr.base}).`);
  }
}
