// Device types › Jenkins › Guide: the steps in the order that works, with the plugins' own
// labels (checked against oic-auth 4.737 and role-strategy resources, December 2026), the
// checks, the usual mistakes and the rollback. The paste block (JCasC, then the rollback after
// ROLLBACK_MARKER) is in jenkins.js; steps show its two halves with until / from.

export const ROLLBACK_MARKER = '# --- Rollback: back to Jenkins\' own user database ---';

export default {
  summary: 'Jenkins sign-in goes to Radish over OpenID Connect. Radish decides who may sign in and returns a role (jenkins-admin, jenkins-developer or jenkins-viewer); Jenkins turns it into permissions with Role-based Authorization Strategy.',
  prerequisites: [
    'Jenkins 2.539 or later (the OpenID Connect plugin\'s minimum), with Manage Jenkins › System › Jenkins URL set to the address people use.',
    'Two plugins, both from Manage Jenkins › Plugins › Available plugins: "OpenId Connect Authentication" (oic-auth), which adds the "Login with OpenID Connect" realm, and "Role-based Authorization Strategy" (role-strategy), which maps roles to permissions. "Configuration as Code" only if you use the YAML.',
    'Jenkins and the browsers reach the Radish issuer URL over HTTPS (discovery, JWKS, token endpoint).',
    'RADISH_OIDC_ISSUER set on Radish and the OIDC port (/oidc, /.well-known) published through your ingress.',
    'A Jenkins admin session kept open in a second window until a Radish sign-in has worked.',
  ],
  steps: [
    { title: 'Register Jenkins in Radish', text: 'Work Centers › Applications (OIDC) › New. Name: jenkins. Client ID: jenkins. Application type: Jenkins (not the default "Other OIDC application": the policy matches on the type). Redirect URI: <jenkins-url>/securityRealm/finishLogin. Post-logout redirect URI: <jenkins-url>/OicLogout. <jenkins-url> is exactly the Jenkins URL from Manage Jenkins › System, without a trailing slash. Keep "Require PKCE (S256)" on and leave the groups filter empty (Jenkins uses roles). Create, then copy the client secret Radish shows once.' },
    { title: 'Create the policy', text: 'Device types › Jenkins › Policy › Create policy set. It adds the groups jenkins-admins, jenkins-developers and jenkins-viewers, the three Jenkins results and a "Jenkins sign-in" set above Default. Do this on upgraded installs too: the lab sample with an OIDC policy is only created on a new database. Rename the groups to AD group names first if your users come from AD.' },
    { title: 'Put people in the groups', text: 'Identities › Internal users › the user › Identity groups: jenkins-admins (or -developers / -viewers); for AD users, the AD group. GUI administrators are separate accounts: Jenkins checks the internal or AD user. Check it: Operations › Policy simulator, Protocol OIDC, Application jenkins, the user name, no password. Expect "Signed in", rule Admins and "roles": ["jenkins-admin"].' },
    { title: 'Install the two plugins', text: 'Manage Jenkins › Plugins › Available plugins: install "OpenId Connect Authentication" and "Role-based Authorization Strategy", then restart (<jenkins-url>/safeRestart). Check Installed plugins: both enabled, no red error. "Login with OpenID Connect" only appears in the Security Realm list once the OpenID Connect plugin is installed and Jenkins has restarted.' },
    { title: 'Fill in the guide', text: 'Type the issuer, the Jenkins URL, the client ID and the secret in the boxes above; the blocks below fill themselves.' },
    { title: 'Sign-in: the security realm', text: 'Manage Jenkins › Security › Security Realm: "Login with OpenID Connect". Client id and Client secret as registered. Configuration mode: "Discovery via well-known endpoint", "Well-known configuration endpoint": <issuer>/.well-known/openid-configuration. Advanced: "User name field name" preferred_username, "Full name field name" name, "Email field name" email, "Groups field name" roles. Tick "Logout from OpenID Provider" and set "Post logout redirect URL" to <jenkins-url>/OicLogout. Under properties add "Enable Proof Key for Code Exchange (PKCE)" (Radish refuses the sign-in without it) and "Escape Hatch": Username escape-admin (a name no Radish user has), Secret a long random password kept in your vault, Group jenkins-admin.' },
    { title: 'Permissions: Role-Based Strategy', text: 'Same page, Authorization: "Role-Based Strategy", then Save. Manage Jenkins › Manage and Assign Roles › Manage Roles: global roles admin (Overall/Administer), developer (Overall/Read, Job/Read, Build, Cancel, Workspace, View/Read) and viewer (Overall/Read, Job/Read, View/Read). Assign Roles: under Global roles use "Add Group" (not Add User) for jenkins-admin, jenkins-developer and jenkins-viewer and tick the matching role. These are the role values Radish sends, not the Radish group names. Keep your current admin user ticked as admin until Radish sign-in works.' },
    { title: 'Or all of it as Configuration as Code', text: 'Instead of the two steps above: put the client secret in a Jenkins credential or environment variable rather than the file, set OIC_ESCAPE_HATCH_SECRET, merge this block into jenkins.yaml and reload the configuration.', code: 'oidc', until: ROLLBACK_MARKER },
    { title: 'Test', text: 'In a private window open Jenkins and sign in: you go to the Radish page and back. <jenkins-url>/whoAmI/ must list jenkins-admin under Authorities. Sign out of Jenkins, open it again: Radish asks for the password again. Then test the escape hatch at <jenkins-url>/login.' },
    { title: 'Roll back (shell on the Jenkins host)', text: 'If Radish is unreachable or you want the old sign-in back. Easiest is the escape hatch at <jenkins-url>/login and the GUI. Without it, edit config.xml as below: the realm goes back to Jenkins\' own user database (local accounts keep their passwords) and authorization to "Logged-in users can do anything". Then set up roles again in the GUI if you need them.', code: 'oidc', from: ROLLBACK_MARKER },
  ],
  verify: [
    'Live logs (protocol OIDC) shows authentication Pass with the Jenkins rule and the role it returned.',
    '<jenkins-url>/whoAmI/ lists the role (for example jenkins-admin) under Authorities.',
    'A user in none of the three groups sees "not open to you" on the Radish page and never reaches Jenkins.',
    'Signing out of Jenkins ends the Radish session too (Live logs: OIDC logout).',
  ],
  gotchas: [
    '"Could not extract credentials from request" in Jenkins means Radish sent an error back: the address bar shows error= and error_description=, and Live logs (OIDC) shows the reason. access_denied with rule Default means the user is in none of the Jenkins groups, or the application type is not Jenkins.',
    'No OIDC policy on an upgraded Radish: every Jenkins sign-in ends at the Default set. Create it under Device types › Jenkins › Policy.',
    'Groups field name is roles, not groups: roles is what the matched Radish rule returns for Jenkins; groups carries every directory group.',
    'Role-strategy entries must be groups (Add Group), named exactly like the roles (jenkins-admin, not jenkins-admins).',
    'Jenkins API tokens keep working for scripts; HTTP basic with a Radish password does not.',
    'A user disabled or moved out of the group in Radish loses Jenkins at the next token refresh (about 10 minutes), not at once.',
    'Do not tick "Disable token verification (JWKS)" or "Disable Nonce verification": Radish signs every token and echoes the nonce.',
  ],
};
