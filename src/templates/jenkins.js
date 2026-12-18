// Jenkins with the "OpenID Connect Authentication" plugin (oic-auth, 4.x, checked against
// 4.737 and its source, December 2026) and "Role-based Authorization Strategy". Jenkins reads
// the roles claim as its groups (groupsFieldName), and role-strategy grants permissions to
// those groups, so who is admin in Jenkins is a Radish policy rule.
// Verified in the plugin source: PKCE is off unless the "pkce" property is set (then S256);
// an expired access token signs the user out unless the provider lists refresh_token in
// grant_types_supported and gave a refresh token (Radish does both); with logout from the
// provider on, Jenkins sends id_token_hint and post_logout_redirect_uri. The guide text and the
// rollback steps live in jenkins-guide.js.
import guide, { ROLLBACK_MARKER } from './jenkins-guide.js';

const profile = (name, role, description) => ({ name, roles: [role], description });

// The rollback block: the XML element and class names come from Jenkins core
// (HudsonPrivateSecurityRealm, FullControlOnceLoggedInAuthorizationStrategy) and the two plugins;
// the "disable security" fallback is the procedure on jenkins.io/doc/book/security/access-control/disable/.
const ROLLBACK = `${ROLLBACK_MARKER}
# 0. Easiest: sign in with the escape hatch at {{appUrl}}/login, then switch the realm back in the GUI.
# Below: from a shell on the Jenkins host. Docker shown (official image, JENKINS_HOME=/var/jenkins_home,
# container named jenkins); without Docker, edit $JENKINS_HOME/config.xml directly.
# 1. Back up config.xml and stop Jenkins
docker exec jenkins cp /var/jenkins_home/config.xml /var/jenkins_home/config.xml.before-rollback
docker stop jenkins
# 2. Edit config.xml (works while the container is stopped)
docker run --rm -it --volumes-from jenkins alpine vi /var/jenkins_home/config.xml
#    Replace everything from <securityRealm class="org.jenkinsci.plugins.oic.OicSecurityRealm" ...>
#    to its </securityRealm> with:
<securityRealm class="hudson.security.HudsonPrivateSecurityRealm">
  <disableSignup>true</disableSignup>
  <enableCaptcha>false</enableCaptcha>
</securityRealm>
#    and everything from <authorizationStrategy class="com.michelin.cio.hudson.plugins.rolestrategy.RoleBasedAuthorizationStrategy" ...>
#    to its </authorizationStrategy> with:
<authorizationStrategy class="hudson.security.FullControlOnceLoggedInAuthorizationStrategy">
  <denyAnonymousReadAccess>true</denyAnonymousReadAccess>
</authorizationStrategy>
# 3. Start Jenkins and sign in with a local account from before (they keep their passwords)
docker start jenkins
# No local account with a password? jenkins.io's way: stop, delete the <securityRealm> and
# <authorizationStrategy> blocks, set <useSecurity>false</useSecurity>, start, and at once set a realm
# and an admin again under Manage Jenkins > Security. Until then anyone who reaches Jenkins has full access.
# 4. Optional, once no realm uses it: switch the OIDC plugin off and restart
docker exec jenkins touch /var/jenkins_home/plugins/oic-auth.jpi.disabled
docker restart jenkins
# Configuration as Code: if jenkins.yaml sets securityRealm or authorizationStrategy, change it there
# instead; JCasC applies jenkins.yaml at every start and would put the OIDC realm back.`;

export default {
  key: 'jenkins',
  label: 'Jenkins',
  category: 'Applications (OIDC)',
  protocols: ['OIDC'],
  notes: 'Jenkins signs in through Radish (OpenID Connect plugin). The roles claim becomes Jenkins groups; Role-based Authorization Strategy maps them to permissions.',
  radiusProfiles: [],
  shellProfiles: [],
  commandSets: [],
  oidcProfiles: [
    profile('Jenkins admin', 'jenkins-admin', 'Overall/Administer through the role-strategy role "admin"'),
    profile('Jenkins developer', 'jenkins-developer', 'Read, build and cancel jobs through the role-strategy role "developer"'),
    profile('Jenkins viewer', 'jenkins-viewer', 'Read-only through the role-strategy role "viewer"'),
  ],
  snippet: () => ({
    oidc: `jenkins:
  securityRealm:
    oic:
      serverConfiguration:
        wellKnown:
          wellKnownOpenIDConfigurationUrl: "{{issuer}}/.well-known/openid-configuration"
          scopesOverride: "openid profile email groups"
      clientId: "{{clientId}}"
      clientSecret: "{{clientSecret}}"
      userNameField: "preferred_username"
      fullNameFieldName: "name"
      emailFieldName: "email"
      groupsFieldName: "roles"
      logoutFromOpenidProvider: true
      postLogoutRedirectUrl: "{{appUrl}}/OicLogout"
      properties:
        - "pkce"
        - escapeHatch:
            username: "escape-admin"
            secret: "\${OIC_ESCAPE_HATCH_SECRET}"
            group: "jenkins-admin"
  authorizationStrategy:
    roleBased:
      roles:
        global:
          - name: "admin"
            pattern: ".*"
            permissions:
              - "Overall/Administer"
            entries:
              - group: "jenkins-admin"
          - name: "developer"
            pattern: ".*"
            permissions:
              - "Overall/Read"
              - "Job/Read"
              - "Job/Build"
              - "Job/Cancel"
              - "Job/Workspace"
              - "View/Read"
            entries:
              - group: "jenkins-developer"
          - name: "viewer"
            pattern: ".*"
            permissions:
              - "Overall/Read"
              - "Job/Read"
              - "View/Read"
            entries:
              - group: "jenkins-viewer"
${ROLLBACK}`,
  }),
  guide,
};
