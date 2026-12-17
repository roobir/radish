// Plain-language warnings about AD / LDAP sources that send passwords in clear text. ldap://
// stays allowed (a lab AD often has no certificate yet), but it is never silent: the dashboard
// and the Test dialog both show this.

// source: an ldap_sources row. Returns '' when the source is fine.
export function plaintextWarning(source) {
  if (!/^ldap:\/\//i.test(String(source.url ?? ''))) return '';
  return `${source.name}: ldap:// sends ${source.bind_dn ? 'the service account password and ' : ''}every user password unencrypted; switch to ldaps://`;
}

export function ldapWarnings(db) {
  return db.all('SELECT name, url, bind_dn FROM ldap_sources WHERE enabled = 1 ORDER BY name')
    .map(plaintextWarning).filter(Boolean);
}
