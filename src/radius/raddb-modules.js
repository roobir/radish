// FreeRADIUS module configuration Radish generates: rlm_rest instances pointing at the loopback
// policy API, EAP (PEAP / TTLS / TLS with the built-in or uploaded certificate), MSCHAP and the
// rlm_always return-code modules that unlang keywords like `ok` and `reject` rely on.

const restSection = (name, path, method = 'post') => `
    ${name} {
      uri = "\${..connect_uri}/${path}"
      method = '${method}'
      body = '${method === 'post' ? 'json' : 'none'}'
      tls = \${..tls}
    }`;

function restModule(instance, baseUri, sections) {
  return `
  rest ${instance} {
    tls {
    }
    connect_uri = "${baseUri}"
    connect_timeout = 2.0
    ${sections.join('\n')}
    pool {
      start = 0
      min = 0
      max = 32
      spare = 4
      uses = 0
      retry_delay = 1
      lifetime = 0
      idle_timeout = 60
    }
  }`;
}

export function modulesSection({ restBase, certs }) {
  const client = '%{client:shortname}';
  const src = '%{Packet-Src-IP-Address}';
  return `
modules {${restModule('rest', restBase, [
    restSection('authorize', `authorize?client=${client}&src=${src}`),
    restSection('post-auth', `post-auth?client=${client}&src=${src}&eap=%{EAP-Type}&inner=%{session-state:User-Name}`),
    restSection('accounting', `accounting?client=${client}&src=${src}`),
  ])}${restModule('rest_reject', restBase, [restSection('post-auth', `reject?client=${client}&src=${src}&inner=%{session-state:User-Name}`)])}${restModule('rest_inner', restBase, [restSection('authorize', `inner?client=${client}`)])}${restModule('rest_client', restBase, [restSection('authorize', `client?ip=${src}`, 'get')])}

  eap {
    default_eap_type = peap
    timer_expire = 60
    ignore_unknown_eap_types = no
    cisco_accounting_username_bug = no
    max_sessions = \${max_requests}
    tls-config tls-common {
      private_key_file = "${certs.key}"
      certificate_file = "${certs.cert}"
      ca_file = "${certs.ca}"
      cipher_list = "HIGH:!aNULL:!MD5:!RC4:!3DES"
      cipher_server_preference = yes
      tls_min_version = "1.2"
      tls_max_version = "1.2"
      ecdh_curve = ""
      cache {
        enable = no
      }
      verify {
      }
      ocsp {
        enable = no
      }
    }
    tls {
      tls = tls-common
    }
    ttls {
      tls = tls-common
      default_eap_type = mschapv2
      copy_request_to_tunnel = no
      use_tunneled_reply = no
      virtual_server = "inner-tunnel"
    }
    peap {
      tls = tls-common
      default_eap_type = mschapv2
      copy_request_to_tunnel = no
      use_tunneled_reply = no
      virtual_server = "inner-tunnel"
    }
    mschapv2 {
    }
  }

  mschap {
    use_mppe = yes
    require_encryption = yes
    require_strong = yes
  }
${['ok', 'reject', 'fail', 'noop', 'handled', 'updated', 'notfound', 'userlock', 'invalid'].map((code) => `
  always ${code} {
    rcode = ${code}
  }`).join('')}
}
`;
}
