// FreeRADIUS virtual servers Radish generates:
//   default          PAP/MAB go straight to the Radish policy API; EAP is run by FreeRADIUS and
//                    the authorization result is fetched in post-auth.
//   inner-tunnel     PEAP/TTLS inner credentials from Radish; remembers the inner identity.
//   dynamic_clients  every RADIUS client is a Radish network device, looked up by source IP.

export function serversSection({ authPort, acctPort, clientLifetime = 60 }) {
  return `
client dynamic_ipv4 {
  ipaddr = 0.0.0.0/0
  dynamic_clients = dynamic_clients
  lifetime = ${clientLifetime}
}

server dynamic_clients {
  authorize {
    rest_client
    if (!&control:FreeRADIUS-Client-Secret) {
      fail
    }
    ok
  }
}

server default {
  listen {
    type = auth
    ipaddr = *
    port = ${authPort}
  }
  listen {
    type = acct
    ipaddr = *
    port = ${acctPort}
  }

  authorize {
    if (&EAP-Message) {
      eap {
        ok = return
      }
    }
    else {
      rest
    }
  }

  authenticate {
    Auth-Type eap {
      eap
    }
  }

  preacct {
    ok
  }

  accounting {
    rest
    ok
  }

  post-auth {
    if (&EAP-Message) {
      update control {
        &Radish-Stage := 'post-auth'
      }
      rest
    }
    Post-Auth-Type REJECT {
      if (&EAP-Message && !&control:Radish-Stage) {
        rest_reject
      }
      eap
    }
  }
}

server inner-tunnel {
  authorize {
    if (&EAP-Message) {
      eap {
        ok = return
      }
    }
    rest_inner
  }

  authenticate {
    Auth-Type eap {
      eap
    }
    Auth-Type MS-CHAP {
      mschap
    }
  }

  post-auth {
    update outer.session-state {
      &User-Name := &User-Name
    }
    Post-Auth-Type REJECT {
      update outer.session-state {
        &User-Name := &User-Name
      }
    }
  }
}
`;
}
