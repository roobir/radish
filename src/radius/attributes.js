// Converts between rlm_rest JSON and plain objects.
// FreeRADIUS posts request attributes as {"User-Name": {"type": "string", "value": ["bob"]}};
// Radish answers with {"reply:Attr": {"op": "+=", "value": [..]}, "control:Auth-Type": "Accept"}.

export function flattenRequest(body) {
  const out = {};
  for (const [name, entry] of Object.entries(body ?? {})) {
    const values = Array.isArray(entry?.value) ? entry.value : [entry?.value ?? entry];
    out[name] = values.length === 1 ? values[0] : values;
  }
  return out;
}

// profile.attributes: [{name, value}] (repeatable names allowed, e.g. two Cisco-AVPair lines).
export function replyFromProfile(profile) {
  const grouped = new Map();
  for (const attr of profile?.attributes ?? []) {
    if (!attr?.name) continue;
    if (!grouped.has(attr.name)) grouped.set(attr.name, []);
    grouped.get(attr.name).push(String(attr.value));
  }
  const reply = {};
  for (const [name, values] of grouped) reply[`reply:${name}`] = { op: '+=', value: values };
  return reply;
}

// RADIUS request attribute -> what the policy engine sees as request.service / request.method.
export function classify(attributes) {
  const has = (name) => attributes[name] !== undefined;
  const serviceType = String(attributes['Service-Type'] ?? '');
  const portType = String(attributes['NAS-Port-Type'] ?? '');
  if (has('EAP-Message')) return { service: 'network-access', method: 'eap' };
  if (serviceType === 'Call-Check' || isMab(attributes)) return { service: 'network-access', method: 'mab' };
  if (has('CHAP-Password')) return { service: 'device-admin', method: 'chap' };
  const framed = serviceType === 'Framed-User' || has('Framed-Protocol');
  const accessPort = ['Ethernet', 'Wireless-802.11'].includes(portType);
  return { service: framed || accessPort ? 'network-access' : 'device-admin', method: 'pap' };
}

const macHex = (value) => String(value ?? '').toLowerCase().replace(/[^0-9a-f]/g, '');

export function isMab(attributes) {
  const user = macHex(attributes['User-Name']);
  return user.length === 12 && user === macHex(attributes['Calling-Station-Id']);
}

export const EAP_TYPES = { 13: 'eap-tls', 21: 'eap-ttls', 25: 'eap-peap', 26: 'eap-mschapv2', 4: 'eap-md5' };
