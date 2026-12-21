// The device-type library: per platform, ready-made RADIUS authorization profiles, TACACS+ shell
// profiles, command sets, a step-by-step guide and the device-side configuration. Admins can
// replace a platform's configuration text in the GUI; it is stored with {{placeholders}} and
// filled per device (server address, ports, the device's own secret when revealed).
import f5 from './f5.js';
import paloalto from './paloalto.js';
import panorama from './panorama.js';
import checkpoint from './checkpoint.js';
import checkpointSms from './checkpoint-sms.js';
import ciscoIos from './cisco-ios.js';
import { ciscoNxos, ciscoAsa } from './cisco-other.js';
import fortinet from './fortinet.js';
import opnsense from './opnsense.js';
import proxmox from './proxmox.js';
import labber from './labber.js';
import { linuxDebian, linuxRhel } from './linux.js';
import { juniper, arista, generic } from './others.js';
import networkAccess from './network-access.js';
import jenkins from './jenkins.js';
import forgejo from './forgejo.js';
import swimlane from './swimlane.js';
import genericOidc from './generic-oidc.js';

export const VENDORS = [f5, paloalto, panorama, checkpoint, checkpointSms, fortinet, opnsense, ciscoIos, ciscoNxos, ciscoAsa, juniper, arista, proxmox, labber, linuxRhel, linuxDebian, generic];
// Web applications that sign in with OpenID Connect: OIDC clients, not network devices.
export const APPS = [jenkins, forgejo, swimlane, genericOidc];
export const LIBRARY = [...VENDORS, networkAccess, ...APPS];
export const NETWORK_ACCESS = networkAccess;

export const vendorKeys = () => VENDORS.map((vendor) => vendor.key);
export const appKeys = () => APPS.map((entry) => entry.key);
export const findTemplate = (key) => LIBRARY.find((entry) => entry.key === key) ?? null;

export const PLACEHOLDERS = { server: '{{server}}', authPort: '{{authPort}}', acctPort: '{{acctPort}}', tacacsPort: '{{tacacsPort}}', secret: '{{secret}}', tacacsKey: '{{tacacsKey}}' };
// The configuration parts a device type can have; applications use only oidc ({{issuer}},
// {{clientId}}, {{clientSecret}}, {{appUrl}} are filled in the browser by the guide form).
export const CONFIG_PARTS = ['radius', 'tacacs', 'oidc'];

// The built-in configuration with placeholders instead of values: what the GUI editor starts from.
export function snippetTemplate(vendorKey) {
  const vendor = findTemplate(vendorKey) ?? findTemplate('generic');
  const built = vendor.snippet(PLACEHOLDERS);
  return Object.fromEntries(CONFIG_PARTS.map((part) => [part, built[part] ?? '']));
}

const fill = (text, settings) => String(text ?? '').replace(/\{\{(server|authPort|acctPort|tacacsPort|secret|tacacsKey)\}\}/g, (_, key) => String(settings[key] ?? ''));

// overrides: { [vendorKey]: { radius?, tacacs? } } saved by admins; empty text = built-in.
export function snippetFor(vendorKey, settings, overrides = {}) {
  const vendor = findTemplate(vendorKey) ?? findTemplate('generic');
  const built = vendor.snippet(settings);
  const custom = overrides[vendor.key] ?? {};
  return {
    vendor: vendor.key, label: vendor.label, notes: vendor.notes, customized: CONFIG_PARTS.some((part) => Boolean(custom[part])),
    radius: custom.radius ? fill(custom.radius, settings) : built.radius ?? '',
    tacacs: custom.tacacs ? fill(custom.tacacs, settings) : built.tacacs ?? '',
  };
}

// Summary for the GUI (no functions).
export function describeLibrary() {
  return LIBRARY.map(({ key, label, category, protocols, notes, radiusProfiles, shellProfiles, commandSets, oidcProfiles, guide }) => ({
    key, label, category: category ?? 'Other', protocols: protocols ?? [], notes, radiusProfiles, shellProfiles, commandSets, oidcProfiles: oidcProfiles ?? [], guide: guide ?? null,
    isApp: APPS.some((entry) => entry.key === key),
  }));
}
