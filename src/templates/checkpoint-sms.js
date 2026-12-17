// Check Point Security Management Server (SmartConsole administrators). The SMS sends RADIUS
// from its own IP; SmartConsole assigns the permission profile on the administrator object, so
// Radish only needs to accept or reject (the Gaia OS of the SMS is covered by checkpoint.js).

export default {
  key: 'checkpoint-sms',
  label: 'Check Point Management (SmartConsole)',
  category: 'Firewall manager',
  protocols: ['RADIUS'],
  notes: 'The permission profile is set on the administrator object in SmartConsole; Radish decides who may log in.',
  radiusProfiles: [{ name: 'SmartConsole admin (accept)', attributes: [], description: 'Accept: SmartConsole applies the permission profile' }],
  shellProfiles: [],
  commandSets: [],
  snippet: ({ server, authPort, secret }) => ({
    radius: `SmartConsole (R81.20 / R82), objects and settings to create:
1. New Host: name radish, IPv4 ${server}
2. New RADIUS Server: name RADISH-RADIUS, host radish, service NEW-RADIUS (UDP ${authPort}),
   shared secret ${secret}, version RADIUS Ver. 2.0, protocol PAP, priority 1
3. Manage & Settings › Permissions & Administrators › Administrators › New:
   name = the Radish/AD user name, Authentication Method = RADIUS, server RADISH-RADIUS,
   Permission Profile = Read Write All / Read Only All / your custom profile
4. Publish, then log in to SmartConsole as that user.`,
    tacacs: '',
  }),
  guide: {
    summary: 'SmartConsole administrators authenticate with their Radish or AD password; SmartConsole still decides what they may do through the administrator object\'s permission profile.',
    prerequisites: ['R81.20 or R82 Security Management Server, SmartConsole with administrator rights.', 'Radish reachable from the SMS (UDP 1812).'],
    steps: [
      { title: 'Add the SMS in Radish', text: 'Network devices → New, device type Check Point Management (SmartConsole), address = the SMS IP (the source of its RADIUS requests).' },
      { title: 'Allow the administrators', text: 'Add a policy set for device.vendor = checkpoint-sms with a rule per group returning "SmartConsole admin (accept)"; everyone else hits Default and is denied.' },
      { title: 'Create the RADIUS server and administrators in SmartConsole', text: 'Follow the steps below, publish, then log in.', code: 'radius' },
    ],
    verify: ['SmartConsole login succeeds and Live logs shows Pass for device checkpoint-sms.', 'Logs & Monitor › Audit shows the administrator login.'],
    gotchas: [
      'Each administrator object still exists in SmartConsole; only the password check moves to Radish.',
      'Some versions offer a generic* administrator that accepts any RADIUS user with one permission profile. Check your version\'s admin guide before relying on it.',
      'Keep one administrator with local (Check Point Password) authentication for emergencies.',
    ],
  },
};
