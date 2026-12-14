// MD4 (RFC 1320), needed only for the NT password hash that PEAP-MSCHAPv2 checks against.
// OpenSSL 3 in Node 24 disables MD4, so this small pure-JS version stands in. Never use it
// for anything else: MD4 is broken as a general hash.

const rotl = (x, n) => (x << n) | (x >>> (32 - n));
const F = (x, y, z) => (x & y) | (~x & z);
const G = (x, y, z) => (x & y) | (x & z) | (y & z);
const H = (x, y, z) => x ^ y ^ z;

const ROUND1 = [[0, 3], [1, 7], [2, 11], [3, 19]];
const ROUND2 = [[0, 3], [4, 5], [8, 9], [12, 13]];
const ROUND3 = [[0, 3], [8, 9], [4, 11], [12, 15]];
const ORDER3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];

export function md4(input) {
  const message = Buffer.from(input);
  const bitLength = message.length * 8;
  const padded = Buffer.alloc(((message.length + 8) >> 6) * 64 + 64);
  message.copy(padded);
  padded[message.length] = 0x80;
  padded.writeUInt32LE(bitLength >>> 0, padded.length - 8);
  padded.writeUInt32LE(Math.floor(bitLength / 2 ** 32), padded.length - 4);

  let [a, b, c, d] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  for (let offset = 0; offset < padded.length; offset += 64) {
    const X = Array.from({ length: 16 }, (_, i) => padded.readUInt32LE(offset + i * 4));
    const state = [a, b, c, d];
    const step = (fn, k, s, constant) => {
      const [w, x, y, z] = state;
      state[0] = rotl((w + fn(x, y, z) + X[k] + constant) | 0, s);
      state.unshift(state.pop()); // rotate roles: (a,b,c,d) -> (d,a,b,c)
    };
    for (let i = 0; i < 16; i++) step(F, i, ROUND1[i % 4][1], 0);
    for (let i = 0; i < 16; i++) step(G, (i % 4) * 4 + (i >> 2), ROUND2[i % 4][1], 0x5a827999);
    for (let i = 0; i < 16; i++) step(H, ORDER3[i], ROUND3[i % 4][1], 0x6ed9eba1);
    a = (a + state[0]) | 0; b = (b + state[1]) | 0; c = (c + state[2]) | 0; d = (d + state[3]) | 0;
  }
  const out = Buffer.alloc(16);
  [a, b, c, d].forEach((word, i) => out.writeInt32LE(word, i * 4));
  return out;
}

export const ntHash = (password) => md4(Buffer.from(String(password), 'utf16le')).toString('hex');
