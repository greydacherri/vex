// node hash-password.mjs "<password>"  ->  prints the config line for /etc/vex-ca-admin.json
import crypto from 'node:crypto';
const pw = process.argv[2];
if (!pw || pw.length < 16) { console.error('Use a password of at least 16 characters.'); process.exit(1); }
const salt = crypto.randomBytes(16);
const h = crypto.scryptSync(pw, salt, 32, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
console.log(JSON.stringify({ hash: `scrypt$${salt.toString('hex')}$${h.toString('hex')}` }));
