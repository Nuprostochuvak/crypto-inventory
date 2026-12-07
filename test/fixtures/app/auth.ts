// FAKE test fixture for crypto-inventory. Only defines functions; never runs at import time.
import type { KeyObject } from 'node:crypto';

export async function issueToken(sub: string, key: KeyObject) {
  const { SignJWT } = await import('jose');
  return new SignJWT({ sub }).setProtectedHeader({ alg: 'ES256' }).setExpirationTime('15m').sign(key);
}

export async function makeKeys() {
  const { generateKeyPairSync } = await import('node:crypto');
  const signing = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const legacy = generateKeyPairSync('rsa', {
    modulusLength: 1024,
  });
  return { signing, legacy };
}

export async function tlsOptions() {
  return { ecdhCurve: 'X25519:P-256', minVersion: 'TLSv1.2' };
}
