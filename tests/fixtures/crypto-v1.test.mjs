import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';

const fixture = JSON.parse(await readFile(new URL('crypto-v1.json', import.meta.url), 'utf8'));
const aad = Buffer.from(fixture.aad_hex, 'hex');

for (const vector of fixture.vectors) {
  test(vector.id, async () => {
    const key = await webcrypto.subtle.importKey('raw', Buffer.from(vector.key, 'base64url'), 'AES-GCM', false, ['encrypt', 'decrypt']);
    const plaintext = Buffer.from(vector.plaintext_hex, 'hex');
    const expected = Buffer.from(vector.ciphertext, 'base64url');
    const settings = {name: 'AES-GCM', iv: Buffer.from(vector.nonce, 'base64url'), additionalData: aad, tagLength: 128};

    assert.deepEqual(Buffer.from(await webcrypto.subtle.encrypt(settings, key, plaintext)), expected);
    assert.deepEqual(Buffer.from(await webcrypto.subtle.decrypt(settings, key, expected)), plaintext);

    const edited = Buffer.from(expected);
    edited[edited.length - 1] ^= 1;
    await assert.rejects(webcrypto.subtle.decrypt(settings, key, edited));
    await assert.rejects(webcrypto.subtle.decrypt({...settings, additionalData: Buffer.from('sigilo:v2')}, key, expected));
  });
}

test('browser implementation opens the Go-compatible fixtures', async () => {
  const {open} = await import('../../frontend/src/crypto/v1.ts');
  for (const vector of fixture.vectors) {
    const envelope = {crypto_version: 1, algorithm: 'AES-256-GCM', nonce: vector.nonce, ciphertext: vector.ciphertext};
    assert.equal(await open(envelope, vector.key), Buffer.from(vector.plaintext_hex, 'hex').toString('utf8'));
    const bytes = Buffer.from(vector.ciphertext, 'base64url');
    bytes[bytes.length - 1] ^= 1;
    await assert.rejects(open({...envelope, ciphertext: bytes.toString('base64url')}, vector.key));
    await assert.rejects(open(envelope, vector.key + '='));
    await assert.rejects(open({...envelope, crypto_version: 2}, vector.key));
  }
});

test('browser implementation preserves bytes and generates fresh key and IV', async () => {
  const {seal, open} = await import('../../frontend/src/crypto/v1.ts');
  const text = '\uFEFFação 🔐\r\n';
  const first = await seal(text);
  const second = await seal(text);
  assert.notEqual(first.key, second.key);
  assert.notEqual(first.envelope.nonce, second.envelope.nonce);
  assert.equal(await open(first.envelope, first.key), text);
  await assert.rejects(open(first.envelope, second.key));
  await assert.rejects(seal('\uD800'));
  await assert.rejects(seal('á'.repeat(8193)));
});
