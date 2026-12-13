const maxBytes = 16_384;
const tagBytes = 16;
const aad = new TextEncoder().encode('sigilo:v1');
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});

export type Envelope = Readonly<{
  crypto_version: 1;
  algorithm: 'AES-256-GCM';
  nonce: string;
  ciphertext: string;
}>;

function encode(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function decode(value: string, min: number, max: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length > Math.ceil(max * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('Invalid base64url');
  }
  const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), character => character.charCodeAt(0));
  if (bytes.length < min || bytes.length > max || encode(bytes) !== value) {
    throw new Error('Invalid base64url');
  }
  return bytes;
}

async function importKey(raw: Uint8Array<ArrayBuffer>, usage: KeyUsage): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [usage]);
}

function parameters(iv: Uint8Array<ArrayBuffer>): AesGcmParams {
  return {name: 'AES-GCM', iv, additionalData: aad, tagLength: tagBytes * 8};
}

export async function seal(text: string): Promise<{envelope: Envelope; key: string}> {
  if (!text.isWellFormed() || text.length === 0 || text.length > maxBytes) {
    throw new Error('Invalid plaintext');
  }
  const plaintext = encoder.encode(text);
  if (plaintext.length > maxBytes) {
    throw new Error('Invalid plaintext size');
  }
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  try {
    const key = await importKey(raw, 'encrypt');
    const encrypted = new Uint8Array(await crypto.subtle.encrypt(parameters(nonce), key, plaintext));
    return {
      envelope: {crypto_version: 1, algorithm: 'AES-256-GCM', nonce: encode(nonce), ciphertext: encode(encrypted)},
      key: encode(raw),
    };
  } finally {
    plaintext.fill(0);
    raw.fill(0);
  }
}

export async function open(envelope: Envelope, encodedKey: string): Promise<string> {
  if (envelope.crypto_version !== 1 || envelope.algorithm !== 'AES-256-GCM') {
    throw new Error('Unsupported envelope');
  }
  const nonce = decode(envelope.nonce, 12, 12);
  const encrypted = decode(envelope.ciphertext, tagBytes + 1, maxBytes + tagBytes);
  const raw = decode(encodedKey, 32, 32);
  try {
    const key = await importKey(raw, 'decrypt');
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(parameters(nonce), key, encrypted));
    try {
      return decoder.decode(plaintext);
    } finally {
      plaintext.fill(0);
    }
  } finally {
    raw.fill(0);
  }
}
