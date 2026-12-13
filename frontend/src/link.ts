type LinkParts = Readonly<{token: string; key: string}>;

function tokenPart(value: string): boolean {
  return /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value);
}

export function parseFragment(raw: string): LinkParts | null {
  const parts = raw.slice(1).split('.');
  if (!raw.startsWith('#') || parts.length !== 2 || !tokenPart(parts[0]) || !tokenPart(parts[1])) return null;
  return {token: parts[0], key: parts[1]};
}

export function createLink(base: string, origin: string, token: string, key: string): string {
  const url = new URL(base);
  if (url.protocol !== 'https:' || url.origin !== origin || url.pathname !== '/s' ||
    url.username || url.password || url.search || url.hash || url.href !== origin + '/s' ||
    !tokenPart(token) || !tokenPart(key)) {
    throw new Error('Invalid link');
  }
  return url.href + '#' + token + '.' + key;
}
