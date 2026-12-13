"""Short local sizing sample at five paired requests per second."""
from base64 import urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from math import ceil
from os import urandom
import time

from auth import Browser, lifecycle, origin


def b64(value):
    return urlsafe_b64encode(value).decode().rstrip('=')


def percentiles(values):
    ordered = sorted(values)
    return ' '.join(f'p{p}={ordered[ceil(len(ordered) * p / 100) - 1] * 1000:.1f}ms'
                    for p in (50, 95, 99))


creator = Browser()
assert creator.sign_in() == '/#'
headers = {'Origin': origin, 'X-CSRF-Token': creator.csrf()}


def sample():
    client = Browser()
    client.cookies.update(creator.cookies)
    # Opaque 4 KiB test fixture sized like a valid ciphertext and tag.
    envelope = dict(crypto_version=1, algorithm='AES-256-GCM', nonce=b64(urandom(12)),
                    ciphertext=b64(urandom(4096 + 16)))
    start = time.monotonic()
    status, item, _ = client.request('POST', lifecycle, dict(envelope, access_policy='public', ttl_seconds=3600), headers)
    created = time.monotonic()
    assert status == 201
    status, received, _ = Browser().request('POST', lifecycle + '/consume',
                                            {'consumption_token': item['consumption_token']})
    assert status == 200 and received == envelope
    return created - start, time.monotonic() - created


sample()
count = 100
with ThreadPoolExecutor(max_workers=8) as pool:
    start = time.monotonic()
    futures = []
    for index in range(count):
        time.sleep(max(0, start + index / 5 - time.monotonic()))
        futures.append(pool.submit(sample))
    create, consume = zip(*(result.result() for result in futures))
    elapsed = time.monotonic() - start
print(f'G4 carga local: {count} criações e {count} consumos em {elapsed:.1f}s, {count / elapsed:.2f} pares/s.')
print('Criação: ' + percentiles(create))
print('Consumo: ' + percentiles(consume))
