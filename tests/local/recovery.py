"""Prove fail-closed promotion with stale WAL and an old, populated cache."""
import base64
import http.client
import json
import socket
import ssl
import subprocess
import sys
import time
from uuid import UUID

from auth import Browser, cookie_name, envelope, lifecycle, postgres, synthetic, temporary

core_port, valkey_port, phase = sys.argv[5:]
fixture = temporary / 'recovery.json'
consume = lifecycle + '/consume'
tls = ssl.create_default_context(cafile=temporary / 'ca.crt')
tls.load_cert_chain(temporary / 'gateway-client.crt', temporary / 'gateway-client.key')


def expect(response, status):
    if response[0] != status:
        raise AssertionError(f'expected HTTP {status}, got {response[0]}')
    return response[1]


def sql(statement):
    args = ['docker', 'exec', '-i', '--user', 'postgres', postgres, 'psql',
            '-X', '-U', 'postgres', '-d', 'sigilo', '-qAt', '-v', 'ON_ERROR_STOP=1']
    return subprocess.run(args, input=statement, text=True, capture_output=True,
                          timeout=5, check=True).stdout.strip()


def state(item):
    return sql(f"SELECT state FROM lifecycle.secret_metadata WHERE id='{UUID(item['id'])}';")


def target(item):
    return {'consumption_token': item['consumption_token']}


def cache(*arguments):
    def send(client, *parts):
        request = [f'*{len(parts)}\r\n'.encode()]
        for part in parts:
            encoded = part.encode()
            request.extend((f'${len(encoded)}\r\n'.encode(), encoded, b'\r\n'))
        client.sendall(b''.join(request))

    password = (temporary / 'valkey-password').read_text().strip()
    with socket.create_connection(('127.0.0.1', int(valkey_port)), timeout=3) as raw:
        with tls.wrap_socket(raw, server_hostname='127.0.0.1') as client:
            with client.makefile('rb') as reply:
                send(client, 'AUTH', 'smoke', password)
                if reply.readline() != b'+OK\r\n':
                    raise RuntimeError('fixture cache authentication failed')
                send(client, *arguments)
                return reply.readline().strip()


def private_consume(item):
    connection = http.client.HTTPSConnection('127.0.0.1', int(core_port), context=tls, timeout=7)
    try:
        connection.request('POST', '/internal/v1/secrets/consume', json.dumps(target(item)),
                           {'Content-Type': 'application/json'})
        response = connection.getresponse()
        data = response.read()
        assert envelope['ciphertext'].encode() not in data
        return response.status
    finally:
        connection.close()


def create(browser):
    return expect(browser.mutate('POST', lifecycle, dict(envelope, access_policy='public')), 201)


client = Browser()
if phase == 'prepare':
    assert client.sign_in() == '/#'
    items = {name: create(client) for name in ('consumed', 'revoked', 'active')}
    pat = expect(client.mutate('POST', '/api/v1/tokens',
                               {'scopes': ['secrets:read'], 'ttl_seconds': 300}), 201)['pat']
    expect(Browser().request('GET', lifecycle, headers={'Authorization': 'Bearer ' + pat}), 200)
    generation = UUID(sql('SELECT generation FROM control.system_state;'))
    fixture.write_text(json.dumps(dict(items=items, generation=str(generation),
                                       cookie=client.cookies[cookie_name], pat=pat)))
    sys.exit()

saved = json.loads(fixture.read_text())
consumed = saved['items']['consumed']
revoked = saved['items']['revoked']
keys = [f"secret:{UUID(saved['generation'])}:{UUID(item['id'])}" for item in saved['items'].values()]

if phase == 'terminal':
    client.cookies[cookie_name] = saved['cookie']
    assert expect(Browser().request('POST', consume, target(consumed)), 200) == envelope
    expect(client.mutate('DELETE', lifecycle + '/' + revoked['id']), 204)
    expect(Browser().request('POST', consume, target(consumed)), 404)
    expect(Browser().request('POST', consume, target(revoked)), 404)
    assert state(consumed) == 'consumed' and state(revoked) == 'revoked'
    # Model the stale payload left by a lagging store. This fixture stores it
    # only in existing volatile Valkey, then explicitly checks it is still there.
    for key in keys:
        assert cache('SET', key, json.dumps(envelope), 'PX', '90000') == b'+OK'
elif phase == 'fenced':
    expect(Browser().request('GET', '/s'), 200)
    active = saved['items']['active']
    expect(Browser().request('POST', consume, target(active)), 503)
    assert private_consume(active) == 503
    assert state(active) == 'active'
    assert cache('EXISTS', keys[2]) == b':1'
    print('G5-04: endpoints antigos ainda acessíveis por TLS. Retirada da lease retém a entrega no Gateway e no núcleo.')
elif phase == 'archive':
    def raw(value):
        return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))

    values = [item['consumption_token'] for item in saved['items'].values()]
    values += [saved['pat'], saved['cookie'], synthetic['key'], synthetic['ciphertext']]
    needles = [value.encode() for value in values]
    needles += [raw(value.removeprefix('sgp1_')) for value in values]
    overlap = max(map(len, needles)) - 1
    carry = b''
    scanned = 0
    while chunk := sys.stdin.buffer.read(1 << 20):
        scanned += len(chunk)
        block = carry + chunk
        if any(needle in block for needle in needles):
            raise AssertionError('synthetic sentinel reached a PostgreSQL backup artifact')
        carry = block[-overlap:]
    assert scanned > 0
    print(f'G5-04: {scanned} bytes de backup e WAL inspecionados sem correspondência das sentinelas sintéticas.')
elif phase == 'promoted':
    assert sql('SELECT pg_is_in_recovery();') == 'f'
    assert sql('SELECT generation FROM control.system_state;') == saved['generation']
    for item, key in zip(saved['items'].values(), keys):
        assert state(item) == 'active'
        assert cache('EXISTS', key) == b':1'
        assert private_consume(item) == 503
        assert cache('EXISTS', key) == b':1'
    print('G4: standby PostgreSQL real promovido com metadados atrasados e Valkey obsoleto. Lease antiga interditou a entrega.')
elif phase == 'reopened':
    assert sql('SELECT generation FROM control.system_state;') != saved['generation']
    client.cookies[cookie_name] = saved['cookie']
    expect(client.request('GET', '/api/v1/me'), 401)
    expect(Browser().request('GET', lifecycle, headers={'Authorization': 'Bearer ' + saved['pat']}), 401)
    for item, key in zip(saved['items'].values(), keys):
        expect(Browser().request('POST', consume, target(item)), 404)
        assert cache('EXISTS', key) == b':0'
    stop = time.monotonic() + 6
    while not all(state(item) == 'revoked' for item in saved['items'].values()):
        assert time.monotonic() < stop
        time.sleep(0.25)
    assert client.sign_in() == '/#'
    new = create(client)
    assert expect(Browser().request('POST', consume, target(new)), 200) == envelope
    expect(Browser().request('POST', consume, target(new)), 404)
    print('G4: corte de geração, descartes de cache e sessão e revogação materializada. Links e PAT antigos recusados, novo consumo único verificado.')
else:
    raise ValueError('unknown recovery phase')
