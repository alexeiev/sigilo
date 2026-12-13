"""Lifecycle integration against disposable, loopback-only stores and services."""
import base64
import concurrent.futures
from datetime import datetime
import hashlib
import http.client
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid

temporary, postgres, valkey, valkey_port, core_a, core_b, public = sys.argv[1:]
temporary = Path(temporary)
core_a, core_b, public = map(int, (core_a, core_b, public))
creator = '00000000-0000-4000-8000-000000000001'
recipient = '00000000-0000-4000-8000-000000000002'
other = '00000000-0000-4000-8000-000000000003'
generation = '00000000-0000-4000-8000-000000000004'
fixture = json.loads((Path(__file__).parent.parent / 'fixtures' / 'crypto-v1.json').read_text())['vectors'][0]
envelope = {
    'crypto_version': 1, 'algorithm': 'AES-256-GCM',
    'nonce': fixture['nonce'], 'ciphertext': fixture['ciphertext'],
}
internal = '/internal/v1/secrets'
external = '/api/v1/secrets/consume'
public_tls = ssl.create_default_context(cafile=temporary / 'ca.crt')
private_tls = ssl.create_default_context(cafile=temporary / 'ca.crt')
private_tls.load_cert_chain(temporary / 'gateway-client.crt', temporary / 'gateway-client.key')
sqlcommand = ['docker', 'exec', '-i', '--user', 'postgres', postgres, 'psql',
              '-X', '-U', 'postgres', '-d', 'sigilo', '-qAt', '-v', 'ON_ERROR_STOP=1']
password = (temporary / 'valkey-password').read_text().strip()
tokens = []


def sql(statement):
    result = subprocess.run(sqlcommand, input=statement, text=True, capture_output=True, timeout=6)
    if result.returncode:
        raise RuntimeError('disposable PostgreSQL assertion failed')
    return result.stdout.strip()


def state(created):
    return sql(f"SELECT state FROM lifecycle.secret_metadata WHERE id = '{created['id']}';")


def event_count(created, kind):
    return int(sql(f"SELECT count(*) FROM audit.events WHERE secret_id = '{created['id']}' AND kind = '{kind}';"))


def key(created):
    return f"secret:{generation}:{created['id']}"


def cache(*arguments):
    def send(client, *parts):
        request = [f'*{len(parts)}\r\n'.encode()]
        for part in parts:
            encoded = part.encode()
            request.extend((f'${len(encoded)}\r\n'.encode(), encoded, b'\r\n'))
        client.sendall(b''.join(request))

    with socket.create_connection(('127.0.0.1', int(valkey_port)), timeout=3) as raw:
        with private_tls.wrap_socket(raw, server_hostname='127.0.0.1') as tls:
            with tls.makefile('rb') as response:
                send(tls, 'AUTH', 'smoke', password)
                if response.readline() != b'+OK\r\n':
                    raise RuntimeError('test cache authentication failed')
                send(tls, *arguments)
                line = response.readline().rstrip(b'\r\n')
                if line.startswith(b'-'):
                    raise RuntimeError('test cache operation rejected')
                return line


def call(port, method, path, body=None, actor=None, headers=None):
    if port == public:
        ctx = public_tls
    else:
        ctx = private_tls
    request_headers = dict(headers or {})
    if actor is not None:
        request_headers['X-Sigilo-Principal'] = actor
    if isinstance(body, dict):
        body = json.dumps(body)
    if body is not None:
        request_headers.setdefault('Content-Type', 'application/json')
    conn = http.client.HTTPSConnection('127.0.0.1', port, context=ctx, timeout=8)
    try:
        conn.request(method, path, body, request_headers)
        response = conn.getresponse()
        data = response.read()
        return response.status, json.loads(data) if data and 'json' in (response.getheader('Content-Type') or '') else None
    finally:
        conn.close()


def create(access='public', **options):
    status, created = call(core_a, 'POST', internal, dict(envelope, access_policy=access, **options), actor=creator)
    if status != 201:
        raise RuntimeError(f'creation returned HTTP {status} instead of 201')
    token = created['consumption_token']
    tokens.append(token)
    assert len(token) == 43 and created['maximum_views'] == 1
    assert event_count(created, 'secret.created') == 1
    return created


def consume(created, port=public, actor=None, headers=None):
    route = external if port == public else internal + '/consume'
    return call(port, 'POST', route, {'consumption_token': created['consumption_token']}, actor=actor, headers=headers)


def assert_error(response, expected):
    status, body = response
    if status != expected:
        raise AssertionError(f'expected HTTP {expected}, received {status}')
    if body:
        assert set(body) == {'type', 'title', 'status', 'code', 'correlation_id'}


assert_error(call(core_a, 'POST', internal, dict(envelope, access_policy='public')), 403)
assert_error(call(public, 'POST', '/api/v1/secrets', dict(envelope, access_policy='public'), actor=creator), 503)
for ttl in (0, 299, 86401, 2**64, None):
    assert_error(call(core_a, 'POST', internal, dict(envelope, access_policy='public', ttl_seconds=ttl), actor=creator), 400)
malformed = json.dumps(dict(envelope, access_policy='public'))
assert_error(call(core_a, 'POST', internal, malformed.replace('"nonce":', '"nonce":"duplicate","nonce":'), actor=creator), 400)
assert_error(call(core_a, 'POST', internal, dict(envelope, access_policy='public', ciphertext='A' * 21868), actor=creator), 413)
assert_error(call(core_a, 'POST', internal, malformed, actor=creator, headers={'Content-Type': 'text/plain'}), 415)

authenticated = create('authenticated')
assert_error(consume(authenticated, actor=recipient), 404)
assert_error(consume(authenticated, core_b, actor=other), 404)
assert state(authenticated) == 'active'
status, body = consume(authenticated, core_b, actor=recipient)
assert status == 200 and body['envelope'] == envelope

shared = create(ttl_seconds=300)
assert shared['ttl_seconds'] == 300
deadline = int(datetime.fromisoformat(shared['expires_at']).timestamp() * 1000)
assert int(cache('PEXPIRETIME', key(shared))[1:]) <= deadline
assert deadline - int(cache('PEXPIRETIME', key(shared))[1:]) <= 251
assert call(public, 'GET', '/s')[0] == 200
assert call(public, 'HEAD', '/s')[0] == 200
assert call(public, 'GET', external)[0] == 405
assert call(public, 'HEAD', external)[0] == 405
assert_error(consume(shared, headers={'Origin': 'https://other.example.com'}), 403)
assert_error(consume(shared, headers={'Cookie': 'synthetic-cookie=untrusted'}), 403)
assert_error(consume({'consumption_token': shared['id']}), 400)
assert_error(consume({'consumption_token': shared['consumption_token'] + '='}), 400)
assert state(shared) == 'active'

barrier = threading.Barrier(100)


def competing(index):
    barrier.wait(8)
    return consume(shared, (public, core_a, core_b)[index % 3])


with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
    results = list(executor.map(competing, range(100)))
assert sorted(status for status, _ in results) == [200] + [404] * 99
delivered = next(body for status, body in results if status == 200)
assert delivered.get('envelope', delivered) == envelope
assert state(shared) == 'consumed' and event_count(shared, 'secret.consume_authorized') == 1
assert cache('EXISTS', key(shared)) == b':0'
print('Concorrência: 1 entrega, 99 recusas, 1 evento durável em dois processos Secret Service.')

revoked = create()
assert revoked['ttl_seconds'] == 3600
assert_error(call(core_b, 'DELETE', internal + '/' + revoked['id'], actor=other), 404)
assert call(core_b, 'DELETE', internal + '/' + revoked['id'], actor=creator)[0] == 204
assert call(core_a, 'DELETE', internal + '/' + revoked['id'], actor=creator)[0] == 204
assert_error(consume(revoked), 404)
assert state(revoked) == 'revoked' and event_count(revoked, 'secret.revoked') == 1
assert cache('EXISTS', key(revoked)) == b':0'

racing = create()
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
    revealed = executor.submit(consume, racing, core_a)
    revoke = executor.submit(call, core_b, 'DELETE', internal + '/' + racing['id'], None, creator)
    response = revealed.result()
    assert revoke.result()[0] == 204
assert state(racing) == {200: 'consumed', 404: 'revoked'}[response[0]]
assert_error(consume(racing), 404)

audit = create()
sql('REVOKE INSERT ON audit.events FROM sigilo_lifecycle;')
try:
    assert_error(consume(audit), 503)
    assert state(audit) == 'active' and event_count(audit, 'secret.consume_authorized') == 0
    assert cache('EXISTS', key(audit)) == b':1'
finally:
    sql('GRANT INSERT ON audit.events TO sigilo_lifecycle;')
assert consume(audit)[0] == 200

missing = create()
assert cache('DEL', key(missing)) == b':1'
assert_error(consume(missing), 404)
assert state(missing) == 'consumed' and event_count(missing, 'secret.consume_authorized') == 1
assert cache('SET', key(missing), json.dumps(envelope), 'PX', '60000') == b'+OK'
assert_error(consume(missing), 404)
assert cache('EXISTS', key(missing)) == b':1'

cache_fault = create()
assert cache('ACL', 'SETUSER', 'lifecycle', '-getdel') == b'+OK'
try:
    assert_error(consume(cache_fault, core_b), 503)
    assert state(cache_fault) == 'consumed' and event_count(cache_fault, 'secret.consume_authorized') == 1
finally:
    assert cache('ACL', 'SETUSER', 'lifecycle', '+getdel') == b'+OK'
assert_error(consume(cache_fault), 404)
assert cache('EXISTS', key(cache_fault)) == b':1'

created_events = sql("SELECT count(*) FROM audit.events WHERE kind = 'secret.created';")
assert cache('ACL', 'SETUSER', 'lifecycle', '-set') == b'+OK'
try:
    assert_error(call(core_a, 'POST', internal, dict(envelope, access_policy='public'), actor=creator), 503)
finally:
    assert cache('ACL', 'SETUSER', 'lifecycle', '+set') == b'+OK'
assert sql("SELECT count(*) FROM audit.events WHERE kind = 'secret.created';") == created_events
assert sql("SELECT count(*) FROM lifecycle.secret_metadata WHERE state = 'pending';") == '1'
print('Falhas: audit rejeitado preserva ACTIVE. Falhas e ausência no cache depois do commit deixam CONSUMED.')

old_public = create()
sql("""BEGIN;
SELECT generation FROM control.system_state FOR UPDATE;
INSERT INTO control.policy_versions VALUES (2, 300, 3600, 86400, false, 16384, false, 2, true, 90);
UPDATE control.policy_current SET version=2;
INSERT INTO control.policy_versions VALUES (3, 300, 3600, 86400, false, 16384, true, 2, true, 90);
UPDATE control.policy_current SET version=3;
COMMIT;""")
assert_error(consume(old_public), 404)
assert state(old_public) == 'revoked'
assert cache('EXISTS', key(old_public)) == b':0'
assert_error(call(core_a, 'POST', internal, dict(envelope, access_policy='public', ttl_seconds=3600), actor=creator), 400)

seed_token = base64.urlsafe_b64encode(bytes(range(96, 128))).decode().rstrip('=')
tokens.append(seed_token)
seed_id = str(uuid.uuid4())
digest = hashlib.sha256(bytes(range(96, 128))).hexdigest()
sql(f"""INSERT INTO lifecycle.secret_metadata
(id, creator_id, generation, token_digest, crypto_version, access_policy, public_epoch, policy_version, created_at, expires_at)
VALUES ('{seed_id}', '{creator}', '{generation}', decode('{digest}', 'hex'), 1, 'public', 2, 3,
        statement_timestamp(), statement_timestamp() + interval '1 second');
UPDATE lifecycle.secret_metadata SET state='active', activated_at=clock_timestamp() WHERE id='{seed_id}';""")
assert cache('SET', key({'id': seed_id}), json.dumps(envelope), 'PX', '60000') == b'+OK'
with subprocess.Popen(sqlcommand, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.DEVNULL, text=True) as locking:
    locking.stdin.write(f"BEGIN; SELECT 'locked' FROM lifecycle.secret_metadata WHERE id='{seed_id}' FOR UPDATE;\n"
                        "SELECT pg_sleep(1.25); COMMIT;\n")
    locking.stdin.close()
    assert locking.stdout.readline().strip() == 'locked'
    response = consume({'consumption_token': seed_token}, core_b)
    assert locking.wait(timeout=6) == 0
assert_error(response, 404)
assert_error(consume({'consumption_token': seed_token}, core_a), 404)
assert state({'id': seed_id}) == 'expired'
assert event_count({'id': seed_id}, 'secret.expired') == 1

# Seed an abandoned reservation to exercise the asynchronous bounded job independently.
old_pending = str(uuid.uuid4())
sql(f"""INSERT INTO lifecycle.secret_metadata
(id, creator_id, generation, token_digest, crypto_version, access_policy, public_epoch, policy_version, created_at, expires_at)
VALUES ('{old_pending}', '{creator}', '{generation}', decode(repeat('00',32), 'hex'), 1, 'public', 2, 3,
        statement_timestamp() - interval '30 seconds', statement_timestamp() + interval '5 minutes');""")
for attempt in range(20):
    if state({'id': old_pending}) == 'revoked':
        break
    time.sleep(0.15)
assert state({'id': old_pending}) == 'revoked'
assert event_count({'id': old_pending}, 'secret.revoked') == 1

fenced = create()
lease_file = temporary / 'core.lease'
held = temporary / 'fence-revoked'
lease_file.rename(held)
assert_error(consume(fenced, core_a), 503)
assert_error(consume(fenced), 503)
held.rename(lease_file)
assert_error(consume(fenced, core_a), 503)
assert_error(consume(fenced), 503)
assert state(fenced) == 'active'

blocked = subprocess.run(sqlcommand, input=f"UPDATE lifecycle.secret_metadata SET state='active' WHERE id='{shared['id']}';",
                         text=True, capture_output=True, timeout=5)
assert blocked.returncode != 0 and state(shared) == 'consumed'
dump = subprocess.check_output(['docker', 'exec', '--user', 'postgres', postgres, 'pg_dump', '-U', 'postgres', '-d', 'sigilo'])
logs = subprocess.check_output(['docker', 'logs', postgres], stderr=subprocess.STDOUT)
logs += subprocess.check_output(['docker', 'logs', valkey], stderr=subprocess.STDOUT)
for service_log in temporary.glob('core-*.log'):
    logs += service_log.read_bytes()
for sensitive in (fixture['ciphertext'], fixture['key'], *tokens):
    assert sensitive.encode() not in dump
    assert sensitive.encode() not in logs
assert bytes.fromhex(fixture['plaintext_hex']) not in dump
print('Revogação, corte de época, expiração após lock, reconciliação, fence e ausência de sentinelas em dump/logs verificados.')
