"""Exercise the hardened controls through disposable HTTPS and database fixtures."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import subprocess
import sys
import time
from uuid import UUID

from auth import Browser, context, envelope, lifecycle, postgres

gateway, replica, sessions = sys.argv[5:8]
gateway, replica = int(gateway), int(replica)
retained_operation = '00000000-0000-4000-8000-000000000103'


def sql(statement):
    args = ['docker', 'exec', '--user', 'postgres', postgres, 'psql',
            '-X', '-U', 'postgres', '-d', 'sigilo', '-qAt', '-v', 'ON_ERROR_STOP=1', '-c', statement]
    return subprocess.check_output(args, timeout=6, text=True).strip()


deadline = time.monotonic() + 8
while sql('SELECT count(*) FROM audit.retention_runs WHERE lifecycle_events=1 AND auth_events=1 '
          'AND management_events=1 AND retention_runs=1') != '1':
    assert time.monotonic() < deadline, 'gateway did not complete audit retention'
    time.sleep(0.1)
assert sql("SELECT count(*) FROM audit.events WHERE operation_id='00000000-0000-4000-8000-000000000101'") == '0'
assert sql(f"SELECT count(*) FROM audit.events WHERE operation_id='{retained_operation}'") == '1'
assert sql("SELECT count(*) FROM audit.auth_events WHERE event_id='00000000-0000-4000-8000-000000000105'") == '0'
assert sql("SELECT count(*) FROM audit.management_events WHERE event_id='00000000-0000-4000-8000-000000000106'") == '0'
assert sql("SELECT count(*) FROM audit.retention_runs WHERE run_id='00000000-0000-4000-8000-000000000107'") == '0'
assert sql("SELECT has_table_privilege('sigilo_gateway','audit.events','DELETE')") == 'f'
assert sql("SELECT has_function_privilege('sigilo_lifecycle','audit.purge_expired()','EXECUTE')") == 'f'
assert sql('SET ROLE sigilo_gateway; SELECT audit.purge_expired()') == '0'
assert sql('SELECT count(*) FROM audit.retention_runs') == '1'
print('G5: expurgo agendado, preservação da janela vigente, grants e repetição vazia verificados.')

creator, recipient = Browser(), Browser()
assert creator.sign_in() == '/#'
assert recipient.sign_in(subject='receiver') == '/#'
status, item, _ = creator.mutate('POST', lifecycle, dict(envelope, access_policy='public'))
assert status == 201
consume = lifecycle + '/consume'
rec_headers = {'Origin': 'https://127.0.0.1:' + str(gateway), 'X-CSRF-Token': recipient.csrf()}


def authenticated_attempt(_):
    return recipient.request('POST', consume, {}, rec_headers)[0]


with ThreadPoolExecutor(max_workers=8) as pool:
    responses = list(pool.map(authenticated_attempt, range(301)))
assert responses.count(429) > 0 and set(responses) == {400, 429}
status, _, headers = recipient.request('POST', consume, {'consumption_token': item['consumption_token']}, rec_headers)
assert status == 429 and 1 <= int(headers['Retry-After']) <= 60
assert creator.request('GET', lifecycle + '/' + item['id'])[1]['status'] == 'active'
assert Browser().request('POST', consume, {'consumption_token': item['consumption_token']})[:2] == (200, envelope)


def peer_attempt(port, sequence):
    connection = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=7)
    try:
        connection.request('GET', '/auth/login/nonexistent', headers={'X-Forwarded-For': f'192.0.2.{sequence}'})
        response = connection.getresponse()
        response.read()
        if response.status == 429:
            assert 1 <= int(response.getheader('Retry-After')) <= 60
        return response.status
    finally:
        connection.close()


with ThreadPoolExecutor(max_workers=8) as pool:
    responses = list(pool.map(lambda n: peer_attempt(gateway if n % 2 else replica, n), range(1, 47)))
assert set(responses) == {404, 429} and 1 <= responses.count(404) <= 30
assert peer_attempt(gateway, 47) == peer_attempt(replica, 48) == 429
print('G5: quotas por principal e IP compartilhado, Retry-After e link preservado sob recusa verificados.')

status, item, _ = creator.mutate('POST', lifecycle, dict(envelope, access_policy='public'))
assert status == 201
subprocess.run(['docker', 'stop', '-t', '2', sessions], check=True, stdout=subprocess.DEVNULL, timeout=8)
status, body, _ = Browser().request('POST', consume, {'consumption_token': item['consumption_token']})
assert status == 503 and body['code'] == 'unavailable'
assert "active" == sql(f"SELECT state FROM lifecycle.secret_metadata WHERE id='{UUID(item['id'])}'")
print('G5: ausência da autoridade de quotas devolveu 503 e manteve link ativo.')
