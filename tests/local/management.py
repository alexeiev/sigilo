"""Management and scoped API credentials against the local, disposable deployment."""
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from itertools import combinations
import hashlib
import http.client
import json
import ssl
import subprocess
import sys
from urllib.parse import urlencode

from auth import Browser, context, cookie_name, envelope, lifecycle, origin, postgres, provider_origin, sender, temporary

admin_id = '00000000-0000-4000-8000-000000000006'
agent_id = '00000000-0000-4000-8000-000000000008'
core_port = int(sys.argv[5])
policies = '/api/v1/admin/policies'
audit = '/api/v1/admin/audit'
stats = '/api/v1/admin/statistics'
tokens = '/api/v1/tokens'
consume_path = '/api/v1/secrets/consume'
pat_scope = ['secrets:create', 'secrets:read', 'secrets:revoke']
sensitive = []


def sql(statement):
    args = ['docker','exec','-i','--user','postgres',postgres,
            'psql','-U','postgres','-d','sigilo','-X','-qAt','-v','ON_ERROR_STOP=1']
    return subprocess.run(args, input=statement, text=True, capture_output=True, timeout=5, check=True).stdout.strip()


def expect(response, status):
    if response[0] != status:
        code = response[1].get('code') if isinstance(response[1], dict) else None
        raise AssertionError(f'expected HTTP {status}, got {response[0]} ({code})')
    return response[1], response[2]


def mutate(browser, method, path, body=None, **extra):
    return browser.request(method, path, body, {'Origin':origin,'X-CSRF-Token':browser.csrf(),**extra})


def create(browser, policy='authenticated'):
    item, _ = expect(mutate(browser,'POST',lifecycle,dict(envelope,access_policy=policy)),201)
    sensitive.append(item['consumption_token'].encode())
    return item


def consume(browser, item):
    return mutate(browser,'POST',consume_path,{'consumption_token':item['consumption_token']})


def bearer(method, path, token, body=None, headers=None):
    return Browser().request(method,path,body,{'Authorization':'Bearer '+token,**(headers or {})})


def issue(browser, scopes=pat_scope):
    item, _ = expect(mutate(browser,'POST',tokens,{'scopes':scopes,'ttl_seconds':300}),201)
    assert item['pat'].startswith('sgp1_') and len(item['pat']) == 48
    assert item['metadata']['scopes'] == scopes
    assert set(item['metadata']) == {'id','scopes','created_at','expires_at'}
    sensitive.append(item['pat'].encode())
    return item


def fixture_access(subject, scopes, mode=''):
    user = b'sigilo-fixture:' + (temporary/'client-secret').read_bytes().strip()
    path = provider_origin + '/fixture/access?' + urlencode(dict(subject=subject,scope=scopes,mode=mode))
    body, _ = expect(Browser().request('GET',path,headers={'Authorization':'Basic '+b64encode(user).decode()}),200)
    sensitive.append(body['access_token'].encode())
    return body['access_token']


def internal_pat(token_id, actor, version):
    tls = ssl.create_default_context(cafile=temporary / 'ca.crt')
    tls.load_cert_chain(temporary / 'gateway-client.crt', temporary / 'gateway-client.key')
    connection = http.client.HTTPSConnection('127.0.0.1',core_port,context=tls,timeout=5)
    try:
        until = (datetime.now(timezone.utc)+timedelta(seconds=30)).isoformat()
        connection.request('POST',f'/internal/v{version}/secrets',json.dumps(dict(envelope,access_policy='authenticated')),headers={
            'Content-Type':'application/json','X-Sigilo-Principal':actor,'X-Sigilo-API-Kind':'pat',
            'X-Sigilo-API-Until':until,'X-Sigilo-PAT-ID':token_id,
        })
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


alice, receiver, admin, auditor, anon = (Browser() for _ in range(5))
for browser, subject in ((alice,'sender'),(receiver,'receiver'),(admin,'admin'),(auditor,'auditor')):
    assert browser.sign_in(subject=subject) == '/#'
assert admin.request('GET','/api/v1/me')[1]['id'] == admin_id

first, second = create(alice), create(alice)
public_old = create(alice,'public')
page, _ = expect(alice.request('GET',lifecycle+'?limit=1&status=active'),200)
assert [i['id'] for i in page['items']] == [public_old['id']]
cursor = page['next_cursor']
next_path = lifecycle+'?'+urlencode({'limit':1,'status':'active','cursor':cursor})
next_page, _ = expect(alice.request('GET',next_path),200)
assert [i['id'] for i in next_page['items']] == [second['id']]
assert 'ciphertext' not in str(next_page) and 'consumption_token' not in str(next_page)
expect(admin.request('GET',next_path),400)
expect(alice.request('GET',next_path.replace('status=active','status=revoked')),400)
expect(alice.request('GET',lifecycle+'?limit=101'),400)

expect(alice.request('GET',policies),403)
expect(auditor.request('GET',policies),403)
expect(alice.request('GET',audit),403)
expect(auditor.request('GET',stats),200)
expect(auditor.request('GET',audit+'?event_type=secret.created&limit=1'),200)

settings, hdr = expect(admin.request('GET',policies),200)
etag = hdr['ETag']
assert settings['public_enabled']
expect(mutate(admin,'PUT',policies,settings),428)
expect(mutate(admin,'PUT',policies,dict(settings,ttl_min_seconds=3601),**{'If-Match':etag}),400)
expect(mutate(admin,'PUT',policies,{k:v for k,v in settings.items() if k != 'api_enabled'},**{'If-Match':etag}),400)
disabled, hdr = expect(mutate(admin,'PUT',policies,dict(settings,public_enabled=False),**{'If-Match':etag}),200)
assert not disabled['public_enabled'] and hdr['ETag'] != etag
expect(mutate(admin,'PUT',policies,settings,**{'If-Match':etag}),412)
restored, hdr = expect(mutate(admin,'PUT',policies,settings,**{'If-Match':hdr['ETag']}),200)
assert restored['public_enabled']
expect(anon.request('POST',consume_path,{'consumption_token':public_old['consumption_token']}),404)
expect(mutate(auditor,'PUT',policies,settings,**{'If-Match':hdr['ETag']}),403)

racing_etag = hdr['ETag']
with ThreadPoolExecutor(max_workers=2) as concurrent:
    attempts = [concurrent.submit(mutate,admin,'PUT',policies,settings,**{'If-Match':racing_etag}) for _ in range(2)]
    assert sorted(result.result()[0] for result in attempts) == [200,412]

audit_page, _ = expect(auditor.request('GET',audit+'?event_type=policy.updated&limit=1'),200)
assert len(audit_page['items']) == 1 and audit_page['items'][0]['event_type'] == 'policy.updated'
audit_next = audit+'?'+urlencode({'limit':1,'event_type':'policy.updated','cursor':audit_page['next_cursor']})
audit_page2, _ = expect(auditor.request('GET',audit_next),200)
assert audit_page['items'][0]['event_id'] != audit_page2['items'][0]['event_id']
expect(auditor.request('GET',audit_next.replace('event_type=policy.updated','event_type=secret.created')),400)
future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
assert expect(auditor.request('GET',audit+'?'+urlencode({'from':future})),200)[0]['items'] == []
assert expect(auditor.request('GET',audit+'?'+urlencode({'to':'0001-01-01T00:00:00Z'})),200)[0]['items'] == []

expect(mutate(receiver,'POST',tokens,{'scopes':['secrets:create'],'ttl_seconds':300}),403)
expect(mutate(alice,'POST',tokens,{'scopes':['secrets:read','secrets:read'],'ttl_seconds':300}),400)
expect(mutate(alice,'POST',tokens,{'scopes':['secrets:consume'],'ttl_seconds':300}),400)
readonly = issue(alice,['secrets:read'])
full = issue(alice)
assert internal_pat(full['metadata']['id'],sender,1) == 403
page, _ = expect(alice.request('GET',tokens+'?limit=1'),200)
assert page['items'][0]['id'] == full['metadata']['id'] and 'pat' not in str(page)
following, _ = expect(alice.request('GET',tokens+'?'+urlencode({'limit':1,'cursor':page['next_cursor']})),200)
assert following['items'][0]['id'] == readonly['metadata']['id'] and 'pat' not in str(following)

expect(bearer('GET',lifecycle,readonly['pat']),200)
me = '/api/v1/me'
for size in range(1, len(pat_scope) + 1):
    for scopes in combinations(pat_scope, size):
        token = issue(alice, list(scopes))
        problem, _ = expect(bearer('GET', me, token['pat']), 403)
        assert not {'id', 'provider', 'roles', 'kind', 'recipient', 'display_name'}.intersection(problem)
        expect(mutate(alice, 'DELETE', tokens+'/'+token['metadata']['id']), 204)
expect(alice.request('GET', me, headers={'Authorization':'Bearer '+full['pat']}), 401)
expect(bearer('POST',lifecycle,readonly['pat'],dict(envelope,access_policy='authenticated')),403)
expect(bearer('POST',consume_path,full['pat'],{'consumption_token':first['consumption_token']}),403)
expect(bearer('GET',policies,full['pat']),401)
expect(alice.request('GET',lifecycle,headers={'Authorization':'Bearer '+full['pat']}),401)
by_api,_ = expect(bearer('POST',lifecycle,full['pat'],dict(envelope,access_policy='authenticated')),201)
sensitive.append(by_api['consumption_token'].encode())
expect(bearer('DELETE',lifecycle+'/'+by_api['id'],full['pat']),204)
expect(mutate(receiver,'DELETE',tokens+'/'+full['metadata']['id']),404)

admin_pat = issue(admin,['secrets:revoke'])
expect(bearer('DELETE',lifecycle+'/'+first['id'],admin_pat['pat']),404)
expect(mutate(admin,'DELETE',lifecycle+'/'+first['id']),204)

expect(mutate(alice,'DELETE',tokens+'/'+full['metadata']['id']),204)
expect(mutate(alice,'DELETE',tokens+'/'+full['metadata']['id']),204)
expect(bearer('GET',lifecycle,full['pat']),401)
expect(bearer('GET',me,full['pat']),401)
assert internal_pat(full['metadata']['id'],sender,2) == 403
assert sql("SELECT count(*) FROM audit.management_events WHERE event_type='token.revoked' AND resource_id='"+full['metadata']['id']+"';") == '1'
sql("UPDATE iam.api_tokens SET expires_at=created_at+interval '1 millisecond' WHERE id='"+readonly['metadata']['id']+"';")
expect(bearer('GET',lifecycle,readonly['pat']),401)

for mode in ('id-token','wrong-audience','wrong-issuer','wrong-client','long-lived'):
    rejected = fixture_access('sender','secrets:read',mode)
    expect(bearer('GET',lifecycle,rejected),401)
expect(bearer('GET', me, fixture_access('agent', 'openid profile')), 403)
agent = fixture_access('agent','secrets:create secrets:read')
identity,_ = expect(bearer('GET',me,agent),200)
assert identity['id'] == agent_id and identity['kind'] == 'service'
agent_created,_ = expect(bearer('POST',lifecycle,agent,dict(envelope,access_policy='authenticated')),201)
sensitive.append(agent_created['consumption_token'].encode())
expect(bearer('DELETE',lifecycle+'/'+agent_created['id'],agent),403)
acl, _ = expect(bearer('GET',lifecycle,agent),200)
assert {item['id'] for item in acl['items']} == {agent_created['id']}
consumption = {'consumption_token':second['consumption_token']}
sql(f"INSERT INTO iam.principal_grants VALUES ('{agent_id}', 'recipient');")
try:
    agent_consume = fixture_access('agent', 'secrets:consume')
    expect(bearer('POST', consume_path, agent_consume, consumption), 403)
finally:
    sql(f"DELETE FROM iam.principal_grants WHERE principal_id='{agent_id}' AND capability='recipient';")
recipient_api = fixture_access('receiver', 'secrets:consume')
assert expect(bearer('POST', consume_path, recipient_api, consumption), 200)[0] == envelope
expect(bearer('POST', consume_path, recipient_api, consumption), 404)

live = issue(alice,['secrets:read'])
current, hdr = expect(admin.request('GET',policies),200)
expect(mutate(admin,'PUT',policies,dict(current,api_enabled=False),**{'If-Match':hdr['ETag']}),200)
expect(bearer('GET',lifecycle,live['pat']),401)
expect(bearer('GET',lifecycle,agent),403)
expect(bearer('GET',me,agent),403)
expect(mutate(alice,'POST',tokens,{'scopes':['secrets:read'],'ttl_seconds':300}),403)
expect(alice.request('GET',lifecycle),200)
expect(mutate(alice,'DELETE',tokens+'/'+live['metadata']['id']),204)

item, _ = expect(auditor.request('GET',stats),200)
assert item['consume_authorized'] >= 2 and item['revoked'] >= 3
assert len(expect(auditor.request('GET',audit+'?event_type=token.created'),200)[0]['items']) >= 4
dump = subprocess.check_output(['docker','exec','--user','postgres',postgres,'pg_dump','-U','postgres','-d','sigilo'])
logs = b''.join(p.read_bytes() for p in temporary.glob('*.log'))
assert all(raw not in dump and raw not in logs for raw in sensitive)
assert sql("SELECT bool_and(octet_length(digest)=32) FROM iam.api_tokens;") == 't'
print('G3: paginação vinculada, Admin/Auditor, ETag e época pública verificados.')
print('G3: PAT escopado, hash, expiração, revogação no serviço e JWT Keycloak restrito à API verificados.')
print('G3: consumo via IdP recusou a conta de serviço e aceitou o destinatário humano uma única vez.')
