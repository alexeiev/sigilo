"""Exercise the actual gateway, HTTPS identity provider, core and both stores."""
import http.client
from http.cookies import SimpleCookie
import json
from pathlib import Path
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit, parse_qs, urlencode, urlunsplit

temporary, postgres, origin, provider_origin = sys.argv[1:5]
temporary = Path(temporary)
context = ssl.create_default_context(cafile=temporary / 'ca.crt')
sender = '00000000-0000-4000-8000-000000000001'
receiver = '00000000-0000-4000-8000-000000000002'
native_sender = '00000000-0000-4000-8000-000000000005'
cookie_name = '__Host-sigilo'
transaction_cookie = '__Host-sigilo-login'
lifecycle = '/api/v1/secrets'
synthetic = json.loads((Path(__file__).parent.parent / 'fixtures' / 'crypto-v1.json').read_text())['vectors'][0]
envelope = dict(crypto_version=1, algorithm='AES-256-GCM', nonce=synthetic['nonce'], ciphertext=synthetic['ciphertext'])


class Browser:
    def __init__(self):
        self.cookies = {}
        self.sensitive = []

    def request(self, method, url, body=None, headers=None):
        target = urlsplit(origin + url if url.startswith('/') else url)
        base = f'{target.scheme}://{target.netloc}'
        assert base in (origin, provider_origin)
        headers = dict(headers or {})
        if base == origin and self.cookies and 'Cookie' not in headers:
            headers['Cookie'] = '; '.join(f'{name}={value}' for name, value in self.cookies.items())
        if body is not None:
            body = json.dumps(body)
            headers['Content-Type'] = 'application/json'
        conn = http.client.HTTPSConnection(target.hostname, target.port, context=context, timeout=7)
        try:
            path = target.path + (('?' + target.query) if target.query else '')
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            data = response.read()
            cookies = response.headers.get_all('Set-Cookie') or []
            for header in cookies:
                parsed = SimpleCookie(header)
                for name, item in parsed.items():
                    assert item['secure'] and item['httponly'] and item['path'] == '/' and not item['domain']
                    assert item['samesite'].lower() == 'lax'
                    if item['max-age'] == '0':
                        self.cookies.pop(name, None)
                    else:
                        self.cookies[name] = item.value
                        self.sensitive.append(item.value.encode())
            if response.getheader('Content-Type', '').endswith('json') and data:
                data = json.loads(data)
            return response.status, data, response.headers
        finally:
            conn.close()

    def begin(self, provider='kc', subject='sender'):
        status, _, headers = self.request('GET', '/auth/login/' + provider)
        assert status == 303
        url = urlsplit(headers['Location'])
        assert f'{url.scheme}://{url.netloc}' == provider_origin and headers['Location'].endswith('#')
        query = parse_qs(url.query)
        assert query['code_challenge_method'] == ['S256'] and 'code_verifier' not in query
        self.sensitive.append(query['state'][0].encode())
        query['test_subject'] = [subject]
        status, _, headers = self.request('GET', urlunsplit(url._replace(query=urlencode(query, doseq=True))))
        assert status == 303
        callback = headers['Location']
        self.sensitive.append(parse_qs(urlsplit(callback).query)['code'][0].encode())
        return callback

    def sign_in(self, provider='kc', subject='sender'):
        target = self.begin(provider, subject)
        status, _, headers = self.request('GET', target)
        assert status == 303
        return headers['Location']

    def csrf(self):
        status, body, _ = self.request('GET', '/api/v1/csrf')
        assert status == 200 and body['csrf_token']
        self.sensitive.append(body['csrf_token'].encode())
        return body['csrf_token']

    def mutate(self, method, path, body=None):
        return self.request(method, path, body, {'Origin': origin, 'X-CSRF-Token': self.csrf()})



def main():
    anon, alice, bob, openshift, blocked = (Browser() for _ in range(5))
    options = anon.request('GET', '/api/v1/auth/providers')
    assert options[0] == 200 and options[1] == [{'id':'kc','kind':'keycloak'},{'id':'ocp','kind':'openshift'}]
    assert anon.request('GET', '/api/v1/me')[0] == 401
    assert anon.request('GET', '/auth/login/kc?return_to=https://elsewhere.test/')[0] == 403
    assert anon.request('POST', lifecycle, dict(envelope, access_policy='authenticated'))[0] == 401

    callback = alice.begin()
    pre_login = alice.cookies[transaction_cookie]
    assert anon.request('GET', callback)[2]['Location'] == '/?login=failed#'
    assert alice.request('GET', callback)[2]['Location'] == '/#'
    assert transaction_cookie not in alice.cookies
    original_session = alice.cookies[cookie_name]
    alice.cookies[transaction_cookie] = pre_login
    assert alice.request('GET', callback)[2]['Location'] == '/?login=failed#'
    assert alice.cookies[cookie_name] == original_session
    alice.cookies.pop(transaction_cookie, None)
    status, identity, _ = alice.request('GET', '/api/v1/me')
    assert status == 200 and identity == dict(id=sender, provider='kc', kind='human', roles=['User'], recipient=False)

    assert bob.sign_in(subject='receiver') == '/#'
    assert bob.request('GET', '/api/v1/me')[1]['id'] == receiver
    assert bob.request('GET', '/api/v1/policies')[0] == 403
    assert openshift.sign_in(provider='ocp') == '/#'
    assert openshift.request('GET', '/api/v1/me')[1]['id'] == native_sender
    for invalid in ('unknown-account', 'bad-nonce', 'bad-audience', 'bad-nbf', 'bad-issuer'):
        assert blocked.sign_in(subject=invalid) == '/?login=failed#'
        assert blocked.request('GET', '/api/v1/me')[0] == 401
    assert blocked.sign_in(subject='short') == '/#'
    time.sleep(2.2)
    assert blocked.request('GET', '/api/v1/me')[0] == 401

    assert alice.sign_in() == '/#'
    assert alice.cookies[cookie_name] != original_session
    assert anon.request('GET', '/api/v1/me', headers={'Cookie': cookie_name + '=' + original_session})[0] == 401
    policy = alice.request('GET', '/api/v1/policies')
    assert policy[0] == 200 and policy[1]['access_policies'] == ['authenticated', 'public']
    assert alice.request('POST', lifecycle, dict(envelope, access_policy='authenticated'), {'Origin': origin})[0] == 403
    assert alice.request('POST', lifecycle, dict(envelope, access_policy='authenticated'),
                         {'Origin':'https://elsewhere.test', 'X-CSRF-Token':alice.csrf()})[0] == 403
    status, created, _ = alice.mutate('POST', lifecycle, dict(envelope, access_policy='authenticated'))
    assert status == 201 and created['url'] == origin + '/s'
    raw_token = created['consumption_token']
    target = {'consumption_token': raw_token}
    assert alice.request('GET', lifecycle+'/'+created['id'])[1]['status'] == 'active'
    assert bob.request('GET', lifecycle+'/'+created['id'])[0] == 404
    assert anon.request('GET', '/s#'+raw_token+'.'+synthetic['key'])[0] == 200
    assert anon.request('GET', lifecycle+'/consume')[0] == 405
    assert anon.request('POST', lifecycle+'/consume', target,
                        {'X-Sigilo-Principal':receiver})[0] == 404
    assert alice.mutate('POST', lifecycle+'/consume', target)[0] == 404
    assert bob.mutate('POST', lifecycle+'/consume', target)[:2] == (200, envelope)
    assert bob.mutate('POST', lifecycle+'/consume', target)[0] == 404

    status, revoked, _ = alice.mutate('POST', lifecycle, dict(envelope, access_policy='public', ttl_seconds=300))
    assert status == 201
    assert bob.mutate('DELETE', lifecycle+'/'+revoked['id'])[0] == 404
    assert alice.mutate('DELETE', lifecycle+'/'+revoked['id'])[0] == 204
    assert anon.request('POST', lifecycle+'/consume', {'consumption_token':revoked['consumption_token']})[0] == 404

    before_logout = alice.cookies[cookie_name]
    assert alice.mutate('POST', '/auth/logout')[0] == 204
    assert cookie_name not in alice.cookies
    assert anon.request('GET', '/api/v1/me', headers={'Cookie': cookie_name+'='+before_logout})[0] == 401
    assert anon.request('GET', '/api/v1/me', headers={'Authorization': 'Bearer '+raw_token})[0] == 401

    data = subprocess.check_output(['docker','exec','--user','postgres',postgres,'pg_dump','-U','postgres','-d','sigilo'])
    logs = b''.join(p.read_bytes() for p in temporary.glob('*.log'))
    for client in (anon, alice, bob, openshift, blocked):
        for value in client.sensitive:
            assert value not in data and value not in logs
    for value in (raw_token, revoked['consumption_token'], synthetic['key'], synthetic['ciphertext']):
        assert value.encode() not in data and value.encode() not in logs
    events = subprocess.check_output(['docker','exec','--user','postgres',postgres,
                                      'psql','-X','-U','postgres','-d','sigilo','-qAtc',
                                      'SELECT DISTINCT event_type FROM audit.auth_events ORDER BY event_type'])
    assert events.decode().splitlines() == ['auth.login_denied','auth.login_succeeded','auth.logout']
    print('G3: OAuth nativo e OIDC em HTTPS, detecção de replay, nonce/audience, expiração, CSRF, rotação e logout verificados.')
    print('G3: criação autenticada, gestão por ID próprio, consumo autorizado, replay bloqueado e revogação no núcleo verificados.')


if __name__ == "__main__":
    main()
