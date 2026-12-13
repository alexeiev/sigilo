"""Exercise the published Keycloak server with private, synthetic identities."""
from base64 import b64encode, urlsafe_b64decode
from html.parser import HTMLParser
from http.cookiejar import CookieJar
import json
import sys
import time
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor, HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request

from auth import Browser, context, cookie_name, envelope, lifecycle, origin, provider_origin, sender, temporary

issuer = provider_origin + '/realms/sigilo-local'
fixture = json.loads((temporary / 'keycloak-test.json').read_text())


def site(url):
    parsed = urlsplit(url)
    assert parsed.scheme == 'https' and parsed.username is None
    return parsed.scheme + '://' + parsed.netloc


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class LoginForm(HTMLParser):
    action = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form' and attrs.get('id') == 'kc-form-login':
            self.action = attrs['action']


def keycloak():
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect(),
                          HTTPCookieProcessor(CookieJar()))

    def request(url, data=None, headers=None):
        assert site(url) == provider_origin
        req = Request(url, data=urlencode(data).encode() if data is not None else None, headers=headers or {})
        try:
            response = opener.open(req, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            return response.status, response.read(), response.headers

    return request


request = keycloak()
status, raw, _ = request(issuer + '/.well-known/openid-configuration')
assert status == 200
metadata = json.loads(raw)
assert metadata['issuer'] == issuer and 'S256' in metadata['code_challenge_methods_supported']


def sign_in(browser, username):
    login = keycloak()
    status, _, headers = browser.request('GET', '/auth/login/kc')
    assert status == 303
    authorization = headers['Location']
    query = parse_qs(urlsplit(authorization).query)
    assert query['code_challenge_method'] == ['S256'] and query['response_type'] == ['code']
    assert query['redirect_uri'] == [origin + '/auth/callback/kc']
    assert query['nonce'] and query['state']
    assert 'profile' in query['scope'][0].split()
    status, html, _ = login(authorization)
    assert status == 200
    form = LoginForm()
    form.feed(html.decode())
    assert form.action
    status, _, headers = login(urljoin(authorization, form.action), {
        'username': username, 'password': fixture['password'], 'credentialId': '',
    })
    assert status in (302, 303)
    callback = headers['Location']
    assert site(callback) == origin and urlsplit(callback).path == '/auth/callback/kc'
    assert parse_qs(urlsplit(callback).query)['state'] == query['state']
    status, _, result = browser.request('GET', callback)
    assert status == 303
    return result['Location'], callback


def workload_token():
    basic = b64encode(('sigilo-workload:' + fixture['service_secret']).encode()).decode()
    status, raw, _ = request(metadata['token_endpoint'],
                             {'grant_type': 'client_credentials'},
                             {'Authorization': 'Basic ' + basic})
    assert status == 200
    return json.loads(raw)['access_token']


def verify_workload_access(token):
    authorization = {'Authorization': 'Bearer ' + token}
    status, principal, _ = Browser().request('GET', '/api/v1/me', headers=authorization)
    assert status == 200 and principal['kind'] == 'service' and principal['roles'] == ['Automation']
    assert Browser().request('GET', lifecycle, headers=authorization)[0] == 200
    assert Browser().request('POST', lifecycle, dict(envelope, access_policy='authenticated'), authorization)[0] == 403


def token_fields(token, segment):
    raw = token.split('.')[segment]
    return json.loads(urlsafe_b64decode(raw + '=' * (-len(raw) % 4)))


previous = temporary / 'keycloak-previous.json'
phase = sys.argv[5]
if phase == 'initial':
    browser = Browser()
    landing, callback = sign_in(browser, 'sender')
    assert landing == '/#'
    status, principal, _ = browser.request('GET', '/api/v1/me')
    assert status == 200 and principal['id'] == sender and principal['roles'] == ['User']
    assert browser.request('GET', callback)[2]['Location'] == '/?login=failed#'
    status, _, _ = browser.mutate('POST', lifecycle, dict(envelope, access_policy='authenticated'))
    assert status == 201
    old_cookie = browser.cookies[cookie_name]
    assert browser.mutate('POST', '/auth/logout')[0] == 204
    assert Browser().request('GET', '/api/v1/me', headers={'Cookie': cookie_name + '=' + old_cookie})[0] == 401
    assert sign_in(Browser(), 'unmapped')[0] == '/?login=failed#'
    token = workload_token()
    verify_workload_access(token)
    previous.write_text(json.dumps({'token': token, 'checked': time.monotonic()}))
    print('G5-04: Keycloak real 26.8.2 com TLS, Code/PKCE, nonce, sessão, replay, logout, principal não mapeado e Bearer de serviço com audience e escopo verificados.')
elif phase == 'rotated':
    old = json.loads(previous.read_text())
    token = workload_token()
    assert token_fields(token, 0)['kid'] != token_fields(old['token'], 0)['kid']
    time.sleep(max(0, old['checked'] + 10.1 - time.monotonic()))
    verify_workload_access(token)
    assert time.time() < token_fields(old['token'], 1)['exp']
    assert Browser().request('GET', lifecycle, headers={'Authorization': 'Bearer ' + old['token']})[0] == 401
    print('G5-04: novo kid do mesmo emissor aceito sem reiniciar o Gateway. Chave anterior retirada após atualização do JWKS.')
elif phase == 'consume':
    from collections import Counter
    from concurrent.futures import ThreadPoolExecutor
    import http.client
    import socket
    from threading import Barrier

    ports = [int(value) for value in sys.argv[6:]]
    assert len(ports) == 2 and ports[0] != ports[1]
    browser = Browser()
    assert sign_in(browser, 'sender')[0] == '/#'
    status, created, _ = browser.mutate('POST', lifecycle, dict(envelope, access_policy='public'))
    assert status == 201
    for method in ('GET', 'HEAD'):
        assert Browser().request(method, '/s')[0] == 200
    assert Browser().request('GET', lifecycle + '/consume')[0] == 405

    target = urlsplit(origin)
    request_body = json.dumps({'consumption_token': created['consumption_token']})
    start = Barrier(100)

    def consume(index):
        port = ports[index % len(ports)]
        connection = http.client.HTTPSConnection(target.hostname, target.port, context=context, timeout=20)
        connection._create_connection = lambda _address, *args: socket.create_connection(('127.0.0.1', port), *args)
        try:
            start.wait(timeout=20)
            connection.request('POST', lifecycle + '/consume', request_body, {'Content-Type': 'application/json'})
            response = connection.getresponse()
            body = response.read()
            if response.status == 200:
                assert json.loads(body) == envelope
            return response.status
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=100) as executor:
        counts = Counter(executor.map(consume, range(100)))
    assert counts == {200: 1, 404: 99}, sorted(counts.items())
    (temporary / 'consume-metadata-id').write_text(created['id'])
    print('OpenShift: 100 concurrent consume attempts over two Gateway pods, one 200 and 99 responses with 404.')
else:
    raise ValueError('unknown Keycloak fixture phase')
