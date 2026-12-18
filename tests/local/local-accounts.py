"""Exercise local setup and role changes against a disposable Helm release."""
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
import http.client
import json
import secrets
import socket
import ssl
import sys
from urllib.parse import urlsplit

ca, public_port, setup_port = sys.argv[1:4]
context = ssl.create_default_context(cafile=ca)
public = 'https://sigilo.test'
setup = 'https://localhost:9444'
users = '/api/v1/admin/users'
local = users + '/local'
password = secrets.token_urlsafe(27)
new_password = secrets.token_urlsafe(27)


class Browser:
    def __init__(self):
        self.cookie = ''

    def request(self, method, path, body=None, origin=public, headers=None):
        host = urlsplit(origin).hostname
        port = int(setup_port if host == 'localhost' else public_port)
        client = http.client.HTTPSConnection(host, context=context, timeout=7)
        client._create_connection = lambda _, timeout, *args: socket.create_connection(('127.0.0.1', port), timeout)
        headers = dict(headers or {})
        headers.update({'Origin': origin, 'Host': urlsplit(origin).netloc})
        if self.cookie and origin == public and 'Authorization' not in headers:
            headers['Cookie'] = self.cookie
        if body is not None:
            body = json.dumps(body)
            headers['Content-Type'] = 'application/json'
        try:
            client.request(method, path, body, headers)
            response = client.getresponse()
            cookie = SimpleCookie(response.getheader('Set-Cookie', ''))
            if cookie:
                self.cookie = '; '.join(item.OutputString(attrs=[]) for item in cookie.values())
            data = response.read()
            if response.getheader('Content-Type', '').endswith('json') and data:
                data = json.loads(data)
            return response.status, data
        finally:
            client.close()

    def login(self, username, credential=password):
        return self.request('POST', '/auth/local/login', {'username': username, 'password': credential})[0]

    def mutate(self, method, path, body=None):
        status, data = self.request('GET', '/api/v1/csrf')
        assert status == 200, status
        return self.request(method, path, body, headers={'X-CSRF-Token': data['csrf_token']})


def require(response, expected):
    status, body = response
    assert status == expected, (status, expected, body.get('code') if isinstance(body, dict) else None)
    return body


anonymous, admin, user, other = (Browser() for _ in range(4))
provider = require(anonymous.request('GET', '/api/v1/auth/providers'), 200)
assert len(provider) == 1 and provider[0]['bootstrap'] and provider[0]['setup_url'] == setup
initial = {'username': 'admin', 'password': password}
require(anonymous.request('POST', '/auth/local/bootstrap', initial), 400)
require(anonymous.request('POST', '/auth/local/bootstrap', dict(initial, bootstrap_key='A' * 43)), 403)
require(anonymous.request('GET', '/', origin=setup), 200)
require(anonymous.request('POST', '/auth/local/login', initial, origin=setup), 404)
with ThreadPoolExecutor(max_workers=2) as pool:
    outcomes = list(pool.map(lambda _: Browser().request('POST', '/auth/local/bootstrap', initial, origin=setup)[0], range(2)))
assert outcomes.count(204) == 1 and next(status for status in outcomes if status != 204) in (403, 429), outcomes
require(anonymous.request('POST', '/auth/local/bootstrap', initial, origin=setup), 403)
assert admin.login('admin') == 204
admin_id = require(admin.request('GET', '/api/v1/me'), 200)['id']


def create(username, role):
    return admin.mutate('POST', local, {
        'username': username, 'display_name': f'Test {username}', 'password': password, 'role': role,
    })


require(create('fixture-user', 'User'), 204)
require(create('fixture-user', 'User'), 409)
require(create('fixture-auditor', 'Auditor'), 204)
require(create('fixture-admin', 'Admin'), 204)
assert user.login('fixture-user') == 204
assert other.login('fixture-admin') == 204
require(other.mutate('PUT', f'{local}/{admin_id}/status', {'enabled': False}), 204)
require(admin.request('GET', '/api/v1/me'), 401)
require(other.mutate('PUT', f'{local}/{admin_id}/status', {'enabled': True}), 204)
require(admin.request('GET', '/api/v1/me'), 401)
assert admin.login('admin') == 204
page = require(admin.request('GET', users + '?search=fixture-user'), 200)
assert len(page['items']) == 1 and page['items'][0]['username'] == 'fixture-user'
record = page['items'][0]
account = f"{local}/{record['id']}"
assert require(user.request('GET', '/api/v1/me'), 200)['roles'] == ['User']
require(user.request('GET', '/api/v1/policies'), 200)
require(user.request('GET', users), 403)
token = require(user.mutate('POST', '/api/v1/tokens', {'scopes': ['secrets:read'], 'ttl_seconds': 300}), 201)['pat']
bearer = {'Authorization': 'Bearer ' + token}
require(user.request('GET', '/api/v1/secrets', headers=bearer), 200)
require(user.mutate('PUT', account, {'display_name': 'Denied', 'role': 'Admin', 'password': new_password}), 403)
require(admin.mutate('PUT', account, {'display_name': 'Missing password', 'role': 'Auditor'}), 400)
require(admin.mutate('PUT', account, {'display_name': 'Edited user', 'role': 'Auditor', 'password': new_password}), 204)
require(user.request('GET', '/api/v1/me'), 401)
require(user.request('GET', '/api/v1/secrets', headers=bearer), 401)
assert user.login('fixture-user') == 401
assert user.login('fixture-user', new_password) == 204
assert require(user.request('GET', '/api/v1/me'), 200)['display_name'] == 'Edited user'
require(user.request('GET', '/api/v1/policies'), 403)
require(user.request('GET', '/api/v1/admin/statistics'), 200)
require(admin.mutate('PUT', account + '/status', {'enabled': False}), 204)
assert user.login('fixture-user', new_password) == 401
require(admin.mutate('PUT', account + '/status', {'enabled': True}), 204)
require(user.request('GET', '/api/v1/me'), 401)
require(admin.mutate('DELETE', account), 204)
require(admin.mutate('DELETE', f'{local}/{admin_id}'), 409)
assert user.login('fixture-user', new_password) == 401
assert not require(admin.request('GET', users + '?search=fixture-user'), 200)['items']
for event in ('local_created', 'local_updated', 'local_disabled', 'local_enabled', 'local_removed'):
    items = require(admin.request('GET', '/api/v1/admin/audit?event_type=iam.' + event), 200)['items']
    assert any(item['resource_id'] == record['id'] for item in items), event
print('Kind: bootstrap único sem token, login local, papéis, edição, revogação e auditoria verificados.')
