import json
from pathlib import Path
from secrets import token_urlsafe
import sys

temp, origin, issuer = sys.argv[1:]
temp = Path(temp)
client_secret = token_urlsafe(32)
service_secret = token_urlsafe(32)
password = token_urlsafe(32)
sender_id = '00000000-0000-4000-8000-000000000221'
service_id = '00000000-0000-4000-8000-000000000222'
audience = 'sigilo-api-fixture'
client = 'sigilo-workload'
realm = {
    'realm': 'sigilo-local',
    'enabled': True,
    'sslRequired': 'all',
    'accessTokenLifespan': 180,
    'clientScopes': [{
        'name': 'profile',
        'protocol': 'openid-connect',
        'attributes': {'include.in.token.scope': 'true'},
    }, {
        'name': 'secrets:read',
        'description': 'Sigilo metadata read fixture',
        'protocol': 'openid-connect',
        'attributes': {'include.in.token.scope': 'true', 'display.on.consent.screen': 'false'},
    }],
    'clients': [
        {
            'clientId': 'sigilo-browser',
            'protocol': 'openid-connect',
            'secret': client_secret,
            'standardFlowEnabled': True,
            'optionalClientScopes': ['profile'],
            'directAccessGrantsEnabled': False,
            'redirectUris': [origin + '/auth/callback/kc'],
            'attributes': {'pkce.code.challenge.method': 'S256'},
        },
        {
            'clientId': client,
            'protocol': 'openid-connect',
            'secret': service_secret,
            'standardFlowEnabled': False,
            'directAccessGrantsEnabled': False,
            'serviceAccountsEnabled': True,
            'defaultClientScopes': ['secrets:read'],
            'protocolMappers': [{
                'name': 'Sigilo API audience',
                'protocol': 'openid-connect',
                'protocolMapper': 'oidc-audience-mapper',
                'config': {
                    'included.custom.audience': audience, 'access.token.claim': 'true',
                    'id.token.claim': 'false',
                },
            }],
        },
    ],
    'users': [
        {'id': sender_id, 'username': 'sender', 'enabled': True,
         'firstName': 'Fixture', 'lastName': 'Sender', 'email': 'sender@example.invalid',
         'credentials': [{'type': 'password', 'value': password, 'temporary': False}]},
        {'username': 'unmapped', 'enabled': True, 'firstName': 'Fixture', 'lastName': 'Unmapped',
         'email': 'unmapped@example.invalid',
         'credentials': [{'type': 'password', 'value': password, 'temporary': False}]},
        {'id': service_id, 'username': 'service-account-' + client, 'enabled': True,
         'serviceAccountClientId': client},
    ],
}
(temp / 'keycloak' / 'sigilo-local-realm.json').write_text(json.dumps(realm))
(temp / 'keycloak-client-secret').write_text(client_secret)
(temp / 'keycloak-test.json').write_text(json.dumps({'password': password, 'service_secret': service_secret, 'service_id': service_id}))
