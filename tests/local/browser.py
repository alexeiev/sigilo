"""Firefox acceptance with a disposable CA profile and strict HTTPS."""
import base64
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

from cli import cli

directory, origin, profile = sys.argv[1:]
directory = Path(directory)
driver = os.environ.get('SIGILO_GECKODRIVER', 'geckodriver')
firefox = os.environ.get('SIGILO_FIREFOX', '/Applications/Firefox.app/Contents/MacOS/firefox')

with socket.socket() as chosen:
    chosen.bind(('127.0.0.1', 0))
    driver_port = chosen.getsockname()[1]


class DriverError(Exception):
    pass


def command(method, path, body=None):
    connection = http.client.HTTPConnection('127.0.0.1', driver_port, timeout=30)
    encoded = json.dumps(body) if body is not None else None
    headers = {'Content-Type': 'application/json'} if encoded else {}
    try:
        connection.request(method, path, encoded, headers)
        response = connection.getresponse()
        value = json.loads(response.read())['value']
        if response.status >= 400:
            error = value.get('error', '') if isinstance(value, dict) else ''
            raise DriverError(error)
        return value
    finally:
        connection.close()


def wait_for(check, description, timeout=15):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            result = check()
            if result:
                return result
        except (DriverError, OSError):
            pass
        time.sleep(0.15)
    raise RuntimeError(description)


with (directory / 'webdriver.log').open('wb') as log:
    process = subprocess.Popen([driver, '--host', '127.0.0.1', '--port', str(driver_port), '--log', 'error'],
                               stdout=log, stderr=subprocess.STDOUT)
    session = None
    try:
        wait_for(lambda: command('GET', '/status').get('ready'), 'Firefox driver unavailable')
        context = command('POST', '/session', {'capabilities': {'alwaysMatch': {
            'browserName': 'firefox', 'acceptInsecureCerts': False,
            'moz:firefoxOptions': {'binary': firefox, 'args': ['-headless', '-profile', profile], 'prefs': {
                'intl.accept_languages': 'en-US,en',
                'security.enterprise_roots.enabled': False,
                'datareporting.healthreport.uploadEnabled': False,
                'toolkit.telemetry.reportingpolicy.firstRun': False,
            }},
        }}})
        session = '/session/' + context['sessionId']
        assert context['capabilities']['acceptInsecureCerts'] is False

        def js(script, *args):
            return command('POST', session+'/execute/sync', {'script': script, 'args': args})

        def element(selector):
            result = command('POST', session+'/element', {'using': 'css selector', 'value': selector})
            return result['element-6066-11e4-a52e-4f735466cecf']

        def click(selector):
            identifier = wait_for(lambda: element(selector), 'Expected control unavailable')
            command('POST', session+'/element/'+identifier+'/click', {})

        def goto(url):
            command('POST', session+'/url', {'url': url})

        def only_display_preferences_stored():
            return js('''return Object.entries(localStorage).every(([key, value]) =>
                (key === "sigilo-theme" && ["dark", "light"].includes(value)) ||
                (key === "sigilo-language" && ["en", "pt-BR"].includes(value))
            ) && sessionStorage.length === 0;''')

        dev_identities = os.environ.get('SIGILO_DEV_TEST_IDENTITIES')
        identities = json.loads(Path(dev_identities).read_text()) if dev_identities else {}

        def sign_in(role):
            if not identities:
                click(f'button[value="{role}"]')
                return
            username = 'developer' if role == 'sender' else 'recipient'
            for selector, value in (('#username', username), ('#password', identities[username]['password'])):
                field = wait_for(lambda: element(selector), 'Keycloak login form unavailable')
                command('POST', session+'/element/'+field+'/value', {'text': value, 'value': list(value)})
            click('#kc-login')

        def clear_notifications():
            click('button[title="Notifications"]')
            if js('return Boolean(document.querySelector("#sigilo-notifications button"));'):
                click('#sigilo-notifications button')
            assert js('return document.querySelector("#sigilo-notifications").textContent.includes("No notifications");')
            click('button[title="Notifications"]')

        goto(origin+'/')
        wait_for(lambda: element('a[href="/auth/login/kc"]'), 'Anonymous login not available')
        assert js('return !document.querySelector(".sigilo-navigation, .sigilo-masthead, .sigilo-toolbar");')
        click('a[href="/auth/login/kc"]')
        sign_in('sender')
        wait_for(lambda: element('#link-state'), 'Authenticated dashboard unavailable')
        assert js('return Boolean(document.querySelector(".sigilo-navigation") && document.querySelector(".sigilo-toolbar"));')
        assert js('return !document.querySelector("#secret");')
        for locale, option, title in [('pt-BR', 'last-child', 'Visão geral'), ('en', 'first-child', 'Overview')]:
            click('.sigilo-language')
            click(f'.sigilo-language-option:{option}')
            wait_for(lambda: js('return document.documentElement.lang === arguments[0];', locale), 'Language did not change')
            assert js('return document.querySelector("#sigilo-title").textContent === arguments[0];', title)
            assert js('return !document.querySelector(".sigilo-language:focus-visible, .sigilo-language-popover");')
        goto(origin+'/')
        wait_for(lambda: element('#link-state'), 'Dashboard did not reload')
        assert js('return localStorage.getItem("sigilo-language") === "en";')
        if identities:
            assert js('return document.querySelector(".sigilo-account").textContent.includes("developer");')
            click('button[aria-label^="Account:"]')
            assert js('return document.querySelector("#sigilo-account").textContent.includes("Sign out");')
            command('POST', session+'/element/'+element('button[aria-label^="Account:"]')+'/value',
                    {'text': '\ue00c', 'value': ['\ue00c']})
            assert js('return !document.querySelector("#sigilo-account");')
            clear_notifications()
            click('button[title="Notifications"]')
            assert js("""
                const icon = document.querySelector('.sigilo-toolbar button[aria-label="Create secret"] .sigilo-create-icon');
                return icon !== null && getComputedStyle(icon).borderRadius === '50%'
                    && getComputedStyle(icon).borderTopStyle === 'solid';
            """)
            def toolbar_aligned():
                return js('''
                    const icons = document.querySelectorAll('.sigilo-toolbar .sigilo-tool .pf-v6-c-button__icon > *');
                    const centers = Array.from(icons, icon => {
                        const rect = icon.getBoundingClientRect();
                        return rect.y + rect.height / 2;
                    });
                    return centers.length === 3 && Math.max(...centers) - Math.min(...centers) <= 1;
                ''')
            assert toolbar_aligned(), 'Toolbar icons do not align in dark theme'
            click('.sigilo-toolbar button[aria-label="Create secret"]')
            wait_for(lambda: element('#secret'), 'Toolbar shortcut did not open the creation form')
            assert js('return location.pathname === "/secrets/new" && !document.querySelector("#sigilo-notifications");')
            assert js('return document.activeElement?.tagName === "MAIN";')
            command('POST', session+'/back', {})
            wait_for(lambda: element('#link-state'), 'Back navigation did not restore the dashboard')
            click('button[aria-label="Collapse navigation"]')
            assert js('return getComputedStyle(document.querySelector(".sigilo-navigation a span")).display === "none";')
            assert js('return Boolean(document.querySelector(".sigilo-navigation a svg"));')
            click('button[aria-label="Expand navigation"]')
            click('button[aria-label="Use light theme"]')
            assert js('return document.documentElement.dataset.theme === "light";')
            assert toolbar_aligned(), 'Toolbar icons do not align in light theme'
            goto(origin+'/')
            wait_for(lambda: element('#link-state'), 'Dashboard did not reload')
            assert js('return document.documentElement.dataset.theme === "light";')
            click('button[aria-label="Use dark theme"]')
            assert js('return document.documentElement.dataset.theme === "dark";')
            click('nav a[href="/statistics"]')
            wait_for(lambda: element('#statistics-title'), 'Statistics route unavailable')
            assert js('return location.pathname === "/statistics" && !document.querySelector("#secret");')
            click('nav a[href="/"]')
            wait_for(lambda: element('#link-state'), 'Dashboard did not return')
            click('button.sigilo-legend-row.viewed')
            assert js('return document.querySelector("button.sigilo-legend-row.viewed").getAttribute("aria-pressed") === "true";')
            screenshot = os.environ.get('SIGILO_DEV_SCREENSHOT')
            if screenshot:
                command('POST', session+'/window/rect', {'width': 1440, 'height': 900})
                click('button.sigilo-legend-row.viewed')
                Path(screenshot).write_bytes(base64.b64decode(command('GET', session+'/screenshot')))
                click('button.sigilo-legend-row.viewed')
                command('POST', session+'/window/rect', {'width': 390, 'height': 844})
                assert js('return document.documentElement.scrollWidth <= window.innerWidth;')
                command('POST', session+'/window/rect', {'width': 1440, 'height': 900})
            click('section[aria-labelledby="link-state"] button.pf-v6-c-button')
            assert js('return location.pathname === "/secrets" && location.search === "?status=consumed";')
            assert js('return document.querySelector("#secret-filter").value === "consumed";')
            command('POST', session+'/back', {})
            wait_for(lambda: element('#link-state'), 'Back navigation did not restore the dashboard')
        if identities:
            clear_notifications()
            before = js('return [...document.querySelectorAll(".sigilo-metrics dd")].map(x => Number(x.textContent.replace(/[^0-9]/g, "")));')
            click('nav a[href="/secrets/new"]')
            field = wait_for(lambda: element('textarea#secret'), 'Creation route unavailable')
            sample = 'Contagem sintética do painel'
            command('POST', session+'/element/'+field+'/value', {'text': sample, 'value': list(sample)})
            click('button[type="submit"]')
            wait_for(lambda: element('input[aria-label="Secret link"]'), 'Active link was not created')
            click('nav a[href="/"]')
            wait_for(lambda: js('return Number(document.querySelectorAll(".sigilo-metrics dd")[2]?.textContent) === arguments[0];',
                                before[2] + 1), 'Active count did not increase')
            assert js('return document.querySelectorAll(".sigilo-chart svg circle").length >= 3;')
            # The arc is a stroked path. Dispatch at the element to avoid its unpainted center.
            js('document.querySelector(".sigilo-chart svg circle:nth-child(3)").dispatchEvent(new MouseEvent("click", {bubbles:true}));')
            assert js('return document.querySelector(".sigilo-legend-row.pendingViews").getAttribute("aria-pressed") === "true";')
            if screenshot:
                js('document.activeElement?.blur();')
                Path(screenshot).write_bytes(base64.b64decode(command('GET', session+'/screenshot')))
            click('section[aria-labelledby="link-state"] button.pf-v6-c-button')
            assert js('return location.search === "?status=active";')
            assert js('return !document.querySelector(arguments[0]);', 'input[aria-label="Secret link"]')
            click('button[title="Notifications"]')
            click('#sigilo-notifications button')
            click('button[aria-label="Notifications"]')
        click('nav a[href="/secrets/new"]')
        secret = wait_for(lambda: element('textarea#secret'), 'Authenticated creation form unavailable')
        if identities:
            assert js('return document.querySelector("#access").value === "public";')
        click('#access option[value="authenticated"]')
        assert js('return location.pathname === "/secrets/new" && !document.querySelector("#link-state");')
        text = 'fixture local confidencial — criação e revelação'
        command('POST', session+'/element/'+secret+'/value', {'text': text, 'value': list(text)})
        click('button[type="submit"]')
        link = wait_for(lambda: js('return document.querySelector(\'input[aria-label="Secret link"]\')?.value || null;'),
                        'Creation did not render a link')
        assert link.startswith(origin+'/s#') and text not in link
        if not identities:
            assert js('return document.querySelector("#statistics-title") === null;')

        if identities:
            click('button[title="Notifications"]')
            assert js('return document.querySelector("#sigilo-notifications").textContent.includes("Secret link created");')
            assert js('return Boolean(document.querySelector("#sigilo-notifications li[data-kind=success] time[datetime]"));')
            assert js('return !document.querySelector("#sigilo-notifications").textContent.includes(arguments[0]);', link)
            click('button[title="Notifications"]')
        click('nav a[href="/secrets"]')
        wait_for(lambda: js('return document.querySelector("section[aria-labelledby=own-links] tbody tr") !== null;'),
                 'The metadata list did not show a created link')
        assert js('return !document.querySelector("section[aria-labelledby=own-links]").innerText.includes(arguments[0]);', link)
        goto(origin+'/secrets')
        wait_for(lambda: element('#own-links'), 'Direct navigation to the list failed')
        assert js('return !document.querySelector("#secret");')

        goto(link)
        wait_for(lambda: js('return location.pathname === "/s" && !location.hash && document.querySelector("main button") !== null;'),
                 'Recipient did not strip the fragment and render an explicit reveal action')
        assert only_display_preferences_stored()
        if identities:
            first_tab = command('GET', session+'/window')
            command('POST', session+'/window/new', {'type': 'tab'})
            handles = command('GET', session+'/window/handles')
            idp_tab = next(handle for handle in handles if handle != first_tab)
            command('POST', session+'/window', {'handle': idp_tab})
            goto(os.environ['SIGILO_DEV_IDP_ORIGIN'] + '/realms/sigilo-dev/.well-known/openid-configuration')
            command('DELETE', session+'/cookie')
            command('DELETE', session+'/window')
            command('POST', session+'/window', {'handle': first_tab})
        command('DELETE', session+'/cookie')
        first_tab = command('GET', session+'/window')
        assert js('return !document.querySelector("main nav a");')
        click('.sigilo-recipient-primary')
        wait_for(lambda: element('.sigilo-recipient-signin'), 'The anonymous reveal did not explain the optional sign-in')
        assert js('return !document.querySelector(".sigilo-signin") && document.querySelector("[role=status]").textContent.includes("already used");')
        click('.sigilo-recipient-signin')
        wait_for(lambda: element('.sigilo-signin-options a[href="/auth/login-recipient/kc"]'), 'Recipient reveal did not offer sign-in')
        assert js('return Array.from(document.querySelectorAll(".sigilo-signin-options a")).every(a => a.target === "_blank" && a.rel.includes("noopener") && a.rel.includes("noreferrer") && !a.hash && !a.search);')
        click('.sigilo-signin-options a[href="/auth/login-recipient/kc"]')
        second_tab = wait_for(
            lambda: next((h for h in command('GET', session+'/window/handles') if h != first_tab), None),
            'Recipient login did not use a separate tab',
        )
        command('POST', session+'/window', {'handle': second_tab})
        wait_for(lambda: element('#username' if identities else 'button[value="receiver"]'),
                 'The provider page did not load in the new tab')
        assert js('return window.opener === null;')
        try:
            sign_in('receiver')
        except DriverError as error:
            if str(error) != 'no such window':
                raise
        wait_for(lambda: second_tab not in command('GET', session+'/window/handles'),
                 'The auxiliary sign-in tab did not close')
        command('POST', session+'/window', {'handle': first_tab})
        wait_for(lambda: js('return document.querySelector("textarea")?.value === arguments[0];', text),
                 'The original reveal did not resume after sign-in', 25)
        assert only_display_preferences_stored() and js('return !location.hash;')
        goto(link)
        wait_for(lambda: js('return !location.hash && !document.querySelector("textarea") && document.querySelector("main button") !== null;'),
                 'Reopening the link did not discard the previous view')
        click('main button')
        wait_for(lambda: js('return document.querySelector("#recipient-title").textContent === "Could not open the link" && !document.querySelector("textarea");'),
                 'A repeated reveal did not reach the unavailable state')
        assert js('return !document.querySelector(".sigilo-signin, .sigilo-recipient-signin, .sigilo-recipient-primary");')
        command('DELETE', session+'/cookie')
        goto(link)
        click('.sigilo-recipient-primary')
        wait_for(lambda: element('.sigilo-recipient-signin'), 'An anonymous replay did not show the unavailable message')
        assert js('return !document.querySelector(".sigilo-signin, textarea") && document.querySelector("[role=status]").textContent.includes("already used");')
        if identities:
            print('Firefox dev: rotas, gráfico com dois estados, filtro, tema persistente, navegação recolhida, menu de conta e notificações verificados.')
        print('Firefox: cifra no browser, remoção do fragmento, SSO em aba separada, retoma sem novo clique e recusa de repetição.')
        if identities and os.environ.get('SIGILO_DEV_TEST_PUBLIC') == '1':
            # Clear the provider's session before switching from the recipient back to the creator.
            goto(os.environ['SIGILO_DEV_IDP_ORIGIN'] + '/realms/sigilo-dev/.well-known/openid-configuration')
            command('DELETE', session+'/cookie')
            goto(origin+'/auth/login/kc')
            sign_in('sender')
            click('nav a[href="/secrets/new"]')
            secret = wait_for(lambda: element('textarea#secret'), 'Public creation form unavailable')
            click('#access option[value="public"]')
            assert js('return document.querySelector("#access").value === "public";')
            text = 'fixture de uso único sem sessão'
            command('POST', session+'/element/'+secret+'/value', {'text': text, 'value': list(text)})
            click('button[type="submit"]')
            public_link = wait_for(lambda: js('return document.querySelector(arguments[0])?.value;', 'input[aria-label="Secret link"]'),
                                   'Creation did not render a public link')
            assert public_link.startswith(origin+'/s#')
            command('DELETE', session+'/cookie')
            public_path = origin + '/s'
            assert command('POST', session+'/execute/async', {'args': [], 'script': '''
                const done = arguments[0];
                Promise.all([
                    fetch('/api/v1/me', {cache: 'no-store'}),
                    fetch('/api/v1/secrets', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'}),
                    fetch('/s', {method: 'HEAD', cache: 'no-store'})
                ]).then(responses => done(responses.map(response => response.status))).catch(() => done([]));
            '''}) == [401, 401, 200]
            goto(public_link)
            wait_for(lambda: js('return location.href === arguments[0] && document.querySelector("main button");', public_path),
                     'The public page did not remove the fragment')
            assert js('return !document.querySelector("textarea");')
            click('main button')
            wait_for(lambda: js('return document.querySelector("textarea")?.value === arguments[0];', text),
                     'Public reveal without a session failed')
            goto(public_link)
            wait_for(lambda: js('return location.href === arguments[0] && !document.querySelector("textarea");', public_path),
                     'Public content survived reload')
            click('main button')
            wait_for(lambda: element('.sigilo-recipient-signin'), 'Repeated public reveal did not show the unavailable message')
            assert js('return !document.querySelector(".sigilo-signin, textarea") && document.querySelector("[role=status]").textContent.includes("already used");')
            click('.sigilo-recipient-signin')
            click('.sigilo-signin-card button')
            wait_for(lambda: element('.sigilo-recipient-signin'), 'Cancel did not return to the unavailable message')
            assert js('return !document.querySelector("main nav a, textarea, .sigilo-recipient-primary");')
            print('Firefox dev: criação requer sessão, destinatário anónimo revela uma única vez e HEAD preserva o link.')

        if os.environ.get('SIGILO_TEST_G4') == '1':
            goto(origin+'/auth/login/kc')
            click('button[value="sender"]')
            click('nav a[href="/secrets/new"]')
            secret = wait_for(lambda: element('textarea#secret'), 'Public creation form unavailable')
            js('document.querySelector("#access").value = "public";')
            command('POST', session+'/element/'+secret+'/value', {'text': text, 'value': list(text)})
            click('button[type="submit"]')
            link = wait_for(lambda: js('return document.querySelector(\'input[aria-label="Secret link"]\')?.value || null;'),
                            'Creation did not render a public link')
            result = cli(directory, origin, 'consume', link.encode())
            assert result.returncode == 0 and result.stdout == text.encode()

            result = cli(directory, origin, 'create', text.encode(), '-public', '-bearer-file', directory/'cli.pat')
            assert result.returncode == 0
            goto(result.stdout.decode().strip())
            wait_for(lambda: js('return !location.hash && document.querySelector("main button") !== null;'),
                     'Browser did not accept the CLI link')
            click('main button')
            wait_for(lambda: js('return document.querySelector("textarea")?.value === arguments[0];', text),
                     'Browser could not decrypt the CLI secret')
            assert not js('return location.hash;')

            for role in ('admin', 'auditor'):
                goto(origin+'/auth/login/kc')
                click(f'button[value="{role}"]')
                click('nav a[href="/statistics"]')
                wait_for(lambda: js('return document.querySelector("#statistics-title")?.textContent === "Audit period";'),
                         'Authorized statistics panel unavailable')
                wait_for(lambda: js('return document.querySelectorAll("section[aria-labelledby=statistics-title] dl dd").length === 4;'),
                         'Statistics counters unavailable')
                assert js('return !document.querySelector("section[aria-labelledby=statistics-title]").innerText.includes(arguments[0]);', text)
            print('Firefox: interoperabilidade Web Crypto–sigiloctl nos dois sentidos e painel por papel verificados.')

    finally:
        if session is not None:
            try:
                command('DELETE', session)
            except (DriverError, OSError):
                pass
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
