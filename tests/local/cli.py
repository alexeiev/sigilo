"""Run sigiloctl with pipes and short-lived synthetic credentials."""
from pathlib import Path
import subprocess


def cli_command(directory, origin, operation, *options):
    root = Path(__file__).resolve().parents[2]
    return [root / '.build/bin/sigiloctl', operation, '-origin', origin,
            '-ca-file', directory / 'ca.crt', '-pipe-output', *options]


def cli(directory, origin, operation, data, *options):
    return subprocess.run(cli_command(directory, origin, operation, *options),
                          input=data, capture_output=True, timeout=12)


if __name__ == '__main__':
    from auth import Browser, origin, temporary

    client = Browser()
    assert client.sign_in() == '/#'
    status, issued, _ = client.mutate('POST', '/api/v1/tokens',
                                     {'scopes': ['secrets:create'], 'ttl_seconds': 300})
    assert status == 201
    credential = temporary / 'cli.pat'
    credential.write_text(issued['pat'])

    content = 'fixture local sigiloctl 🧪\n'.encode()
    created = cli(temporary, origin, 'create', content, '-public', '-bearer-file', credential)
    assert created.returncode == 0 and not created.stderr and content not in created.stdout
    assert created.stdout.startswith((origin + '/s#').encode())
    wrong_origin = cli(temporary, origin, 'consume', created.stdout.replace(b'https:', b'http:'))
    assert wrong_origin.returncode == 1 and not wrong_origin.stdout
    # Redirection to a regular file must fail without using up the link.
    with (temporary / 'blocked-output').open('wb') as stdout:
        blocked = subprocess.run(cli_command(temporary, origin, 'consume'), input=created.stdout,
                                 stdout=stdout, stderr=subprocess.PIPE, timeout=12)
        assert blocked.returncode == 1
    assert (temporary / 'blocked-output').stat().st_size == 0
    decoded = cli(temporary, origin, 'consume', created.stdout)
    assert decoded.returncode == 0 and decoded.stdout == content and not decoded.stderr
    replayed = cli(temporary, origin, 'consume', created.stdout)
    assert replayed.returncode == 1 and not replayed.stdout and b'HTTP 404' in replayed.stderr
    assert created.stdout.strip() not in replayed.stderr
    print('G4: sigiloctl cifrou por stdin, revelou uma vez, bloqueou a repetição e recusou saída em arquivo.')
