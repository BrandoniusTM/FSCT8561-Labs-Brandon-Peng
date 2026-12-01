"""Generate fresh local-only TLS, MFA, and symmetric-encryption configuration."""
import argparse
import datetime
import getpass
import json
import os
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
import config
from security import new_totp_secret, password_record


def write_private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def initialize(password, force=False):
    config.BASE.mkdir(parents=True, exist_ok=True)
    files = (config.CERT, config.PRIVATE_KEY, config.FERNET_KEY, config.ACCOUNT)
    if any(x.exists() for x in files) and not force:
        raise FileExistsError('Lab config exists. Back it up first or use --force to replace it.')
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),
                          x509.IPAddress(__import__('ipaddress').ip_address('127.0.0.1'))]), critical=False)
            .sign(key, hashes.SHA256()))
    write_private(config.PRIVATE_KEY, key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()))
    config.CERT.write_bytes(cert.public_bytes(Encoding.PEM))
    write_private(config.FERNET_KEY, Fernet.generate_key() + b'\n')
    secret = new_totp_secret()
    record = {'username': config.USERNAME, 'role': 'analyst', 'password': password_record(password), 'totp_secret': secret}
    write_private(config.ACCOUNT, json.dumps(record, indent=2).encode())
    config.RECEIVED.mkdir(parents=True, exist_ok=True)
    return secret

if __name__ == '__main__':
    p=argparse.ArgumentParser(description='Set up local test account/certificate/key')
    p.add_argument('--force', action='store_true', help='Replace all local keys and account (invalidates old credentials)')
    args=p.parse_args()
    pw=getpass.getpass('Create LOCAL TEST password (12+ characters): ')
    if len(pw)<12:
        raise SystemExit('Use at least 12 characters.')
    secret=initialize(pw, force=args.force)
    print('Setup complete. Username:', config.USERNAME)
    print('TOTP authenticator secret (shown once; do NOT submit):', secret)
    print('Configure your authenticator app with this secret, then keep account.json and shared_evidence.key private.')
