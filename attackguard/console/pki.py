"""Private certificate authority for the console and its agents (mutual TLS).

The console owns a CA. It signs its own server certificate and one client certificate per agent.
Agents create their own private key; only a certificate signing request leaves the machine.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import uuid
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

AGENT_CERT_DAYS = 365
SERVER_CERT_DAYS = 825
CA_DAYS = 3650


def _now():
    return datetime.now(timezone.utc)


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def cert_pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def load_cert(pem):
    return x509.load_pem_x509_certificate(pem if isinstance(pem, bytes) else pem.encode())


def load_key(pem):
    return serialization.load_pem_private_key(pem if isinstance(pem, bytes) else pem.encode(), password=None)


def fingerprint(cert_or_pem):
    """SHA-256 of the DER certificate, hex."""
    c = load_cert(cert_or_pem) if isinstance(cert_or_pem, (bytes, str)) else cert_or_pem
    return hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()


def write_private(path, data):
    """Write a secret file readable only by the owner (admins/root)."""
    if os.path.exists(path):
        os.remove(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def create_ca(org="AttackGuard Console"):
    key = new_key()
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                      x509.NameAttribute(NameOID.COMMON_NAME, f"{org} CA {uuid.uuid4().hex[:8]}")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - timedelta(minutes=5)).not_valid_after(_now() + timedelta(days=CA_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def _leaf(ca_key, ca_cert, public_key, cn, days, server_names=None):
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(ca_cert.subject).public_key(public_key).serial_number(x509.random_serial_number())
         .not_valid_before(_now() - timedelta(minutes=5)).not_valid_after(_now() + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if server_names:
        alt = []
        for n in server_names:
            try:
                alt.append(x509.IPAddress(ipaddress.ip_address(n)))
            except ValueError:
                alt.append(x509.DNSName(n))
        b = (b.add_extension(x509.SubjectAlternativeName(alt), critical=False)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    else:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    return b.sign(ca_key, hashes.SHA256())


def server_cert(ca_key, ca_cert, names):
    key = new_key()
    return key, _leaf(ca_key, ca_cert, key.public_key(), names[0], SERVER_CERT_DAYS, server_names=names)


def make_csr(key, hostname):
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname[:64] or "agent")]))
            .sign(key, hashes.SHA256()))


def sign_agent_csr(ca_key, ca_cert, csr_pem, agent_id):
    """Issue a client certificate whose CN is the console-assigned agent id (never the requested name)."""
    csr = x509.load_pem_x509_csr(csr_pem.encode() if isinstance(csr_pem, str) else csr_pem)
    if not csr.is_signature_valid:
        raise ValueError("bad CSR signature")
    pub = csr.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.key_size < 256:
        raise ValueError("agent key must be EC P-256 or stronger")
    return _leaf(ca_key, ca_cert, pub, agent_id, AGENT_CERT_DAYS)


def serial_hex(cert):
    return format(cert.serial_number, "X")


def expires(cert):
    return cert.not_valid_after_utc


# ---------------------------------------------------------------- enrolment tokens
def pack_token(url, secret, ca_fp):
    """One string to paste on a new machine: console address + one-time secret + CA fingerprint."""
    raw = f"{url}|{secret}|{ca_fp}".encode()
    return "AG1." + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unpack_token(token):
    token = token.strip()
    if not token.startswith("AG1."):
        raise ValueError("not an AttackGuard enrolment token")
    b = token[4:]
    raw = base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)).decode()
    url, secret, fp = raw.split("|")
    if not url.startswith("https://") or len(fp) != 64:
        raise ValueError("malformed enrolment token")
    return url.rstrip("/"), secret, fp
