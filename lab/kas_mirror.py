"""Pinned local delivery of real KAS sources and upstream package snapshots.

No KAS code executes on the host. A short-lived lab CA preserves guest TLS
verification; its private key never enters the guest or public reports.
"""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import ssl
import subprocess
import tarfile
import threading
import urllib.parse
import time
import urllib.request

from lab.content_store import ContentStore, StoreIntegrityError

DOMAINS = ('raw.githubusercontent.com', 'api.github.com', 'github.com', 'bin.magitrickle.dev')
APPROVED_ASSET_HOSTS = ('github.com', 'bin.magitrickle.dev')


def load_sources(repository, revision):
    if not re.fullmatch('[a-f0-9]{40}', revision):
        raise ValueError('KAS source requires a full commit SHA')
    head = subprocess.check_output(['git', '-C', str(repository), 'rev-parse', 'HEAD']).decode().strip()
    if head != revision:
        raise ValueError('KAS checkout does not match the requested commit')
    archive = subprocess.check_output(['git', '-C', str(repository), 'archive', '--format=tar', revision], timeout=60)
    sources = {}
    # Read committed blobs in memory; never follow checkout symlinks or extract
    # untrusted PR files onto a host filesystem, and never source their scripts.
    with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
        for item in bundle:
            if item.isfile() and not item.name.startswith('/') and '..' not in item.name.split('/'):
                sources[item.name] = bundle.extractfile(item).read()
    if not sources.get('install.sh', b'').startswith(b'#!/bin/sh'):
        raise ValueError('actual KAS installer unavailable')
    return sources


def assets(cache, lock_path=None):
    lock_path = Path(lock_path) if lock_path else Path(__file__).with_name('kas-assets.lock.json')
    lock = json.loads(lock_path.read_text())
    store = ContentStore.from_env()
    routes = {}
    for record in lock['assets']:
        if 'fixture' in record:
            data = Path(__file__).parent.joinpath(record['fixture']).read_bytes()
        else:
            url = urllib.parse.urlsplit(record['fetch_url'])
            if url.scheme != 'https' or url.hostname not in APPROVED_ASSET_HOSTS:
                raise ValueError('unapproved pinned dependency origin')
            path = Path(cache) / record['filename']
            if path.is_symlink():
                raise ValueError('dependency cache symlink rejected')
            if not path.exists() and store is not None:
                try:
                    store.restore(record['sha256'], path)
                except StoreIntegrityError as error:
                    raise ValueError('dependency store integrity failure') from error
            if not path.exists():
                # Pinned origins intermittently answer 503 to runner IPs;
                # three bounded attempts before giving up (the digest check
                # below still rejects any wrong bytes unconditionally).
                # Every terminal failure names the URL, mirroring the
                # build_entware.fetch contract (run 43270179009 died on an
                # anonymous 404 that cost a manual bisect to attribute).
                for attempt in (1, 2, 3, 4, 5):
                    try:
                        with urllib.request.urlopen(record['fetch_url'], timeout=120) as response:
                            path.write_bytes(response.read())
                        break
                    except urllib.error.HTTPError as error:
                        if attempt == 5 or error.code not in (503, 502, 504):
                            raise ValueError(
                                'pinned KAS dependency fetch failed: HTTP %d: %s'
                                % (error.code, record['fetch_url'])) from error
                        time.sleep(min(15, 3 * attempt))
            data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != record['sha256']:
            raise ValueError('pinned KAS dependency digest mismatch')
        if 'fixture' not in record and store is not None:
            try:
                store.put_bytes(data, record['sha256'])
            except StoreIntegrityError as error:
                raise ValueError('dependency store integrity failure') from error
        url = urllib.parse.urlsplit(record['url'])
        routes[(url.scheme, url.hostname, url.path)] = data
    return routes


class KASMirror:
    def __init__(self, repository, revision, private, cache):
        self.sources = load_sources(repository, revision)
        self.routes = assets(cache)
        for path, data in self.sources.items():
            self.routes[('https', DOMAINS[0], '/saymer-alt/keenetic-auto-setup/' + revision + '/' + path)] = data
            self.routes[('https', DOMAINS[1], '/repos/saymer-alt/keenetic-auto-setup/contents/' + path + '?ref=' + revision)] = data
        self.private = Path(private) / 'tls'
        self.private.mkdir(mode=0o700)
        def openssl(*args):
            try:
                subprocess.run(['openssl', *args], cwd=self.private, check=True, capture_output=True)
            except FileNotFoundError:
                raise ValueError('laboratory TLS requires the openssl command') from None
            except subprocess.CalledProcessError:
                raise ValueError('laboratory TLS certificate generation failed') from None

        # Two-step issuance with lab-owned extension files. `req -x509` also
        # applies the distribution's [req] x509_extensions= section, so the
        # previous -addext form emitted basicConstraints and the SKI twice; the
        # duplicated CA extension made the chain unverifiable (OpenSSL error 20
        # on the host, curl 60 in the guest).
        (self.private / 'ca.ext').write_text('basicConstraints=critical,CA:TRUE\n'
            'keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n')
        openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key',
                '-out', 'ca.csr', '-subj', '/CN=Disposable QEMU laboratory CA')
        openssl('x509', '-req', '-in', 'ca.csr', '-signkey', 'ca.key', '-days', '2',
                '-extfile', 'ca.ext', '-out', 'ca.pem')
        (self.private / 'extensions').write_text('subjectAltName=' + ','.join('DNS:' + host for host in DOMAINS) +
            '\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
            'extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid,issuer\n')
        openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'server.key',
                '-out', 'server.csr', '-subj', '/CN=raw.githubusercontent.com')
        openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
                '-CAcreateserial', '-out', 'server.pem', '-days', '2', '-extfile', 'extensions')
        self._verify_chain()
        routes = self.routes

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                host = self.headers.get('Host', '').split(':', 1)[0].lower()
                data = routes.get(('https', host, self.path))
                if data is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Content-Type', 'application/octet-stream')
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.private / 'server.pem', self.private / 'server.key')
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def _verify_chain(self):
        """Fail closed on the host: never hand the guest a chain it cannot check."""
        def ok(*args):
            try:
                subprocess.run(['openssl', *args], cwd=self.private, check=True, capture_output=True)
            except (OSError, subprocess.CalledProcessError):
                return False
            return True
        if not ok('verify', '-CAfile', 'ca.pem', 'server.pem'):
            raise ValueError('laboratory CA chain self-test failed')
        if any(not ok('x509', '-in', 'server.pem', '-noout', '-checkhost', host) for host in DOMAINS):
            raise ValueError('laboratory TLS hostname self-test failed')

    @property
    def http_routes(self):
        return {(host, path): data for (scheme, host, path), data in self.routes.items() if scheme == 'http'}

    def __enter__(self):
        self.thread.start()
        return self.server.server_port

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
