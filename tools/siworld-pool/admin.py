"""Serve the SIWORLD pool operator interface behind its HTTPS reverse proxy."""
import argparse
import base64
from contextlib import closing
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from urllib.parse import urlsplit

from fees import FeeConflict, change_fee, current_fee, ensure_fee_schema


PAGE_SIZE = 50
ACTIVITY_WINDOW = 600
BODY_LIMIT = 4096
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
       "img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
WORKERS_JOIN = "FROM workers w LEFT JOIN worker_activity a ON a.address = w.address"


def read_file(path, limit, *, private=False):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o022):
            raise ValueError('admin input must be an owner-controlled regular file')
        if private and info.st_mode & 0o077:
            raise ValueError('admin password hash file must be owner-only')
        data = source.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError('admin input file is empty or oversized')
    return data


def ledger_path(directory):
    info = directory.lstat()
    if (not directory.is_absolute() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('ledger directory must be absolute, owner-controlled and mode 0700')
    path = directory / 'pool.sqlite3'
    try:
        info = path.lstat()
    except FileNotFoundError as error:
        raise ValueError('pool ledger must already exist') from error
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o022):
        raise ValueError('pool ledger must be an owner-controlled regular file')
    return path


def check_ledger(db):
    try:
        chain = db.execute('SELECT network, genesis FROM chain WHERE singleton = 1').fetchone()
        db.execute('SELECT address, seq FROM shares LIMIT 0')
        db.execute(f'SELECT w.address, a.last_job, a.last_share {WORKERS_JOIN} LIMIT 0')
    except sqlite3.Error as error:
        raise ValueError('pool ledger schema is unavailable') from error
    if not chain or not all(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value)
                            and int(value, 16) for value in chain):
        raise ValueError('pool ledger chain pin is missing or invalid')


def status(db, page):
    now = int(time.time())
    cutoff = now - ACTIVITY_WINDOW
    with db:
        db.execute('BEGIN')
        fee = current_fee(db)
        total, active = db.execute(f'''
            SELECT COUNT(*), COUNT(CASE WHEN a.last_job BETWEEN ? AND ?
                                          OR a.last_share BETWEEN ? AND ? THEN 1 END)
            {WORKERS_JOIN}
        ''', (cutoff, now, cutoff, now)).fetchone()
        offset = (page - 1) * PAGE_SIZE
        rows = db.execute(f'''
            SELECT page.address, page.last_job, page.last_share,
                   (SELECT COUNT(*) FROM shares WHERE shares.address = page.address)
            FROM (
                SELECT w.address, a.last_job, a.last_share,
                       MAX(COALESCE(a.last_job, 0), COALESCE(a.last_share, 0)) AS last_seen
                {WORKERS_JOIN}
                ORDER BY last_seen DESC, w.address
                LIMIT ? OFFSET ?
            ) AS page
            ORDER BY page.last_seen DESC, page.address
        ''', (PAGE_SIZE, offset)).fetchall() if offset < total else []

    miners = []
    for address, last_job, last_share, share_count in rows:
        state = 'unknown' if last_job is None and last_share is None else 'inactive'
        if any(cutoff <= seen <= now for seen in (last_job, last_share) if seen is not None):
            state = 'active'
        miners.append({
            'id': hashlib.sha256(address.encode()).hexdigest(), 'address': address[:12] + '…' + address[-10:],
            'last_job_at': last_job, 'last_share_at': last_share, 'share_count': share_count, 'status': state,
        })
    return {'fee': fee, 'server_time': now, 'activity_window_seconds': ACTIVITY_WINDOW,
            'counts': {'total': total, 'active': active}, 'miners': miners, 'page': page, 'page_size': PAGE_SIZE}


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate JSON member')
    return obj


class AdminHandler(BaseHTTPRequestHandler):
    server_version = 'SIWORLD Admin'
    sys_version = ''

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *_args):
        pass

    def authorized(self):
        headers = self.headers.get_all('Authorization', [])
        if len(headers) == 1 and len(headers[0]) <= 256:
            scheme, _, token = headers[0].partition(' ')
            if scheme.lower() == 'basic':
                try:
                    username, separator, password = base64.b64decode(token, validate=True).partition(b':')
                except ValueError:
                    pass
                else:
                    valid_user = hmac.compare_digest(username, b'operator')
                    valid_password = hmac.compare_digest(hashlib.sha256(password).digest(), self.server.password_hash)
                    if separator and valid_user and valid_password:
                        return True
        self.reply(401, {'error': 'authentication_required'},
                   extra={'WWW-Authenticate': 'Basic realm="SIWORLD pool operator", charset="UTF-8"'})
        return False

    def reply(self, status_code, data, content_type='application/json', extra=None):
        body = json.dumps(data, separators=(',', ':')).encode() if content_type == 'application/json' else data
        try:
            self.send_response(status_code)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Security-Policy', CSP)
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            if extra:
                for name, value in extra.items():
                    self.send_header(name, value)
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)
        except OSError:
            pass

    def method_not_allowed(self):
        allowed = 'POST' if self.path == '/admin/api/fee' else 'GET'
        self.reply(405, {'error': 'method_not_allowed'}, extra={'Allow': allowed})

    do_HEAD = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_CONNECT = do_TRACE = method_not_allowed

    def send_error(self, code, _message=None, _explain=None):
        if code == 501 and self.command:
            self.method_not_allowed()
        else:
            self.reply(code, {'error': 'invalid_http_request'})

    def do_GET(self):
        path, _, query = self.path.partition('?')
        if path == '/admin/api/fee':
            self.method_not_allowed()
            return
        if path not in ('/v1/fee', '/admin', '/admin/', '/admin/api/status'):
            self.reply(404, {'error': 'not_found'})
            return
        if path != '/v1/fee' and not self.authorized():
            return
        try:
            if path == '/v1/fee' and not query:
                self.reply(200, {'bps': current_fee(self.server.db)['bps']})
            elif path in ('/admin', '/admin/') and not query:
                self.reply(200, self.server.html, 'text/html; charset=utf-8')
            elif path == '/admin/api/status':
                if query and not re.fullmatch(r'page=[1-9][0-9]{0,15}', query):
                    self.reply(400, {'error': 'invalid_page'})
                else:
                    self.reply(200, status(self.server.db, int(query[5:]) if query else 1))
            else:
                self.reply(400, {'error': 'invalid_query'})
        except sqlite3.Error:
            self.reply(503, {'error': 'storage_unavailable'})

    def do_POST(self):
        if self.path != '/admin/api/fee':
            self.method_not_allowed()
            return
        if not self.authorized():
            return
        origin = self.headers.get_all('Origin', [])
        if self.headers.get_all('X-SIWORLD-Admin') != ['1'] or origin not in ([], [self.server.origin]):
            self.reply(403, {'error': 'invalid_origin_or_write_header'})
            return
        if (len(self.headers.get_all('Content-Type', [])) != 1
                or self.headers.get_content_type() != 'application/json'):
            self.reply(415, {'error': 'expected_json'})
            return
        lengths = self.headers.get_all('Content-Length', [])
        if (self.headers.get_all('Transfer-Encoding') or len(lengths) != 1
                or not re.fullmatch(r'[1-9][0-9]{0,3}', lengths[0]) or int(lengths[0]) > BODY_LIMIT):
            self.reply(400, {'error': 'invalid_body_length'})
            return
        try:
            body = self.rfile.read(int(lengths[0]))
            if len(body) != int(lengths[0]):
                raise ValueError('short body')
            data = json.loads(body.decode('utf-8'), object_pairs_hook=unique_object)
            if (not isinstance(data, dict) or data.keys() != {'bps', 'expected_revision'}
                    or any(type(value) is not int for value in data.values())):
                raise ValueError('invalid fee request')
            fee = change_fee(self.server.db, data['bps'], data['expected_revision'])
        except FeeConflict:
            self.reply(409, {'error': 'fee_conflict'})
        except (ValueError, RecursionError):
            self.reply(400, {'error': 'invalid_fee_request'})
        except OSError:
            self.reply(400, {'error': 'invalid_body'})
        except sqlite3.Error:
            self.reply(503, {'error': 'storage_unavailable'})
        else:
            self.reply(200, {'fee': fee})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--html-file', type=Path, required=True)
    parser.add_argument('--password-hash-file', type=Path, required=True)
    parser.add_argument('--origin', required=True)
    parser.add_argument('--port', type=int, default=3836)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        origin = urlsplit(args.origin)
        if (origin.scheme != 'https' or not origin.hostname or origin.port == 0 or origin.username is not None
                or origin.path or origin.query or origin.fragment or not 0 <= args.port <= 65535):
            raise ValueError('invalid HTTPS origin or listen port')
        password_hash = read_file(args.password_hash_file, 65, private=True)
        if not re.fullmatch(rb'[0-9a-f]{64}\n?', password_hash):
            raise ValueError('expected a SHA-256 password hash in lowercase hex')
        html = read_file(args.html_file, 1024 * 1024)
        path = ledger_path(args.directory)
        with closing(sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, timeout=2)) as db:
            check_ledger(db)
            ensure_fee_schema(db)
            with HTTPServer(('127.0.0.1', args.port), AdminHandler) as server:
                server.password_hash = bytes.fromhex(password_hash.decode('ascii'))
                server.origin = args.origin
                server.html = html
                server.db = db
                print(f'SIWORLD admin listening at http://127.0.0.1:{server.server_port}', flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
