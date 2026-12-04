#!/usr/bin/env python3
"""Solve only the bounded Untrusted Flight simulator; refuses non-loopback URLs."""
import argparse, http.cookiejar, json
from urllib.parse import urlparse
from urllib.request import build_opener, HTTPCookieProcessor, Request


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--url', default='http://127.0.0.1:8080')
    a = p.parse_args()
    u = urlparse(a.url)
    if u.scheme != 'http' or u.hostname not in {'127.0.0.1', 'localhost', '::1'} or u.username or u.password:
        raise SystemExit('Refusing non-loopback target; local simulator tests only.')
    base = a.url.rstrip('/')
    op = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def call(path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = Request(base + path, data=data, headers={'Content-Type':'application/json'}, method='GET' if payload is None else 'POST')
        with op.open(req, timeout=5) as r: return json.loads(r.read())
    manifest = call('/api/manifest')
    call('/api/probe', {'entry':'function_endpoint','identity':'anonymous'})
    call('/api/dispatch', {'frame':'FRM-90E2','action':'ACT-8D44'})
    call('/api/audit', {'ordering':'boundary_before_authorization'})
    result = call('/api/claim', {'receipt':'finalize'})
    if not result.get('ok') or not result.get('flag','').startswith('sensei{'):
        raise SystemExit('Simulator did not accept the intended fixed sequence.')
    print(f"[+] Manifest records: {len(manifest.get('frames', [])) + len(manifest.get('actions', []))}")
    print('[+] Flag:', result['flag'])

if __name__ == '__main__': main()
