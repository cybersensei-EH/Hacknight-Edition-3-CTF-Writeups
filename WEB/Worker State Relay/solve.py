#!/usr/bin/env python3
"""Replay the bounded PHP2Shell-inspired state machine; local targets only."""
import argparse, http.cookiejar, json
from urllib.parse import urlparse
from urllib.request import build_opener, HTTPCookieProcessor, Request

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--url',default='http://127.0.0.1:8080'); a=p.parse_args()
    u=urlparse(a.url)
    if u.scheme!='http' or u.hostname not in {'127.0.0.1','localhost','::1'} or u.username or u.password: raise SystemExit('Refusing non-loopback target; local simulator tests only.')
    base=a.url.rstrip('/'); op=build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def post(obj):
        req=Request(base+'/api/step',data=json.dumps(obj).encode(),headers={'Content-Type':'application/json'},method='POST')
        with op.open(req,timeout=5) as r: return json.loads(r.read())
    steps=[
      {'action':'publish','record_id':'request-A','worker_id':'worker-02'},
      {'action':'exceptional_end','record_id':'request-A','worker_id':'worker-02'},
      {'action':'release_boundary','request_id':'request-A','worker_id':'worker-02'},
      {'action':'consume_preinit','record_id':'request-B','worker_id':'worker-02','consumer':'preinit-diagnostic'}]
    result=None
    for i,step in enumerate(steps,1):
        result=post(step)
        if not result.get('ok'): raise SystemExit(f'Step {i} rejected: {result}')
        print(f'[+] Stage {i}: {result.get("stage")}')
    if not result.get('flag','').startswith('sensei{'): raise SystemExit('No global flag in final simulator response.')
    print('[+] Flag:',result['flag'])
if __name__=='__main__': main()
