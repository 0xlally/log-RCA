"""Replay labeled syslog fixtures through a real Wazuh Agent. No account changes."""
import argparse
import json
from pathlib import Path
import secrets
import subprocess
import time
from urllib.request import Request, urlopen

from bootstrap import container
from dashboard import dashboard, indexer

HERE = Path(__file__).resolve().parent
RUNTIME = HERE / 'runtime'


def main(require_ai):
    user = 'rcatest' + secrets.token_hex(4)
    print('Replay identity:', user, flush=True)
    endpoint = container('ssh-endpoint')
    if not endpoint:
        raise RuntimeError('Missing lab endpoint')
    token = (RUNTIME/'investigation-data/access-token').read_text().strip()
    port = json.loads((RUNTIME/'compose.json').read_text())['services']['investigation']['ports'][0]['published']
    request = Request(f'http://127.0.0.1:{port}/api/cases', headers={'Authorization':'Bearer '+token})

    def emit(program, line):
        subprocess.run(['docker','exec',endpoint,'logger','-p','authpriv.info','-t',program,'--',line],check=True)
        time.sleep(0.4)

    emit('useradd', f'new user: name={user}, UID=1705, GID=1705, home=/home/{user}, shell=/bin/sh')
    for i in range(5):
        emit('sshd', f'Failed password for {user} from 192.0.2.73 port {41000+i} ssh2')
    emit('sshd', f'Accepted password for {user} from 192.0.2.73 port 41100 ssh2')
    emit('usermod', f"add '{user}' to group 'sudo'")
    emit('sudo', f'{user} : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id')
    # The only test file is in an isolated lab fixture directory, outside /etc.
    fixture = '/opt/rca-fixture/'+user+'.conf'
    subprocess.run(['docker','exec',endpoint,'touch',fixture],check=True)
    required = {'created','success','group_grant','sudo_root','config_change'}
    deadline = time.monotonic()+300
    latest = None
    while time.monotonic() < deadline:
        with urlopen(request, timeout=8) as response:
            cases = json.load(response)['cases']
        found = {c['event']['outcome']:c for c in cases if c['event']['user']==user or c['event'].get('path')==fixture}
        state = {k:(v['state'],v['report'].get('analysis_mode')) for k,v in found.items()}
        if state != latest:
            print(state,flush=True)
            latest = state
        if required <= found.keys() and all(found[k]['state']=='review' for k in required):
            docs = indexer('GET','/wazuh-investigations-1/_search',
                           {'query':{'ids':{'values':[found[k]['id'] for k in required]}}})
            native = {x['_id']:x['_source'] for x in docs['hits']['hits']}
            if all(native.get(found[k]['id'],{}).get('updated') == found[k]['updated'] for k in required):
                break
        time.sleep(3)
    else:
        raise RuntimeError('Missing report or writeback, inspect Agent and Integrator logs')
    report = found['sudo_root']['report']
    kinds = {e['outcome'] for e in report['evidence'] if e.get('index_ref')}
    if not {'created','success','group_grant'} <= kinds or found['success']['report']['failure_count'] != 5:
        raise RuntimeError(f'Archive evidence incomplete: {kinds}')
    if require_ai and not all(v['report'].get('agent_steps') and v['report'].get('analysis_mode','').startswith('deepseek-')
                              for v in found.values()):
        raise RuntimeError('DeepSeek tool review missing')
    saved = dashboard('GET','/api/saved_objects/dashboard/login-triage')
    result = {'fixture':user, 'dashboard':saved['id'], 'timeline':report['timeline'],
              'cases':{k:{'id':v['id'], 'mode':v['report'].get('analysis_mode'),
                          'tokens':v['report'].get('tokens',0)} for k,v in found.items()}}
    (RUNTIME/'last-verification.json').write_text(json.dumps(result,indent=2,ensure_ascii=False), encoding='utf-8')
    print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--require-ai', action='store_true')
    main(parser.parse_args().require_ai)
