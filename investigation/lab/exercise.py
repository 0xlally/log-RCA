"""Exercise the lab's dedicated SSH account and verify the complete pipeline."""
import json
from pathlib import Path
import subprocess
import time
from urllib.request import Request, urlopen
from datetime import datetime, timezone
from dashboard import indexer

HERE = Path(__file__).resolve().parent
COMPOSE = ['docker','compose','-f',str(HERE/'runtime/compose.json')]


def main():
    token = (HERE/'runtime/investigation-data/access-token').read_text().strip()
    started = datetime.now(timezone.utc).isoformat()
    client = subprocess.check_output(COMPOSE+['ps','-q','ssh-client'],text=True).strip()
    if not client:
        raise RuntimeError('Start the dedicated ssh-client service first')
    for _ in range(30):
        ready = subprocess.run(['docker','exec',client,'python3','-c',
            'import socket; socket.create_connection(("ssh-endpoint",22),timeout=2).close()'],capture_output=True)
        if ready.returncode==0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('SSH test endpoint did not become ready')
    ssh = ['ssh','-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile=/tmp/poc_known_hosts',
           '-o','PreferredAuthentications=password','-o','PubkeyAuthentication=no','-o','NumberOfPasswordPrompts=1',
           '-o','ConnectTimeout=5','poclogin@ssh-endpoint','echo POC_SSH_SUCCESS']
    subprocess.run(['docker','exec',client,'sh','-c',"umask 077; printf '%s' invalid-poc-test-password > /tmp/poc_wrong"],check=True)
    for number in range(5):
        result = subprocess.run(['docker','exec',client,'sshpass','-f','/tmp/poc_wrong',*ssh],capture_output=True,text=True)
        denied = result.returncode == 5 or (result.returncode == 255 and 'Permission denied (publickey,password).' in result.stderr)
        if not denied:
            raise RuntimeError(f'Expected one failed authentication, got {result.returncode}: '+result.stderr)
        print(f'Dedicated SSH test failure {number+1}/5 recorded')
    result = subprocess.run(['docker','exec',client,'sshpass','-f','/run/secrets/ssh_password',*ssh],capture_output=True,text=True,check=True)
    if 'POC_SSH_SUCCESS' not in result.stdout:
        raise RuntimeError('SSH command did not confirm login')
    print('Dedicated SSH login succeeded; waiting for Wazuh collection and indexing.')
    for _ in range(60):
        request = Request('http://127.0.0.1:8080/api/cases',headers={'Authorization':'Bearer '+token})
        with urlopen(request,timeout=5) as response:
            body = json.load(response)
        matches = [case for case in body['cases'] if case['event']['user']=='poclogin'
                   and case['updated']>=started and case['report'].get('matched') and case['state']=='review']
        if matches:
            case = matches[0]
            if case['report']['backend']!='indexer' or not all(x.get('index_ref') for x in case['report']['evidence'] if x['outcome']=='failure'):
                raise RuntimeError('Evidence was not retrieved from the real Indexer')
            current_failures = [x for x in case['report']['evidence'] if x['outcome']=='failure'
                                and datetime.fromisoformat(x['time'].replace('Z','+00:00')) >= datetime.fromisoformat(started)]
            if len(current_failures)<5:
                retry = Request('http://127.0.0.1:8080/api/cases/'+case['id']+'/retry',data=b'{}',
                                headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
                with urlopen(retry,timeout=5) as response:
                    response.read()
                time.sleep(3)
                continue
            native = indexer('GET','/wazuh-investigations-1/_search',{'query':{'ids':{'values':[case['id']]}}})
            if not native['hits']['hits'] or native['hits']['hits'][0]['_source']['updated'] != case['updated']:
                time.sleep(3)
                continue
            report = {'run_started':started,'run_failure_count':len(current_failures),
                      'case_id':case['id'],'host':case['event']['host_name'],
                      'agent_id':case['event']['host'],'failure_count':case['report']['failure_count'],
                      'backend':body['backend'],'rule_id':case['event']['raw'].get('rule',{}).get('id'),
                      'query_status':case['report']['query_status'],
                      'result_index':'wazuh-investigations-1',
                      'dashboard':'https://localhost:8443/app/dashboards#/view/login-triage',
                      'index_refs':[x['index_ref'] for x in case['report']['evidence'] if x.get('index_ref')],
                      'recommendations':case['report']['recommendations']}
            (HERE/'runtime/last-verification.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
            print(json.dumps(report,ensure_ascii=False,indent=2))
            return
        time.sleep(3)
    raise RuntimeError('No fully verified case after 180 seconds. Check Agent, Integrator, Filebeat and Indexer logs.')


if __name__=='__main__':
    main()
