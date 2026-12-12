"""Finish Wazuh lab setup after containers are running."""
import json
from pathlib import Path
import subprocess
import time

HERE = Path(__file__).resolve().parent
COMPOSE = ['docker', 'compose', '-f', str(HERE/'runtime/compose.json')]


def container(service):
    return subprocess.check_output(COMPOSE+['ps','-q',service], text=True).strip()


def security(path, payload):
    command = ['docker','exec','-i',container('wazuh.indexer'),'curl','--silent','--show-error','--fail',
               '--cacert','/usr/share/wazuh-indexer/config/certs/root-ca.pem',
               '--cert','/usr/share/wazuh-indexer/config/certs/admin.pem',
               '--key','/usr/share/wazuh-indexer/config/certs/admin-key.pem',
               '-X','PUT','-H','Content-Type: application/json','https://wazuh.indexer:9200/_plugins/_security/api/'+path,'-d','@-']
    return subprocess.run(command,input=json.dumps(payload), text=True, capture_output=True,check=True).stdout


def main():
    credentials = json.loads((HERE/'runtime/credentials.json').read_text())
    manager = container('wazuh.manager')
    integration = '/var/ossec/integrations/custom-login-triage'
    stat = subprocess.run(['docker','exec',manager,'stat','-c','%Y',integration], capture_output=True,text=True)
    install = stat.returncode != 0 or stat.stdout.strip() == '0'
    rules_changed = False
    for kind in ('decoders', 'rules'):
        path = HERE.parent / 'integrations' / ('rca_' + kind + '.xml')
        target = '/var/ossec/etc/' + kind + '/' + path.name
        current = subprocess.run(['docker', 'exec', manager, 'cat', target], capture_output=True)
        if current.stdout != path.read_bytes():
            subprocess.run(['docker', 'cp', str(path), manager+':'+target], check=True)
            subprocess.run(['docker', 'exec', manager, 'chown', 'root:wazuh', target], check=True)
            rules_changed = True
    subprocess.run(['docker', 'exec', manager, '/var/ossec/bin/wazuh-analysisd', '-t'], check=True)
    for source, target in ((HERE.parent/'integrations/custom-login-triage','/var/ossec/integrations/custom-login-triage'),
                           (HERE/'runtime/login-triage.json','/var/ossec/etc/login-triage.json')):
        subprocess.run(['docker','cp',str(source),manager+':'+target],check=True)
    subprocess.run(['docker','exec',manager,'bash','-c',
        'chown root:wazuh /var/ossec/integrations/custom-login-triage /var/ossec/etc/login-triage.json && chmod 750 /var/ossec/integrations/custom-login-triage && chmod 640 /var/ossec/etc/login-triage.json && install -d -o wazuh -g wazuh -m 750 /var/ossec/queue/login-triage'],check=True)
    # Reproducible source archives can have epoch mtimes, which integratord treats as missing.
    subprocess.run(['docker','exec',manager,'touch',integration],check=True)
    subprocess.run(['docker','cp',str(HERE/'runtime/stack/config/wazuh_cluster/wazuh_manager.conf'),manager+':/tmp/login-poc-manager.conf'],check=True)
    update_config = '''from pathlib import Path
source=Path('/tmp/login-poc-manager.conf').read_bytes()
target=Path('/var/ossec/etc/ossec.conf')
changed=source!=target.read_bytes()
if changed: target.write_bytes(source)
print('Manager config changed:', int(changed))
'''
    config_result = subprocess.run(['docker','exec','-i',manager,'/var/ossec/framework/python/bin/python3','-'],input=update_config,text=True,check=True,capture_output=True)
    print(config_result.stdout)
    for _ in range(30):
        try:
            security('roles/triage_archives', {'cluster_permissions':['cluster_composite_ops_ro'],
                'index_permissions':[{'index_patterns':['wazuh-archives-*'], 'allowed_actions':['read']},
                                     {'index_patterns':['wazuh-investigations-*'], 'allowed_actions':['read','write']}], 'tenant_permissions':[]})
            break
        except subprocess.CalledProcessError:
            time.sleep(2)
    else:
        raise RuntimeError('Indexer security API did not become ready')
    security('internalusers/triage_reader', {'password':credentials['reader'],'backend_roles':[]})
    security('rolesmapping/triage_archives', {'users':['triage_reader'],'backend_roles':[],'hosts':[]})
    # The official manager image generates Filebeat config on first start.
    script = '''from pathlib import Path
p=Path('/etc/filebeat/filebeat.yml')
s=p.read_text()
import re
s,n=re.subn(r'(archives:\\s*\\n\\s*enabled:)\\s*false', r'\\1 true', s)
p.write_text(s)
print('Archive setting updated:',n)
'''
    changed = subprocess.run(['docker','exec','-i',container('wazuh.manager'),'/var/ossec/framework/python/bin/python3','-'],input=script,text=True,check=True,capture_output=True)
    print(changed.stdout)
    subprocess.run(['docker','exec',container('wazuh.manager'),'filebeat','test','config'],check=True)
    if install or rules_changed or 'updated: 1' in changed.stdout or 'changed: 1' in config_result.stdout:
        subprocess.run(COMPOSE+['restart','--no-deps','wazuh.manager'],check=True)
    # Wait for manager initialization and the dedicated agent's connection.
    for _ in range(60):
        result = subprocess.run(['docker','exec',container('wazuh.manager'),'/var/ossec/bin/agent_control','-l'],text=True,capture_output=True)
        if result.returncode==0 and any('linux-ssh-poc' in line and line.endswith(', Active') for line in result.stdout.splitlines()):
            print(result.stdout)
            break
        time.sleep(2)
    else:
        raise RuntimeError('Dedicated Agent did not connect to Manager')
    print('Configured archive reads, investigation-index writes and archive indexing.')


if __name__ == '__main__':
    main()
