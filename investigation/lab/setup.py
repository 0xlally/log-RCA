"""Prepare an isolated Wazuh Docker lab. Run with the host Python."""
import sys
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
APP = HERE.parent
RUNTIME = HERE / 'runtime'
VERSION = '4.14.5'


def linux_path(path):
    path = Path(path).resolve()
    if os.name == 'nt':
        return '/mnt/' + path.drive[0].lower() + path.as_posix()[2:]
    return str(path)


def linux(*args, **kwargs):
    command = ['wsl', '-d', 'kali-linux', '-u', 'root', '--', *args] if os.name == 'nt' else list(args)
    return subprocess.run(command, check=True, **kwargs)


def main():
    RUNTIME.mkdir(exist_ok=True)
    if os.name == 'posix':
        RUNTIME.chmod(0o700)
    vendor = RUNTIME / 'vendor'
    if not vendor.exists():
        subprocess.run(['git', 'clone', '--depth', '1', '--branch', 'v'+VERSION,
                        'https://github.com/wazuh/wazuh-docker.git', str(vendor)], check=True)
    stack = RUNTIME / 'stack'
    if not stack.exists():
        shutil.copytree(vendor / 'single-node', stack)
    secret_path = RUNTIME / 'credentials.json'
    if not secret_path.exists():
        generated = {key: secrets.token_urlsafe(24)+'Aa1!' for key in ('dashboard', 'api', 'reader', 'ssh')}
        generated['admin'] = '123456'
        secret_path.write_text(json.dumps(generated, indent=2))
    credentials = json.loads(secret_path.read_text())
    certs = stack / 'config/wazuh_indexer_ssl_certs'
    certs.mkdir(exist_ok=True)
    def openssl(*args):
        return linux('openssl', *args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if not (certs / 'root-ca.pem').exists():
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '365', '-subj', '/CN=Login-PoC-CA',
                '-keyout', linux_path(certs/'root-ca.key'), '-out', linux_path(certs/'root-ca.pem'))
    for name in ('wazuh.indexer', 'wazuh.manager', 'wazuh.dashboard', 'admin', 'triage.proxy'):
        if (certs / (name+'.pem')).exists():
            continue
        subject = '/C=US/L=California/O=Wazuh/OU=Wazuh/CN='+name
        openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', subject,
                '-keyout', linux_path(certs/(name+'-key.pem')), '-out', linux_path(certs/(name+'.csr')))
        extension = certs / (name+'.ext')
        extension.write_text('subjectAltName=DNS:'+name+',DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n')
        openssl('x509', '-req', '-in', linux_path(certs/(name+'.csr')), '-CA', linux_path(certs/'root-ca.pem'),
                '-CAkey', linux_path(certs/'root-ca.key'), '-CAcreateserial', '-days', '365',
                '-extfile', linux_path(extension), '-out', linux_path(certs/(name+'.pem')))
    shutil.copyfile(certs/'root-ca.pem', certs/'root-ca-manager.pem')
    def password_hash(password):
        result = linux('python3' if os.name == 'nt' else sys.executable, '-c', 'import bcrypt,sys; print(bcrypt.hashpw(sys.stdin.buffer.read(),bcrypt.gensalt()).decode())',
                       input=password.encode(), stdout=subprocess.PIPE)
        return result.stdout.decode().strip()
    users = '_meta:\n  type: internalusers\n  config_version: 2\n'
    for name, password in (('admin', credentials['admin']), ('kibanaserver', credentials['dashboard']),
                           ('triage_reader', credentials['reader'])):
        reserved = 'false' if name == 'triage_reader' else 'true'
        users += '\n'+name+':\n  hash: '+json.dumps(password_hash(password))+'\n  reserved: '+reserved+'\n'
        if name == 'admin':
            users += '  backend_roles: ["admin"]\n'
    (stack/'config/wazuh_indexer/internal_users.yml').write_text(users)
    manager_path = stack/'config/wazuh_cluster/wazuh_manager.conf'
    config = (vendor/'single-node/config/wazuh_cluster/wazuh_manager.conf').read_text()
    config = config.replace('<logall_json>no</logall_json>', '<logall_json>yes</logall_json>')
    config = config.replace('<rootcheck>\n    <disabled>no', '<rootcheck>\n    <disabled>yes')
    config = config.replace('<syscheck>\n    <disabled>no', '<syscheck>\n    <disabled>yes')
    config = config.replace('<sca>\n    <enabled>yes', '<sca>\n    <enabled>no')
    config = config.replace('<vulnerability-detection>\n    <enabled>yes', '<vulnerability-detection>\n    <enabled>no')
    integration = '''<integration><name>custom-login-triage</name><rule_id>5715,40112,2961,100210,100211,5402,5403,5407,5902,550,553,554,504,506</rule_id><alert_format>json</alert_format></integration>'''
    config = config.replace('</ossec_config>', integration+'\n</ossec_config>', 1)
    manager_path.write_text(config)
    dashboard_config = stack/'config/wazuh_dashboard/wazuh.yml'
    dashboard_config.write_text((vendor/'single-node/config/wazuh_dashboard/wazuh.yml').read_text().replace('MyS3cr37P450r.*-', credentials['api']))
    raw = subprocess.check_output(['docker', 'compose', '-f', str(stack/'docker-compose.yml'), 'config', '--format', 'json'])
    compose = json.loads(raw)
    compose['name'] = 'login-poc'
    services = compose['services']
    for name in ('wazuh.manager', 'wazuh.indexer'):
        services[name].pop('ports', None)
    services['wazuh.dashboard']['ports'] = [{'target':5601, 'published':'8443', 'host_ip':'127.0.0.1', 'protocol':'tcp'}]
    for name in ('wazuh.manager', 'wazuh.dashboard'):
        env = services[name]['environment']
        env['INDEXER_PASSWORD'] = credentials['admin']
        env['API_PASSWORD'] = credentials['api']
        if name == 'wazuh.dashboard':
            env['DASHBOARD_PASSWORD'] = credentials['dashboard']
    # docker compose config resolves named volume names; namespace them for this lab.
    for key, volume in compose['volumes'].items():
        volume['name'] = 'login-poc_'+key
    compose['networks'] = {'default': {'name': 'login-poc-net'}}
    compose['volumes']['ssh_agent_etc'] = {'name':'login-poc_ssh_agent_etc'}
    (RUNTIME/'ssh-password').write_text(credentials['ssh'])
    data = RUNTIME/'investigation-data'
    data.mkdir(exist_ok=True)
    if not (data/'access-token').exists():
        old = APP/'data/access-token'
        (data/'access-token').write_text(old.read_text().strip() if old.exists() else secrets.token_urlsafe(32))
    token = (data/'access-token').read_text().strip()
    integration_config = {'url':'https://triage.proxy/api/wazuh/alerts', 'token':token,
                          'ca_file':'/etc/ssl/root-ca.pem', 'spool':'/var/ossec/queue/login-triage'}
    (RUNTIME/'login-triage.json').write_text(json.dumps(integration_config))
    def mount(source, target, readonly=True):
        return {'type':'bind', 'source':str(source.resolve()), 'target':target, 'read_only':readonly}
    old_compose = RUNTIME/'compose.json'
    prior = json.loads(old_compose.read_text())['services']['investigation']['ports'][0]['published'] if old_compose.exists() else '8080'
    services['investigation'] = {'image':'python:3.12-slim', 'working_dir':'/app', 'command':['python3','server.py'],
        'restart':'unless-stopped', 'environment':{'BIND':'0.0.0.0','BACKEND':'indexer','DATA_DIR':'/data',
            'INDEXER_URL':'https://wazuh.indexer:9200','INDEXER_USER':'triage_reader','INDEXER_PASSWORD':credentials['reader'],
            'INDEXER_CA':'/certs/root-ca.pem', 'RETRY_DELAYS':'5,15,30,60,120', 'WAZUH_WRITEBACK':'1'},
        'ports':[{'target':8080,'published':os.getenv('RCA_PORT',prior),'host_ip':'127.0.0.1'}],
        'volumes':[mount(data,'/data',False),mount(certs/'root-ca.pem','/certs/root-ca.pem')]}
    # Only mount application sources. The lab directory contains local secrets.
    worker = services['investigation']
    worker['volumes'] = [mount(APP / name, '/app/' + name) for name in
                         ('server.py', 'wazuh_output.py', 'investigation_agent.py','deepseek.py')] + worker['volumes']
    devices = RUNTIME/'devices.json'
    if not devices.exists():
        devices.write_text('{}')
    worker['volumes'].append(mount(devices, '/config/devices.json'))
    worker['environment']['DEVICE_CONFIG'] = '/config/devices.json'
    key = RUNTIME/'deepseek.key'
    if not key.exists():
        key.touch(mode=0o600)
    key.chmod(0o600)
    worker['volumes'].append(mount(key, '/run/secrets/deepseek'))
    worker['environment']['DEEPSEEK_KEY_FILE'] = '/run/secrets/deepseek'
    worker['environment']['DEEPSEEK_MODEL'] = os.getenv('DEEPSEEK_MODEL','deepseek-flash')
    # Official 4.14.5 Dashboard and Indexer use UID 1000 inside containers.
    if os.name == 'posix' and os.getuid() != 1000:
        for name in ('wazuh.indexer', 'wazuh.dashboard'):
            paths = [v['source'] for v in services[name]['volumes'] if v['type'] == 'bind']
            subprocess.run(['setfacl','-m','u:1000:r--',*paths], check=True)
    proxy = RUNTIME/'proxy.conf'
    proxy.write_text('''server {
      listen 443 ssl;
      ssl_certificate /certs/triage.proxy.pem;
      ssl_certificate_key /certs/triage.proxy-key.pem;
      resolver 127.0.0.11 valid=5s;
      location / { set $triage_backend investigation:8080; proxy_pass http://$triage_backend; }
    }\n''')
    services['triage.proxy'] = {'image':'nginx:stable-alpine', 'restart':'unless-stopped',
        'volumes':[mount(proxy,'/etc/nginx/conf.d/default.conf'),mount(certs/'triage.proxy.pem','/certs/triage.proxy.pem'),
                   mount(certs/'triage.proxy-key.pem','/certs/triage.proxy-key.pem')], 'depends_on':['investigation']}
    services['ssh-endpoint'] = {'build': {'context': str((HERE/'endpoint').resolve())}, 'hostname':'linux-ssh-poc',
        'restart':'unless-stopped','volumes':[mount(HERE/'endpoint/start.py','/opt/start.py'),mount(RUNTIME/'ssh-password','/run/secrets/ssh_password'),
            {'type':'volume','source':'ssh_agent_etc','target':'/var/ossec/etc'}],
        'depends_on':['wazuh.manager']}
    services['ssh-endpoint']['image'] = 'login-poc-ssh-endpoint'
    (RUNTIME/'compose.json').write_text(json.dumps(compose, indent=2))
    for path in (secret_path, RUNTIME/'compose.json', RUNTIME/'ssh-password',
                 RUNTIME/'login-triage.json', data/'access-token'):
        path.chmod(0o600)
    print('Prepared lab/runtime/compose.json. Credentials stay in lab/runtime/credentials.json.')


if __name__ == '__main__':
    main()
