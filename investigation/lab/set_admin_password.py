"""Set the development Dashboard admin password and update dependent containers."""
import argparse
import json
from pathlib import Path
import subprocess

import setup
from bootstrap import COMPOSE, container


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--password', default='123456')
    args = parser.parse_args()
    path = Path(__file__).resolve().parent/'runtime/credentials.json'
    credentials = json.loads(path.read_text())
    credentials['admin'] = args.password
    path.write_text(json.dumps(credentials, indent=2))
    setup.main()
    base = '/usr/share/wazuh-indexer'
    subprocess.run(['docker','exec','-e','JAVA_HOME='+base+'/jdk',container('wazuh.indexer'),
        base+'/plugins/opensearch-security/tools/securityadmin.sh',
        '-f',base+'/config/opensearch-security/internal_users.yml','-t','internalusers',
        '-h','wazuh.indexer','-p','9200','-icl',
        '-cacert',base+'/config/certs/root-ca.pem','-cert',base+'/config/certs/admin.pem',
        '-key',base+'/config/certs/admin-key.pem'],check=True)
    subprocess.run(COMPOSE+['up','-d','--no-deps','wazuh.manager','wazuh.dashboard'],check=True)
    print('Development admin password applied. Dependent containers updated.')


if __name__ == '__main__':
    main()
