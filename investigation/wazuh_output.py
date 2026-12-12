"""Publish investigation documents for native Wazuh Discover and Dashboards."""
import base64
import json
import os
import ssl
from urllib.parse import urlparse
from urllib.request import Request, urlopen

INDEX = 'wazuh-investigations-1'


def document(case):
    event, report = case['event'], case['report']
    steps = report.get('recommendations', [])
    return {'timestamp':event['time'], 'updated':case['updated'], 'case_id':case['id'],
            'status':case['state'], 'agent_id':event['host'], 'host':event['host_name'],
            'user':event['user'], 'source_ip':event['source'],
            'rule_id':str(event['raw'].get('rule', {}).get('id', '')),
            'matched':report.get('matched', False), 'failure_count':report.get('failure_count', 0),
            'query_status':report.get('query_status', 'query_failed'),
            'summary':report.get('summary', ''),
            'next_devices':[x['device'] for x in steps],
            'next_logs':[x['source'] for x in steps],
            'next_steps':'\n'.join(f"{x['priority']}. {x['device']} | {x['source']} | {x['question']} | {x['start']} ~ {x['end']} | {x['availability']}" for x in steps),
            'recommendations':steps, 'evidence':report.get('evidence', []),
            'coverage':report.get('coverage', '')}


def publish(payload):
    base = os.environ.get('INDEXER_URL', '')
    if urlparse(base).scheme != 'https':
        raise ValueError('Indexer writeback requires HTTPS')
    credentials = os.environ.get('INDEXER_USER', '')+':'+os.environ.get('INDEXER_PASSWORD', '')
    request = Request(base.rstrip('/')+'/'+INDEX+'/_doc/'+payload['case_id'], method='PUT',
        data=json.dumps(payload).encode(), headers={'Content-Type':'application/json',
            'Authorization':'Basic '+base64.b64encode(credentials.encode()).decode()})
    context = ssl.create_default_context(cafile=os.environ.get('INDEXER_CA') or None)
    with urlopen(request, timeout=10, context=context) as response:
        result = json.load(response)
    if result.get('result') not in ('created', 'updated', 'noop'):
        raise ValueError('Indexer did not acknowledge the investigation document')
