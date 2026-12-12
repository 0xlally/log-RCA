"""Publish investigation documents for native Wazuh Discover and Dashboards."""
import base64
import json
import os
import re
import ssl
from itertools import groupby
from urllib.parse import urlparse
from urllib.request import Request, urlopen

INDEX = 'wazuh-investigations-1'


def overview(report):
    """Collapse consecutive repeats for the chart only. Keep all references in graph."""
    items = []
    for kind, records in groupby(report.get('graph',{}).get('nodes',[]), key=lambda n:n['type']):
        group = list(records)
        node = group[0]
        label = node['label'] + (f" ×{len(group)}" if len(group)>1 else "")
        items.append({'time':node['time'][5:19].replace("T"," "), 'label':label, 'kind':kind})
    if len(items)>6:
        items = items[:1]+[{'label':'…','time':'详见原始记录','kind':'gap'}]+items[-4:]
    return [dict(item,pos=i) for i,item in enumerate(items)]


def document(case):
    event, report = case['event'], case['report']
    steps = report.get('recommendations', [])
    fixture = (event.get('path','').startswith('/opt/rca-fixture/') or
               event['raw'].get('location') == 'rca-fixture' or
               (event['host_name']=='linux-ssh-poc' and re.fullmatch(r'rcatest[0-9a-f]{8}',event['user'])))
    origin = event.get('origin','实验回放' if fixture else 'server')
    return {'timestamp':event['time'], 'updated':case['updated'], 'case_id':case['id'],
            'origin':origin, 'event_type':event['outcome'],
            'analysis_mode':report.get('analysis_mode','rules'), 'ai_review':report.get('ai_review',''),
            'ai_risk':report.get('ai_risk',''), 'agent_steps':report.get('agent_steps',[]),
            'ai_evidence':report.get('ai_evidence',[]), 'overview':overview(report),
            'tool_evidence':report.get('tool_evidence',{}), 'tokens':report.get('tokens',0),
            'checks_run': [s['tool'] for s in report.get('agent_steps',[])],
            'created_at':report.get('created_at'), 'timeline':report.get('timeline',''),
            'graph':report.get('graph',{}), 'risk':report.get('risk','待复核'),
            'status':case['state'], 'agent_id':event['host'], 'host':event['host_name'],
            'user':event['user'], 'source_ip':event['source'],
            'rule_id':str(event['raw'].get('rule', {}).get('id', '')),
            'matched':report.get('matched', False), 'failure_count':report.get('failure_count', 0),
            'query_status':report.get('query_status', 'query_failed'),
            'summary':('【实验回放】' if origin=='实验回放' else '')+report.get('summary', ''),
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
