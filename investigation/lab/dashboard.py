"""Configure native Wazuh index pattern, saved search, and investigation dashboard."""
import base64
import json
from pathlib import Path
import ssl
import subprocess
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from bootstrap import container

HERE = Path(__file__).resolve().parent


def indexer(method, path, payload=None):
    command = ['docker','exec','-i',container('wazuh.indexer'),'curl','--silent','--show-error',
        '--cacert','/usr/share/wazuh-indexer/config/certs/root-ca.pem',
        '--cert','/usr/share/wazuh-indexer/config/certs/admin.pem',
        '--key','/usr/share/wazuh-indexer/config/certs/admin-key.pem',
        '-X',method,'-H','Content-Type: application/json','-w','\n%{http_code}',
        'https://wazuh.indexer:9200'+path]
    if payload is not None:
        command += ['-d','@-']
    result = subprocess.run(command,input=json.dumps(payload or {}),text=True,capture_output=True,check=True)
    body, code = result.stdout.rsplit('\n',1)
    parsed = json.loads(body) if body else {}
    if int(code)>=400 and 'resource_already_exists_exception' not in body:
        raise RuntimeError(f'Indexer {method} {path} returned {code}: {body}')
    return parsed


def dashboard(method, path, payload=None):
    credentials = json.loads((HERE/'runtime/credentials.json').read_text())
    token = base64.b64encode(('admin:'+credentials['admin']).encode()).decode()
    request = Request('https://localhost:8443'+path,method=method,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={'Authorization':'Basic '+token, 'osd-xsrf':'true','kbn-xsrf':'true','Content-Type':'application/json'})
    context = ssl.create_default_context(cafile=str(HERE/'runtime/stack/config/wazuh_indexer_ssl_certs/root-ca.pem'))
    try:
        with urlopen(request,context=context,timeout=20) as response:
            return json.load(response)
    except HTTPError as error:
        raise RuntimeError(f'Dashboard {method} {path}: '+error.read().decode()) from error


def main():
    types = {'timestamp':'date','updated':'date','case_id':'keyword','status':'keyword','agent_id':'keyword',
             'host':'keyword','user':'keyword','source_ip':'keyword','rule_id':'keyword','matched':'boolean',
             'failure_count':'integer','query_status':'keyword','summary':'text','next_devices':'keyword',
             'next_logs':'keyword','next_steps':'text','coverage':'text'}
    properties = {key:{'type':value} for key,value in types.items()}
    properties.update({key:{'type':'object','enabled':False} for key in ('evidence','recommendations')})
    mapping = {'dynamic':False,'properties':properties}
    indexer('PUT','/_index_template/login-investigations',{'index_patterns':['wazuh-investigations-*'],
        'template':{'settings':{'number_of_shards':1,'number_of_replicas':0},'mappings':mapping}})
    indexer('PUT','/wazuh-investigations-1',{'mappings':mapping})
    field_types = {'keyword':'string','text':'string','integer':'number','date':'date','boolean':'boolean'}
    fields = [{'name':key,'type':field_types[value],'searchable':True,'aggregatable':value!='text',
               'readFromDocValues':value!='text'} for key,value in types.items()]
    labels = {'host':'目标主机','user':'账号','source_ip':'来源 IP','rule_id':'触发规则',
              'status':'调查状态','failure_count':'失败记录数','summary':'调查结论','next_steps':'下一步排查'}
    for field in fields:
        if field['name'] in labels:
            field['customLabel'] = labels[field['name']]
    fields.append({'name':'_source','type':'_source','searchable':False,'aggregatable':False})
    pattern_id = 'login-investigations'
    dashboard('POST','/api/saved_objects/index-pattern/'+pattern_id+'?overwrite=true',
        {'attributes':{'title':'wazuh-investigations-*','timeFieldName':'timestamp','fields':json.dumps(fields)}})
    search = {'attributes':{'title':'SSH 登录调查与下一步建议',
        'description':'从真实 SSH 告警回查原始记录。展开文档查看 evidence 和 recommendations。',
        'columns':['host','user','source_ip','rule_id','status','failure_count','summary','next_steps'],
        'sort':[['timestamp','desc']], 'kibanaSavedObjectMeta':{'searchSourceJSON':json.dumps({
            'indexRefName':'kibanaSavedObjectMeta.searchSourceJSON.index','query':{'language':'kuery','query':''},'filter':[]})}},
        'references':[{'type':'index-pattern','id':pattern_id,'name':'kibanaSavedObjectMeta.searchSourceJSON.index'}]}
    dashboard('POST','/api/saved_objects/search/login-triage?overwrite=true',search)
    panel = {'panelIndex':'1','type':'search','panelRefName':'panel_0', 'embeddableConfig':{},
             'gridData':{'x':0,'y':0,'w':48,'h':30,'i':'1'}}
    dashboard('POST','/api/saved_objects/dashboard/login-triage?overwrite=true',{
        'attributes':{'title':'可疑 SSH 登录调查','description':'Wazuh 原生调查列表、原始证据及下一跳日志建议',
        'panelsJSON':json.dumps([panel]),'optionsJSON':json.dumps({'useMargins':True,'hidePanelTitles':False}),
        'timeRestore':True,'timeFrom':'now-24h','timeTo':'now','refreshInterval':{'pause':False,'value':10000},
        'kibanaSavedObjectMeta':{'searchSourceJSON':json.dumps({'query':{'query':'','language':'kuery'},'filter':[]})}},
        'references':[{'type':'search','id':'login-triage','name':'panel_0'}]})
    # Read back the objects through the same API that native UI uses.
    for kind in ('index-pattern','search','dashboard'):
        saved_id = pattern_id if kind=='index-pattern' else 'login-triage'
        obj = dashboard('GET','/api/saved_objects/'+kind+'/'+saved_id)
        if obj.get('id')!=saved_id:
            raise RuntimeError('Saved object verification failed')
    print('Native Wazuh dashboard ready: https://localhost:8443/app/dashboards#/view/login-triage')


if __name__=='__main__':
    main()
