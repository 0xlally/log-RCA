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
    result = subprocess.run(command,input=json.dumps(payload or {}),text=True,encoding='utf-8',capture_output=True,check=True)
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


def chart():
    """Native Vega panel, filtered by the dashboard time range and selected case."""
    x = {'scale':'position','field':'pos'}
    center = {'signal':'height/2'}
    return {
        '$schema':'https://vega.github.io/schema/vega/v5.json',
        'autosize':{'type':'fit','contains':'padding'},
        'data':[
            {'name':'selected','url':{'%context%':True,'%timefield%':'timestamp',
             'index':'wazuh-investigations-*','body':{'size':1,'sort':[{'timestamp':'desc'}],
             '_source':['host','user','overview','case_id','origin']}},
             'format':{'property':'hits.hits'}},
            {'name':'events','source':'selected','transform':[
                {'type':'filter','expr':'isArray(datum._source.overview)'},
                {'type':'flatten','fields':['_source.overview'],'as':['item']},
                {'type':'formula','expr':'datum.item.pos','as':'pos'}]}],
        'scales':[{'name':'position','type':'point','domain':{'data':'events','field':'pos'},
                   'range':'width','padding':0.6}],
        'marks':[
            {'type':'text','from':{'data':'selected'},'encode':{'update':{
                'x':{'value':12},'y':{'value':19},'fontWeight':{'value':'bold'},'fontSize':{'value':14},
                'fill':{'value':'#5287AA'},
                'text':{'signal':"datum._source.origin + '    ·    ' + datum._source.host + '  /  ' + datum._source.user + '    ·    UTC    ·    ' + substring(datum._source.case_id,0,10)"}}}},
            {'type':'line','from':{'data':'events'},'encode':{'update':{
                'x':x,'y':center,'stroke':{'value':'#93AEC4'},'strokeWidth':{'value':2}}}},
            {'type':'symbol','from':{'data':'events'},'encode':{'update':{
                'x':x,'y':center,'size':{'value':250},'stroke':{'value':'white'},
                'fill':{'signal':"indexof(['sudo_root','group_grant','config_change','agent_offline'],datum.item.kind)>=0 ? '#D86C32' : '#128787'"}}}},
            *[{'type':'text','from':{'data':'events'},'encode':{'update':{
                'x':x,'y':center,'dy':{'value':offset},'align':{'value':'center'},
                'fontSize':{'value':size},'limit':{'signal':"width / max(1,length(data('events'))) - 5"},
                'fill':{'value':color},'text':{'field':'item.'+field},
                'tooltip':{'signal':"datum.item.time + ' UTC  ' + datum.item.label"}}}}
              for field,offset,size,color in [('time',-18,11,'#71899F'),('label',31,13,'#3786AB')]]
        ]
    }


def main():
    types = {'timestamp':'date','updated':'date','case_id':'keyword','status':'keyword','agent_id':'keyword',
             'host':'keyword','user':'keyword','source_ip':'keyword','rule_id':'keyword','matched':'boolean',
             'failure_count':'integer','query_status':'keyword','summary':'text','next_devices':'keyword',
             'next_logs':'keyword','next_steps':'text','coverage':'text','created_at':'date','origin':'keyword',
             'analysis_mode':'keyword','ai_review':'text','event_type':'keyword','risk':'keyword','timeline':'text',
             'ai_risk':'keyword','checks_run':'keyword','tokens':'integer','ai_evidence':'keyword'}
    properties = {key:{'type':value} for key,value in types.items()}
    properties.update({key:{'type':'object','enabled':False} for key in ('evidence','recommendations','graph','agent_steps','tool_evidence','overview')})
    mapping = {'dynamic':False,'properties':properties}
    indexer('PUT','/_index_template/login-investigations',{'index_patterns':['wazuh-investigations-*'],
        'template':{'settings':{'number_of_shards':1,'number_of_replicas':0},'mappings':mapping}})
    indexer('PUT','/wazuh-investigations-1',{'mappings':mapping})
    indexer('PUT','/wazuh-investigations-1/_mapping',mapping)
    field_types = {'keyword':'string','text':'string','integer':'number','date':'date','boolean':'boolean'}
    fields = [{'name':key,'type':field_types[value],'searchable':True,'aggregatable':value!='text',
               'readFromDocValues':value!='text'} for key,value in types.items()]
    labels = {'host':'目标主机','user':'账号','source_ip':'来源 IP','rule_id':'触发规则',
              'status':'调查状态','failure_count':'失败记录数','summary':'调查结论','next_steps':'下一步排查',
              'origin':'环境','risk':'优先级','timeline':'事件顺序','created_at':'账号创建记录',
              'event_type':'触发类型','analysis_mode':'分析方式','ai_review':'模型建议','ai_risk':'模型优先级','checks_run':'实际补查'}
    for field in fields:
        if field['name'] in labels:
            field['customLabel'] = labels[field['name']]
    fields.append({'name':'_source','type':'_source','searchable':False,'aggregatable':False})
    pattern_id = 'login-investigations'
    dashboard('POST','/api/saved_objects/index-pattern/'+pattern_id+'?overwrite=true',
        {'attributes':{'title':'wazuh-investigations-*','timeFieldName':'timestamp','fields':json.dumps(fields)}})
    search = {'attributes':{'title':'Linux 系统异常调查',
        'description':'展开查看证据、事件关系与补查建议。历史记录来自原实验机。',
        'columns':['host','user','summary','timeline','analysis_mode','checks_run','ai_risk','ai_review','next_steps','origin'],
        'sort':[['timestamp','desc']], 'kibanaSavedObjectMeta':{'searchSourceJSON':json.dumps({
            'indexRefName':'kibanaSavedObjectMeta.searchSourceJSON.index','query':{'language':'kuery','query':''},'filter':[]})}},
        'references':[{'type':'index-pattern','id':pattern_id,'name':'kibanaSavedObjectMeta.searchSourceJSON.index'}]}
    dashboard('POST','/api/saved_objects/search/login-triage?overwrite=true',search)
    vis = {'type':'vega','title':'当前筛选下最近一条调查的事件顺序','params':{'spec':json.dumps(chart())},
           'aggs':[]}
    dashboard('POST','/api/saved_objects/visualization/rca-events?overwrite=true',{
        'attributes':{'title':vis['title'],'visState':json.dumps(vis),'uiStateJSON':'{}',
                      'kibanaSavedObjectMeta':{'searchSourceJSON':'{"query":{"query":"","language":"kuery"},"filter":[]}'}}})
    graph = {'panelIndex':'2','type':'visualization','panelRefName':'panel_1','embeddableConfig':{},
             'gridData':{'x':0,'y':0,'w':48,'h':12,'i':'2'}}
    panel = {'panelIndex':'1','type':'search','panelRefName':'panel_0', 'embeddableConfig':{},
             'gridData':{'x':0,'y':12,'w':48,'h':30,'i':'1'}}
    dashboard('POST','/api/saved_objects/dashboard/login-triage?overwrite=true',{
        'attributes':{'title':'Linux 系统异常调查','description':'Wazuh 原生调查列表、原始证据及下一跳日志建议',
        'panelsJSON':json.dumps([graph,panel]),'optionsJSON':json.dumps({'useMargins':True,'hidePanelTitles':False}),
        'timeRestore':True,'timeFrom':'now-24h','timeTo':'now','refreshInterval':{'pause':False,'value':10000},
        'kibanaSavedObjectMeta':{'searchSourceJSON':json.dumps({'query':{'query':'','language':'kuery'},'filter':[]})}},
        'references':[{'type':'search','id':'login-triage','name':'panel_0'},
                      {'type':'visualization','id':'rca-events','name':'panel_1'}]})
    # Read back the objects through the same API that native UI uses.
    for kind in ('index-pattern','search','visualization','dashboard'):
        saved_id = {'index-pattern':pattern_id,'visualization':'rca-events'}.get(kind,'login-triage')
        obj = dashboard('GET','/api/saved_objects/'+kind+'/'+saved_id)
        if obj.get('id')!=saved_id:
            raise RuntimeError('Saved object verification failed')
    print('Native Wazuh dashboard ready: https://localhost:8443/app/dashboards#/view/login-triage')


if __name__=='__main__':
    main()
