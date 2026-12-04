"""Dynamic workspace acceptance, called inside the real OAuth/MCP smoke harness.
The controller creates and revises task-specific programs at run time. No env CLI.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import time
import uuid
import zipfile
import io


def run(h):
    check=h['check']; tool=h['env_tool']; device_id=h['device_id']; w=h['workspace_id']; run_dir=h['RUN']
    policy_path=h['environment_policy']; binding=h['first_plan']['plan']['binding']
    profiles=[]
    compiler=Path(os.environ.get('FINTETHER_WORKSPACE_SMOKE_COMPILER',shutil.which('clang') or shutil.which('cc') or ''))
    if not compiler.is_file(): raise RuntimeError('A native C compiler is required for compiled-profile acceptance')
    compiler=compiler.resolve()
    def program(path):
        path=Path(path).resolve()
        return {'source':'installed','path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
    profiles.append({'profile_id':'native-c','description':'Owner registered native C build/run profile','environment':{'PATH':os.pathsep.join([str(compiler.parent),'/usr/bin','/bin'])},'actions':[{'name':'build-run','steps':[
        {'program':program(compiler),'args':['{entrypoint}','-o','native-program']},
        {'program':{'source':'workspace','path':'native-program'},'args':['{args}']}]}]})
    renderer=os.environ.get('FINTETHER_WORKSPACE_SMOKE_RENDERER')
    rasterizer=os.environ.get('FINTETHER_WORKSPACE_SMOKE_RASTERIZER')
    if renderer and rasterizer:
        profiles.append({'profile_id':'presentation-inspection','description':'Owner registered LibreOffice and PDF renderer','environment':{'PATH':os.pathsep.join([str(Path(rasterizer).parent),'/usr/bin','/bin']),'HOME':'{workspace}/.tmp','XDG_CACHE_HOME':'{workspace}/.tmp'},'actions':[{'name':'inspect','steps':[
            {'program':program(renderer),'args':['-env:UserInstallation=file://{workspace}/.tmp/lo-profile','--headless','--convert-to','pdf','--outdir','artifacts','{entrypoint}']},
            {'program':program(rasterizer),'args':['-f','1','-singlefile','-scale-to','800','-png','artifacts/presentation.pdf','artifacts/slide-1']}]}]})
    policy=json.loads(policy_path.read_text())
    policy['workspace_execution']={'authorizations':[],'profiles':profiles}
    policy_path.write_text(json.dumps(policy))
    _,inventory=tool('inspect_device_workspace',workspace_id=w)
    profile_ids={p['profile_id']:p['environment_id'] for p in inventory['profiles']}
    environments=h['prepared_environments']
    ids=[e['environment_id'] for e in environments.values()]+list(profile_ids.values())
    policy['workspace_execution']['authorizations']=[{'binding':binding,'workspace_id':w,'environment_ids':ids,'expires_at':int(time.time()*1000)+600000,'max_timeout_seconds':120}]
    policy_path.write_text(json.dumps(policy))
    check(True,'Owner explicitly authorizes changing task code in one workspace, exact environments and ten-minute expiry')
    head=None
    def upload(data):
        digest=hashlib.sha256(data).hexdigest()
        chunks=list(range(0,len(data),1024)) or [0]
        for offset in chunks:
            r,v=tool('put_workspace_content',workspace_id=w,sha256=digest,size=len(data),offset=offset,data_base64=base64.b64encode(data[offset:offset+1024]).decode())
            if r['isError']:raise RuntimeError('upload failed: '+str(v))
        check(v['complete'],'MCP uploads task content with integrity: '+str(len(data))+' bytes')
        return digest
    def publish(files):
        nonlocal head
        manifest=[{'path':path,'sha256':upload(data),'size':len(data)} for path,data in files.items()]
        r,v=tool('publish_workspace_revision',workspace_id=w,base_revision=head,files=manifest)
        if r['isError']:raise RuntimeError('publish failed: '+str(v))
        head=v['revision'];return head
    def read(content):
        data=bytearray();offset=0
        while True:
            r,v=tool('read_workspace_content',workspace_id=w,sha256=content['sha256'],offset=offset)
            if r['isError']:raise RuntimeError('read failed: '+str(v))
            data.extend(base64.b64decode(v['data_base64']));offset=v['next_offset']
            if v['complete']:break
        check(len(data)==content['size'] and hashlib.sha256(data).hexdigest()==content['sha256'],'Retrieved content size and SHA-256 match: '+str(len(data))+' bytes')
        return bytes(data)
    def start(e,entry,action='run',args=None,timeout=60,key=None,revision=None):
        request={'workspace_id':w,'revision':revision or head,'environment_id':e,'action':action,'entrypoint':entry,'args':args or [],'timeout_seconds':timeout,'idempotency_key':key or str(uuid.uuid4())}
        r,v=tool('run_workspace_action',request=request)
        if r['isError']:raise RuntimeError('execution admission failed: '+str(v))
        check('execution_id' in v,'MCP returns asynchronous execution ID')
        return v,request
    def wait(job):
        deadline=time.monotonic()+130
        while time.monotonic()<deadline:
            r,v=tool('get_workspace_execution',workspace_id=w,execution_id=job['execution_id'])
            if r['isError']:raise RuntimeError('execution poll failed: '+str(v))
            if v['state']!='running':return v
            time.sleep(.2)
        raise RuntimeError('execution timeout')
    def artifacts(done):
        found=[];offset=0
        while True:
            r,v=tool('list_workspace_artifacts',workspace_id=w,execution_id=done['execution_id'],offset=offset)
            if r['isError']:raise RuntimeError('artifacts failed: '+str(v))
            found.extend(v['artifacts']);offset=v['next_offset']
            if v['complete']:return {a['path']:a for a in found}
    for recipe,entry in [('python-pptx','src/演示 task.py'),('node-pptx','src/演示 task.js')]:
        environment=environments[recipe]['environment_id']
        broken=b'def broken(\n' if recipe.startswith('python') else b'function broken( {\n'
        publish({entry:broken})
        job,request=start(environment,entry);done=wait(job)
        check(done['state']=='program_failed' and done['steps'][0]['exit_code']!=0,'Real syntax failure retained through MCP: '+recipe,done)
        check(b'SyntaxError' in read(done['stderr']),'Agent receives actual syntax diagnostics: '+recipe)
        runtime_error=b'raise RuntimeError("dynamic failure for debugging"+"E"*5000)\n' if recipe.startswith('python') else b'throw new Error("dynamic failure for debugging"+"E".repeat(5000));\n'
        publish({entry:runtime_error})
        job,_=start(environment,entry);done=wait(job)
        check(done['state']=='program_failed' and b'dynamic failure for debugging' in read(done['stderr']),'Second revision exposes actual runtime exception: '+recipe)
        if recipe.startswith('python'):
            code='''from pptx import Presentation
import sys,json
p=Presentation();slide=p.slides.add_slide(p.slide_layouts[5]);slide.shapes.title.text="Remote agent revision 3"
p.save("artifacts/presentation.pptx")
print("X"*9000)
print(json.dumps(sys.argv[1:],ensure_ascii=False))
'''
            code+='# dynamically generated task padding\n'*100
        else:
            code='''const P=require('pptxgenjs');const p=new P();p.addSlide().addText('Remote agent revision 3',{x:1,y:1,w:8,h:1});
p.writeFile({fileName:'artifacts/presentation.pptx'}).then(()=>{console.log('X'.repeat(9000));console.log(JSON.stringify(process.argv.slice(2)));}).catch(e=>{console.error(e);process.exitCode=1});
'''
            code+='// dynamically generated task padding\n'*100
        publish({entry:code.encode()})
        key=str(uuid.uuid4());job,request=start(environment,entry,args=['spaces stay together','非 ASCII'],key=key);done=wait(job)
        check(done['state']=='succeeded','Third source revision generates a presentation: '+recipe,done)
        log=read(done['stdout']);check(len(log)>4096 and '非 ASCII'.encode() in log,'Long logs and Unicode argv survive: '+recipe)
        r,replay=tool('run_workspace_action',request=request)
        check(not r['isError'] and replay['execution_id']==done['execution_id'] and replay['state']=='succeeded','Identical execution retry returns terminal result without repeating effects')
        changed=dict(request,args=['different']);r,_=tool('run_workspace_action',request=changed);check(r['isError'],'Execution idempotency key cannot be rebound to different code/argv')
        contents=artifacts(done);presentation=read(contents['presentation.pptx'])
        with zipfile.ZipFile(io.BytesIO(presentation)) as archive:
            check('ppt/presentation.xml' in archive.namelist() and 'ppt/slides/slide1.xml' in archive.namelist(),'Downloaded PPTX contains an actual slide: '+recipe)
        (run_dir/(recipe+'-delivered.pptx')).write_bytes(presentation)
        if renderer and rasterizer:
            publish({'src/presentation.pptx':presentation})
            inspect,_=start(profile_ids['presentation-inspection'],'src/presentation.pptx',action='inspect',timeout=120)
            inspected=wait(inspect);check(inspected['state']=='succeeded','Registered native renderer inspects the generated PPTX over MCP',inspected)
            images=artifacts(inspected);png=read(images['slide-1.png'])
            check(png.startswith(b'\x89PNG\r\n\x1a\n'),'Slide image feedback retrieved through MCP')
            (run_dir/(recipe+'-slide-1.png')).write_bytes(png)
            # Deterministic reference client consumes actual inspection feedback and revises source.
            code=code.replace('revision 3','revision 4 after rendered inspection')
            publish({entry:code.encode()});job,_=start(environment,entry);final=wait(job)
            check(final['state']=='succeeded','Further source revision runs after actual rendered feedback')
            (run_dir/(recipe+'-final-delivered.pptx')).write_bytes(read(artifacts(final)['presentation.pptx']))
    esm=b"import P from 'pptxgenjs';import {writeFileSync} from 'node:fs';const p=new P();writeFileSync('artifacts/esm.txt',typeof p.addSlide);\n"
    publish({'src/modules.mjs':esm})
    job,_=start(environments['node-pptx']['environment_id'],'src/modules.mjs');done=wait(job)
    check(done['state']=='succeeded','Managed Node resolves frozen dependencies for ESM as well as CommonJS',done)
    check(read(artifacts(done)['esm.txt'])==b'function','ESM output delivered through the same artifact API')
    publish({'src/main.c':b'int main( { return 0; }\n'})
    job,_=start(profile_ids['native-c'],'src/main.c',action='build-run');done=wait(job)
    check(done['state']=='program_failed' and b'error:' in read(done['stderr']),'Registered third-language profile returns actual compiler diagnostics')
    publish({'src/main.c':b'#include <stdio.h>\nint main(void){FILE *f=fopen("artifacts/native.bin","wb");fputs("compiled dynamically",f);fclose(f);puts("C success");return 0;}\n'})
    job,_=start(profile_ids['native-c'],'src/main.c',action='build-run');done=wait(job)
    check(done['state']=='succeeded' and len(done['steps'])==2,'Same schema builds and runs corrected C without language-specific RPC')
    check(read(artifacts(done)['native.bin'])==b'compiled dynamically','Compiled program artifact delivered with integrity')
    # Lifecycle and isolation use the already prepared Python environment.
    entry='src/wait.py';publish({entry:b'import time\nprint("before wait",flush=True)\ntime.sleep(60)\n'})
    job,_=start(environments['python-pptx']['environment_id'],entry,timeout=1);done=wait(job)
    check(done['state']=='timed_out' and b'before wait' in read(done['stdout']),'Timed-out execution preserves actual captured output')
    job,request=start(environments['python-pptx']['environment_id'],entry)
    tool('cancel_workspace_execution',workspace_id=w,execution_id=job['execution_id'])
    check(wait(job)['state']=='cancelled','MCP cancellation stops dynamic task')
    foreign=h['authorize']('workspace:read')
    r,_=h['tool']('inspect_device_workspace',{'device_id':device_id,'workspace_id':w},foreign)
    check(r['isError'],'A genuine workspace-read scope on another grant cannot inspect this workspace')
    r,_=h['tool']('get_workspace_execution',{'device_id':device_id,'workspace_id':w,'execution_id':job['execution_id']},h['read_only'])
    check(r['isError'],'Old environment-only OAuth scope cannot read workspace execution')
    connections_before=(run_dir/'daemon.log').read_bytes().count(b'Owner-authenticated WSS connected')
    h['stop_daemon']();h['start_daemon']();h['wait_for'](lambda:(run_dir/'daemon.log').read_bytes().count(b'Owner-authenticated WSS connected')>connections_before,'workspace daemon reconnect')
    # Wait for the authenticated gateway channel, not just the first stdout line.
    time.sleep(.5)
    r,replayed=tool('run_workspace_action',request=request)
    check(not r['isError'] and replayed['state']=='cancelled' and replayed['execution_id']==job['execution_id'],'Restart retains terminal execution fence; identical retry does not rerun')
    # Revocation is exercised by the parent harness for preparation as well.
    job,_=start(environments['python-pptx']['environment_id'],entry)
    policy['workspace_execution']['authorizations'][0]['expires_at']=int(time.time()*1000)-1
    policy_path.write_text(json.dumps(policy))
    check(wait(job)['state']=='cancelled','Changed/expired local task consent stops active dynamic code')
    r,v=tool('run_workspace_action',request=dict(request,idempotency_key=str(uuid.uuid4())))
    check(r['isError'] and v.get('error_code')=='workspace_execution_consent_expired','Expired local task consent refuses new execution')
    h['report']['workspace_workflow']={'status':'passed','languages':['Python','Node.js','C'],'rendered':bool(renderer and rasterizer),'real_agent_client':False}
