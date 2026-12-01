// Differential behavioral gate. All registry traffic stays on a loopback mock.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash, createSign, generateKeyPairSync, randomUUID } from 'node:crypto';
import { execFileSync, execSync, spawn } from 'node:child_process';
const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = process.argv.slice(2);
const option = (name, fallback) => cli.includes(name) ? cli[cli.indexOf(name) + 1] : fallback;
const caseFilters = cli.flatMap((arg, index) => arg === '--case' ? [cli[index + 1]] : []);
const matchesCase = name => !caseFilters.length || caseFilters.some(filter => name.includes(filter));
const defaultTargetDir = process.env.CARGO_TARGET_DIR && fs.existsSync(path.join(process.env.CARGO_TARGET_DIR, 'release', process.platform === 'win32' ? 'rnpm.exe' : 'rnpm'))
  ? process.env.CARGO_TARGET_DIR
  : path.join(repo, 'target');
const defaultBinary = path.join(defaultTargetDir, 'release', process.platform === 'win32' ? 'rnpm.exe' : 'rnpm');
const binary = path.resolve(option('--binary', defaultBinary));
const output = path.resolve(option('--output', path.join(repo, 'target/npm-replacement-smoke.json')));
// Long real path: npm compares realpaths, so an 8.3 short temp path would
// make npm's own path-keyed policies miss.
const root = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), 'rnpm-replacement-'));
console.log(`Fixtures and raw logs: ${root}`);

function resolveNpmCli() {
  const cliOption = option('--npm-cli', null);
  const candidates = [];
  if (cliOption) {
    candidates.push(path.resolve(cliOption));
  }
  try {
    const globalRoot = execSync('npm root -g', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true }).trim();
    if (globalRoot) {
      candidates.push(path.join(globalRoot, 'npm/bin/npm-cli.js'));
    }
  } catch {
    // fallback if npm command fails
  }
  const nodeDir = path.dirname(process.execPath);
  candidates.push(path.resolve(nodeDir, '../lib/node_modules/npm/bin/npm-cli.js'));
  candidates.push(path.resolve(nodeDir, 'node_modules/npm/bin/npm-cli.js'));

  let foundCandidate = null;
  let foundVersion = null;
  let foundPkgPath = null;

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      const pkgPath = path.resolve(path.dirname(candidate), '../package.json');
      if (fs.existsSync(pkgPath)) {
        try {
          const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
          if (pkg.version === '11.20.0') {
            console.log(`Resolved npm: ${candidate} (v${pkg.version})`);
            return candidate;
          }
          if (!foundCandidate) {
            foundCandidate = candidate;
            foundVersion = pkg.version;
            foundPkgPath = pkgPath;
          }
        } catch {
          // ignore parse error
        }
      }
    }
  }

  if (foundCandidate) {
    throw new Error(`Expected resolved npm version 11.20.0, found ${foundVersion} at ${foundPkgPath}`);
  }
  throw new Error(`Cannot locate npm-cli.js in candidates: ${candidates.join(', ')}`);
}

const npmCli = resolveNpmCli();
const baseEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(npm_config_|rnpm_|npm_token$|node_auth_token$|https?_proxy$|all_proxy$)/i.test(k)));
const write = (dir, name, value) => { const p=path.join(dir,name); fs.mkdirSync(path.dirname(p),{recursive:true}); fs.writeFileSync(p,typeof value==='string'||Buffer.isBuffer(value)?value:JSON.stringify(value,null,2)+'\n'); };
const manifest = (dir, fields={}) => write(dir,'package.json',{name:'readiness-case',version:'1.0.0',...fields});
const edit = (dir, fn) => { const p=JSON.parse(fs.readFileSync(path.join(dir,'package.json'))); fn(p); write(dir,'package.json',p); };
async function run(exe,args,cwd,env,input=[]) {
  return await new Promise(resolve=>{
    const p=spawn(exe,args,{cwd,env,windowsHide:true,stdio:[input.length?'pipe':'ignore','pipe','pipe']});
    let nextInput=0;
    let stdout='',stderr='',error=''; const timer=setTimeout(()=>{
      error=`Timeout after 120 seconds: ${args.join(' ')}`;
      if(process.platform==='win32'&&p.pid)spawn('taskkill.exe',['/pid',String(p.pid),'/t','/f'],{windowsHide:true,stdio:'ignore'});else p.kill('SIGKILL');
    },120000);
    p.stdout.on('data',b=>{stdout+=b;const item=input[nextInput];if(item&&stdout.includes(item.prompt)){nextInput++;p.stdin.write(item.value+'\n');}}); p.stderr.on('data',b=>stderr+=b); p.on('error',e=>{error=String(e);});
    p.on('close',exit=>{clearTimeout(timer);resolve({exit,stdout,stderr,error});});
  });
}
const STAGE_ID='6d8ce1e2-9bca-496a-b8b5-3e0fa10728ed';
const tarballs=new Map(); const probePackages=new Map(); const probeCacheControl=new Map(); const requests=[]; let generation=1,authScenario='',authPolls=0,securityAdvisories={},securityRequireAuth=false,signingKeys=false;
// Registry signing key for `npm audit signatures`: ECDSA P-256 over `${name}@${version}:${integrity}`.
const signingKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const signingPublicKey=signingKey.publicKey.export({type:'spki',format:'der'}).toString('base64');
const signingKeyId='SHA256:'+createHash('sha256').update(signingKey.publicKey.export({type:'spki',format:'der'})).digest('base64').replace(/=+$/,'');
const registrySignature=message=>createSign('SHA256').update(message).sign(signingKey.privateKey).toString('base64');
const server=http.createServer((req,res)=>{
  const url=decodeURIComponent(req.url.split('?')[0]);
  const request={method:req.method,url,etag:req.headers['if-none-match'],headers:{'npm-command':req.headers['npm-command']??null,'npm-session':req.headers['npm-session']??null,'user-agent':req.headers['user-agent']??null}};requests.push(request);
  const chunks=[];req.on('data',b=>chunks.push(b));req.on('end',()=>{let body=Buffer.concat(chunks);if(req.headers['content-encoding']==='gzip')body=gunzipSync(body);if(body.length){try{request.body=JSON.parse(body.toString());}catch{request.body=body.toString();}}});
  const json=(data,status=200)=>{res.writeHead(status,{'content-type':'application/json','cache-control':probeCacheControl.get(url.slice(1))||'max-age=0','etag':`"generation-${generation}"`});res.end(JSON.stringify(data));};
  if(tarballs.has(url)){res.writeHead(200,{'content-type':'application/octet-stream'});res.end(tarballs.get(url));return;}
  if(url===`/-/stage/${STAGE_ID}/tarball`){res.writeHead(200,{'content-type':'application/octet-stream'});res.end(tarballs.get('/dep-1.0.0.tgz'));return;}
  if(url==='/network-reset')return req.socket.destroy();
  if(url==='/network-timeout')return;
  if(url==='/-/ping')return json({});
  if(url.includes('/security/advisories/bulk'))return json(securityAdvisories);
  if(url.includes('/security/audits/quick'))return json({actions:[],advisories:{},metadata:{vulnerabilities:{info:0,low:0,moderate:0,high:0,critical:0},dependencies:0,devDependencies:0,optionalDependencies:0,totalDependencies:0}});
  if(url==='/-/npm/v1/keys'&&signingKeys)return json({keys:[{expires:null,keyid:signingKeyId,keytype:'ecdsa-sha2-nistp256',scheme:'ecdsa-sha2-nistp256',key:signingPublicKey}]});
  if(url==='/-/whoami')return json({username:'mock-user'});
  if(url==='/oidc/id-token')return json({value:'mock-id-token'});
  if(url.startsWith('/-/npm/v1/oidc/token/exchange/package/'))return json({token:'mock-exchanged-token'});
  if(authScenario.startsWith('mutation-otp')&&['PUT','POST','DELETE'].includes(req.method)&&!url.includes('/security/')&&req.headers['npm-otp']!=='123456'){res.writeHead(401,{'content-type':'application/json','www-authenticate':'OTP'});res.end(JSON.stringify({error:'one-time pass required',authUrl:`${registry}auth/login`,doneUrl:`${registry}auth/done`}));return;}
  if(url==='/-/v1/login')return authScenario==='web'?json({loginUrl:`${registry}auth/login`,doneUrl:`${registry}auth/done`}):json({error:'Mock registry does not provide browser login'},400);
  if(url==='/auth/done'){if(authPolls++===0){res.setHeader('retry-after','0.01');return json({},202);}return json({token:'mock-login-token'});}
  if(url.startsWith('/-/user/org.couchdb.user:')&&req.method==='PUT')return json({token:'mock-login-token'});
  if(url==='/-/user/org.couchdb.user:mock-user'&&req.method==='GET')return json({name:'mock-user',email:'mock@example.invalid'});
  if(url==='/-/user/org.couchdb.user:new-user'&&req.method==='GET')return json({name:'new-user',email:'new@example.invalid',extra:'dropped'});
  if(url.endsWith('/trust')&&req.method==='POST'){req.on('end',()=>json(request.body.map((item,i)=>({id:`created-${i+1}`,...item}))));return;}
  if(url.startsWith('/-/stage/package/')&&req.method==='POST')return json({stageId:STAGE_ID});
  if((req.method==='PUT'&&url==='/otp-pkg')||(url==='/-/package/otp-pkg/dist-tags/beta'))if(req.headers['npm-otp']!=='123456'){res.writeHead(401,{'content-type':'application/json','www-authenticate':'OTP'});res.end(JSON.stringify({error:'one-time pass required'}));return;}
  if(req.method==='PUT'&&url==='/denied-pkg'){res.writeHead(401,{'content-type':'application/json'});res.end(JSON.stringify({error:'invalid token'}));return;}
  if(url==='/-/package/bearer-pkg/dist-tags/beta'){res.writeHead(401,{'content-type':'application/json','www-authenticate':'Bearer realm="mock"'});res.end(JSON.stringify({error:'bad token'}));return;}
  if(url==='/-/package/heuristic-pkg/dist-tags/beta'){res.writeHead(401,{'content-type':'application/json'});res.end(JSON.stringify({error:'one-time pass required'}));return;}
  if(req.method==='PUT'&&url==='/rejected-pkg')return json({error:'You do not have permission to publish "rejected-pkg"'},403);
  if(req.method==='PUT'||req.method==='DELETE'||req.method==='POST')return json({ok:true});
  if(url==='/-/user/mock-user/package')return json({});
  if(url==='/-/org/mock-org/user')return json({'mock-user':'developer'});
  if(url==='/-/org/mock-org/team')return json([]);
  if(url==='/-/npm/v1/user')return json({name:'mock-user',email:'mock@example.invalid',tfa:false});
  if(url==='/-/npm/v1/tokens')return json({objects:authScenario==='mutation-otp-valid-token'?[{key:'mock-key',token:'mock-token',created:'2026-11-13T00:00:00.000Z'}]:[],total:authScenario==='mutation-otp-valid-token'?1:0,urls:{}});
  if(url==='/-/_view/starredByUser')return json({rows:[]});
  const stageItem={id:STAGE_ID,packageName:'dep',version:'1.2.0',status:'pending',tag:'latest',createdAt:'2026-11-13T00:00:00.000Z',actor:'mock-user',actorType:'user',shasum:'0123456789abcdef',extra:'kept'};
  if(url==='/-/stage'){const pkg=new URL(req.url,'http://x').searchParams.get('package');return json(pkg==='empty-pkg'?{items:[],total:0}:{items:[stageItem],total:1});}
  if(url===`/-/stage/${STAGE_ID}`)return json(stageItem);
  if(url==='/-/package/dep/trust')return json([{id:'trust-1',type:'github',claims:{repository:'mock/repo',workflow_ref:{file:'publish.yml'},environment:'prod'},permissions:['createPackage','createStagedPackage']},{id:'trust-2',type:'gitlab',claims:{project_path:'group/proj',ci_config_ref_uri:{file:'.gitlab-ci.yml'}},permissions:['createPackage']}]);
  if(url.endsWith('/trust'))return json([]);
  if(url.includes('/stages')||url.includes('/trusted-publishers'))return json([]);
  if(url==='/-/v1/search')return json({objects:[],total:0,time:'2026-11-13T00:00:00.000Z'});
  if(url==='/-/package/tags-pkg/dist-tags')return json({latest:'1.0.0',beta:'2.0.0-beta.1',alpha:'0.1.0',_etag:'W/"x"'});
  if(url.startsWith('/-/package/')&&url.endsWith('/visibility'))return json({public:url.includes('@auth/')});
  if(url==='/-/package/dep/collaborators')return json({'mock-user':'write','z-reader':'read','a-admin':'admin'});
  if(url==='/-/package/missing-tags/dist-tags')return json({error:'Not found'},404);
  if(url==='/-/package/empty-tags/dist-tags')return json({});
  if(url.startsWith('/-/package/')&&url.endsWith('/dist-tags'))return json({latest:'1.0.0'});
  const name=url.slice(1);
  if(securityRequireAuth&&['audit-leaf','audit-branch'].includes(name)&&req.headers.authorization!=='Bearer mock-token')return json({error:'Authentication required'},401);
  if(['audit-leaf','audit-branch'].includes(name))return json({name,'dist-tags':{latest:'2.0.0'},versions:Object.fromEntries(['1.0.0','1.1.0','2.0.0'].map(version=>[version,{name,version,...(name==='audit-branch'?{dependencies:{'audit-leaf':version==='2.0.0'?'^2.0.0':'^1.0.0'}}:{})}]))});
  if(probePackages.has(name)){
    const metadata=probePackages.get(name);
    // Like the real registry, the abbreviated document carries no publish times.
    if(metadata.time&&req.headers.accept?.includes('install-v1')){const {time,...abbreviated}=metadata;return json(abbreviated);}
    if(['metadata-probe','platform-full','legacy-owner','legacy-native'].includes(name)&&req.headers.accept?.includes('install-v1'))return json({...metadata,versions:Object.fromEntries(Object.entries(metadata.versions).map(([v,m])=>{const {license,libc,...abbreviated}=m;return [v,abbreviated];}))});
    return json(metadata);
  }
  if(['dep','parent','changing'].includes(name)){
    const versions={};
    for(const version of (name==='changing'&&generation===1?['1.0.0']:['1.0.0','1.1.0','2.0.0'])){
      const bytes=tarballs.get(`/${name}-${version}.tgz`);
      versions[version]={name,version,...(name==='parent'?{dependencies:{dep:'^1.0.0'}}:{}),dist:{tarball:`${registry}${name}-${version}.tgz`,shasum:createHash('sha1').update(bytes).digest('hex'),integrity:'sha512-'+createHash('sha512').update(bytes).digest('base64')}};
    }
    return json({name,_id:name,_rev:'1-mock',maintainers:[{name:'mock-user',email:'mock@example.invalid'}],users:{},'dist-tags':{latest:name==='changing'&&generation===1?'1.0.0':'2.0.0',next:'1.1.0'},versions});
  }
  return json({error:'not found'},404);
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const registry=`http://127.0.0.1:${server.address().port}/`;
const oracleEnv={...baseEnv,NPM_CONFIG_USERCONFIG:path.join(root,'empty.npmrc'),NPM_CONFIG_GLOBALCONFIG:path.join(root,'global.npmrc'),NPM_CONFIG_CACHE:path.join(root,'oracle-cache'),NPM_CONFIG_PREFIX:path.join(root,'oracle-prefix'),NPM_CONFIG_REGISTRY:registry,NPM_CONFIG_UPDATE_NOTIFIER:'false',NPM_CONFIG_AUDIT:'false',NPM_CONFIG_FUND:'false'};
write(root,'empty.npmrc','');write(root,'global.npmrc','');
const fixtureCache = path.join(repo, 'target', 'npm-parity-fixtures');
const oracleVersion = JSON.parse(fs.readFileSync(path.join(path.dirname(npmCli), '../package.json'), 'utf8')).version;

function fixtureDigest(dir, output) {
  const digest = createHash('sha256').update(JSON.stringify(['pack-v1', process.platform, process.version, oracleVersion]));
  function walk(relative) {
    for (const name of fs.readdirSync(path.join(dir, relative)).sort()) {
      const child = relative ? `${relative}/${name}` : name;
      if (child === output) continue;
      const full = path.join(dir, child);
      const stat = fs.lstatSync(full);
      digest.update(JSON.stringify([child, stat.mode, stat.size]));
      if (stat.isDirectory()) walk(child);
      else if (stat.isFile()) digest.update(fs.readFileSync(full));
      else if (stat.isSymbolicLink()) digest.update(JSON.stringify(fs.readlinkSync(full)));
    }
  }
  walk('');
  return digest.digest('hex');
}

async function packOracleFixture(dir) {
  const { name, version } = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
  const filename = `${name.replace(/^@/, '').replace('/', '-')}-${version}.tgz`;
  const output = path.join(dir, filename);
  const cached = path.join(fixtureCache, fixtureDigest(dir, filename) + '.tgz');
  try {
    fs.copyFileSync(cached, output);
    return { exit: 0, stdout: filename + '\n', stderr: '' };
  } catch {
    // Build with the pinned npm oracle when a cache entry is missing or unreadable.
  }

  const result = await run(process.execPath, [npmCli, 'pack', '--ignore-scripts', '--silent'], dir, oracleEnv);
  if (result.exit === 0 && fs.existsSync(output)) {
    const temporary = cached + '.' + randomUUID() + '.tmp';
    try {
      fs.mkdirSync(fixtureCache, { recursive: true });
      fs.copyFileSync(output, temporary);
      fs.renameSync(temporary, cached);
    } catch {
      // The generated fixture remains usable if the cache cannot be written.
    } finally {
      try { fs.unlinkSync(temporary); } catch {}
    }
  }
  return result;
}
for(const name of ['dep','parent','changing'])for(const version of ['1.0.0','1.1.0','2.0.0']){
  const dir=path.join(root,'tarballs',`${name}-${version}`);manifest(dir,{name,version,...(name==='parent'?{dependencies:{dep:'^1.0.0'}}:{})});write(dir,'index.js','module.exports = 1;\n');
  const p=await packOracleFixture(dir);if(p.exit!==0)throw new Error(`pack ${name}-${version} failed: exit=${p.exit} err=${p.error} stdout=${p.stdout} stderr=${p.stderr}`);
  tarballs.set(`/${name}-${version}.tgz`,fs.readFileSync(path.join(dir,`${name}-${version}.tgz`)));
}
const cases=[];
const add=(name,command,args,setup=dir=>manifest(dir),extra={})=>cases.push({name,command,args,setup,...extra});
// CLI/auth lane fixtures: real registry tarballs, with observable executable output.
for(const [name,bin] of [['create-argv','create-argv'],['@argv/create','scoped-create'],['argv-tool','argv-tool'],['second-tool','second-tool']]){
  const dir=path.join(root,'bin-tarballs',name.replaceAll('/','-'));
  manifest(dir,{name,version:'1.0.0',bin:{[bin]:'bin.cjs'}});
  write(dir,'bin.cjs',`#!/usr/bin/env node\nrequire('fs').writeFileSync('${bin}.json',JSON.stringify(process.argv.slice(2)));\n`);
  const packed=await packOracleFixture(dir);
  if(packed.exit!==0)throw new Error(packed.stderr);
  const filename=packed.stdout.trim();tarballs.set('/'+filename,fs.readFileSync(path.join(dir,filename)));
  probePackages.set(name,{name,'dist-tags':{latest:'1.0.0'},versions:{'1.0.0':{name,version:'1.0.0',bin:{[bin]:'bin.cjs'},dist:{tarball:registry+filename}}}});
}
for(const [name,args]of [
  ['init-forward',['init','-y','argv','--','hello','--flag','two words']],
  ['create-forward',['create','-y','argv','--','hello','--flag']],
  ['init-version',['init','-y','argv@1.0.0','--','versioned']],
  ['init-scope',['init','-y','@argv','--','scoped']],
  ['init-yes-after',['init','argv','-y','--','hello']],
  ['exec-yes',['exec','--yes','argv-tool','--','hello','two words']],
  ['exec-call-package',['exec','--yes','-c','argv-tool hello','--package','argv-tool']],
  ['exec-call-multiple',['exec','--yes','--package','argv-tool','--package','second-tool','-c','argv-tool first && second-tool second']],
  ['exec-call-env',['exec','--yes','-c','node env.cjs','--package','argv-tool','--save-exact']],
])add(`f1-${name}`,args[0],args,dir=>{manifest(dir);if(name==='exec-call-env')write(dir,'env.cjs',`require('fs').writeFileSync('env.json',JSON.stringify(Object.fromEntries(['npm_command','npm_lifecycle_event','npm_config_registry','npm_config_save_exact','npm_config_yes'].map(k=>[k,process.env[k]??null]))));\n`);});
for(const [name,fields]of [['missing-name',{name:undefined}],['missing-version',{version:undefined}],['invalid-version',{version:'banana'}],['private',{private:true}],['publish-config',{publishConfig:{tag:'next',access:'public'}}]])add(`f1-publish-${name}`,'publish',['publish','--ignore-scripts'],dir=>manifest(dir,{name:'validation-pkg',...fields}),{auth:true});
add('f1-publish-range-tag','publish',['publish','--tag','^1','--ignore-scripts'],dir=>manifest(dir,{name:'tag-pkg'}),{auth:true});
add('f1-publish-provenance-config','publish',['publish','--access','public','--ignore-scripts'],dir=>{manifest(dir,{name:'prov-config-pkg'});write(dir,'.npmrc','provenance=true\n');},{auth:true});
for(const command of ['publish','stage'])for(const [name,spec]of [['registry','dep@1.0.0'],['url',`${registry}dep-1.0.0.tgz`]])add(`f1-${command}-remote-${name}`,command,[command,...(command==='stage'?['publish']:[]),spec,'--force','--ignore-scripts'],undefined,{auth:true});
for(const provider of ['github','gitlab'])add(`f1-publish-oidc-${provider}`,'publish',['publish','--provenance=false','--ignore-scripts'],dir=>manifest(dir,{name:'oidc-pkg'}),{env:provider==='github'?{GITHUB_ACTIONS:'true',ACTIONS_ID_TOKEN_REQUEST_URL:`${registry}oidc/id-token`,ACTIONS_ID_TOKEN_REQUEST_TOKEN:'mock-request-token'}:{GITLAB_CI:'true',NPM_ID_TOKEN:'mock-id-token'},observe:ctx=>ctx.requests.filter(r=>r.url.includes('oidc')).map(r=>({method:r.method,url:r.url,body:r.body}))});
for(const [name,args]of [['publish',['publish','--ignore-scripts']],['dist-tag',['dist-tag','add','dep@1.0.0','beta']],['access',['access','set','status=public','dep']],['owner',['owner','add','other-user','dep']],['deprecate',['deprecate','dep@1.0.0','old']],['unpublish',['unpublish','dep@1.0.0','--force']],['token',['token','revoke','mock-id']],['profile',['profile','set','fullname','Mock User']]])add(`f1-otp-nontty-${name}`,args[0],args,dir=>manifest(dir,{name:'challenge-pkg'}),{auth:true,authScenario:'mutation-otp'});
for(const [name,args,scenario]of [['access-scoped',['access','set','status=public','@auth/pkg'],'mutation-otp'],['owner-user',['owner','add','mock-user','parent'],'mutation-otp'],['token-valid',['token','revoke','mock-key'],'mutation-otp-valid-token']])add(`f1-otp-nontty-${name}`,args[0],args,undefined,{auth:true,authScenario:scenario});
// npm owner/access protocol: user lookup + packument maintainers PUT, libnpmaccess endpoints.
for(const [name,args,scenario]of [['owner-add-new',['owner','add','new-user','dep']],['owner-add-existing',['owner','add','mock-user','dep']],['owner-rm-last',['owner','rm','mock-user','dep']],['owner-rm-absent',['owner','rm','new-user','dep']],['owner-add-missing-user',['owner','add','ghost-user','dep']],['owner-add-missing-pkg',['owner','add','new-user','missing-pkg']],['owner-add-new-otp',['owner','add','new-user','dep'],'mutation-otp'],['owner-add-manifest',['owner','add','new-user']]])add('f1-'+name,'owner',args,dir=>manifest(dir,{name:'dep'}),{auth:true,...(scenario?{authScenario:scenario}:{})});
for(const [name,args,scenario]of [['get-status-scoped',['access','get','status','@auth/pkg']],['get-status-json',['access','get','status','dep','--json']],['set-private',['access','set','status=private','@auth/pkg']],['set-public-json',['access','set','status=public','@auth/pkg','--json']],['collaborators',['access','list','collaborators','dep']],['collaborators-json',['access','list','collaborators','dep','--json']],['collaborators-limit',['access','list','collaborators','dep','z-reader']],['mfa-publish',['access','set','mfa=publish','dep']],['mfa-automation-otp',['access','set','2fa=automation','dep'],'mutation-otp'],['grant',['access','grant','read-only','@mock-org:dev','dep']],['grant-bad-perm',['access','grant','admin','@mock-org:dev','dep']],['grant-no-team',['access','grant','read-write']],['revoke',['access','revoke','@mock-org:dev','dep']],['bad-command',['access','bogus','x']],['bad-set',['access','set','status=hidden','dep']],['bad-get',['access','get','visibility','dep']],['missing-sub',['access','list']],['list-packages-self',['access','list','packages']],['status-manifest',['access','get','status']]])add('f1-access-'+name,'access',args,dir=>manifest(dir,{name:'dep'}),{auth:true,...(scenario?{authScenario:scenario}:{})});
for(const command of ['login','adduser'])add(`f1-${command}-saved-defaults`,command,[command,'--auth-type=legacy'],undefined,{userconfig:`//127.0.0.1:${server.address().port}/:username=mock-user\n//127.0.0.1:${server.address().port}/:_password=${Buffer.from('mock-password').toString('base64')}\n//127.0.0.1:${server.address().port}/:email=mock@example.invalid\n`,input:[{prompt:'Username:',value:''},{prompt:'Password:',value:''},...(command==='adduser'?[{prompt:'Email (this will be public):',value:''}]:[])]});
for(const [name,flags]of [['global',['-g']],['workspace',['-w','a']],['workspaces',['--workspaces']]])for(const [format,flags2]of [['long',['--long']],['json-long',['--json','--long']],['parseable',['--parseable']],['parseable-long',['--parseable','--long']]])add(`f1-outdated-${name}-${format}`,'outdated',['outdated',...flags,...flags2],dir=>{
  manifest(dir,{workspaces:['modules/*']});
  for(const [member,dep]of [['a','dep'],['b','parent']])manifest(path.join(dir,'modules',member),{name:member,dependencies:{[dep]:'^1.0.0'}});
  for(const dep of ['dep','parent'])manifest(path.join(dir,'node_modules',dep),{name:dep});
},{before:async ctx=>{if(name==='global')manifest(path.join(ctx.env.NPM_CONFIG_PREFIX,process.platform==='win32'?'node_modules/dep':'lib/node_modules/dep'),{name:'dep'});}});
const packArgs=['pack','--dry-run','--json','--ignore-scripts'];
for(const [name,fields,files] of [
  ['pack-explicit-file-vs-root-ignore',{files:['keep.js']},{'keep.js':'hello','.npmignore':'keep.js\n'}],
  ['pack-nested-ignore',{files:['lib']},{'lib/keep.js':'hello','lib/omit.js':'omit','lib/.npmignore':'omit.js\n'}],
  ['pack-explicit-nested-file',{files:['lib/keep.js']},{'lib/keep.js':'hello','lib/.npmignore':'keep.js\n'}],
  ['pack-nested-gitignore',{files:['lib']},{'lib/keep.js':'hello','lib/omit.js':'omit','lib/.gitignore':'omit.js\n'}],
  ['pack-ignore-globstar',{},{'index.js':'1','.npmignore':'secrets/**/*.pem\n','secrets/prod/key.pem':'FAKE-KEY','secrets/top.pem':'FAKE-KEY'}],
  ['pack-ignore-anchored-dir',{},{'index.js':'1','.npmignore':'config/private\n','config/private/a.json':'{}','config/public.json':'{}'}],
  ['pack-files-globstar',{files:['dist/**/*.js']},{'dist/sub/index.js':'1','dist/sub/index.ts':'1','dist/top.js':'1'}],
  ['pack-files-brace-class',{files:['lib/*.{js,cjs}','bin/v[0-9].js']},{'lib/a.js':'1','lib/b.cjs':'1','lib/c.ts':'1','bin/v1.js':'1','bin/vx.js':'1'}],
  ['pack-nested-ignore-negation',{}, {'lib/keep.js':'hello','lib/omit.js':'omit','.npmignore':'*.js\n','lib/.npmignore':'!keep.js\n'}],
])add(name,'pack',packArgs,dir=>{manifest(dir,fields);for(const [p,v]of Object.entries(files))write(dir,p,v);});
add('empty-install-hidden-lock','install',['install','--ignore-scripts']);
add('failing-lifecycle-public-lock','install',['install'],dir=>manifest(dir,{scripts:{postinstall:'node -e "process.exit(7)"'}}));
add('explicit-install-skips-root-hooks','install',['install','dep@1.0.0'],dir=>manifest(dir,{scripts:{postinstall:'node -e "process.exit(7)"'}}));
add('failing-ci-preserves-hidden-lock','ci',['ci'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'},scripts:{postinstall:'node -e "process.exit(7)"'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true});}});
const workspace=dir=>{manifest(dir,{workspaces:['packages/*']});for(const name of ['a','b'])manifest(path.join(dir,'packages',name),{name,scripts:{probe:'node -p process.env.npm_package_name'}});};
add('workspace-root-transitives-before-member-deps','install',['install','--package-lock-only','--ignore-scripts'],dir=>{
  manifest(dir,{workspaces:['packages/*'],dependencies:{parent:'1.0.0'}});
  manifest(path.join(dir,'packages/a'),{name:'a',dependencies:{dep:'1.0.0'}});
});
add('workspace-without-version-lockfile','install',['install','--package-lock-only','--ignore-scripts'],dir=>{
  manifest(dir,{workspaces:['packages/*']});
  manifest(path.join(dir,'packages/a'),{name:'a'});
  edit(path.join(dir,'packages/a'),p=>{delete p.version;});
});
for (const [name,overrides] of [['invalidated',undefined],['overridden',{dep:'1.1.0'}]]) add(`workspace-${name}-edge-activates-target`,'install',['install','--package-lock-only','--ignore-scripts'],dir=>{
  manifest(dir,{workspaces:['packages/*'],dependencies:{'a-ws-trigger':'1.0.0','z-ws-late':'1.0.0'},...(overrides?{overrides}:{})});
  manifest(path.join(dir,'packages/a'),{name:'a',dependencies:{'b-ws-early':'1.0.0',dep:'1.0.0'}});
});
add('workspace-peer-set-shares-original-parent','install',['install','--package-lock-only','--ignore-scripts'],dir=>{
  manifest(dir,{workspaces:['packages/*']});
  manifest(path.join(dir,'packages/a'),{name:'a',dependencies:{'a-ws-peer-owner':'1.0.0',shared:'1.0.0'}});
});
for (const direct of [false,true]) add(`resolver-virtual-peer-reference-${direct?'direct':'nested'}`,'install',['install','--package-lock-only','--ignore-scripts'],dir=>manifest(dir,{
  dependencies:{dep:'2.0.0','virtual-peer-owner':'1.0.0',...(direct?{'virtual-peer-plugin':'1.0.0'}:{})},overrides:{dep:'$dep'},
}));
add('resolver-virtual-peer-parent-provider-wins','install',['install','--package-lock-only','--ignore-scripts'],dir=>manifest(dir,{
  dependencies:{dep:'2.0.0','virtual-peer-parent':'1.0.0'},overrides:{dep:'$dep'},
}));
for(const [name,flags]of [['name',['-w','a']],['long-equals',['--workspace=a']],['short-attached',['-wa']],['path',['-w','./packages/a']],['bare-directory',['-w','packages/a']],['parent-directory',['-w','packages']],['multiple',['-w','a','--workspace','b']]]){
  add(`workspace-run-${name}`,'run',['run','probe',...flags],workspace);
  add(`workspace-install-${name}`,'install',['install','dep@1.0.0','--ignore-scripts',...flags],workspace);
}
for(const [name,spec,flags] of [['default','dep@1.0.0',[]],['prefix','dep@1.0.0',['--save-prefix=~']],['exact','dep@1.0.0',['--save-exact']],['range','dep@~1.0.0',[]],['tag','dep@next',[]],['alias','aliased@npm:dep@1.0.0',[]],['url',()=>`${registry}dep-1.0.0.tgz`,[]],['file','./dep.tgz',[]]]){
  add(`save-${name}`,'install',['install',typeof spec==='function'?spec():spec,'--ignore-scripts',...flags],dir=>{manifest(dir);if(name==='file')write(dir,'dep.tgz',tarballs.get('/dep-1.0.0.tgz'));});
}
add('shadow-url-registry','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{dep:`${registry}dep-2.0.0.tgz`,parent:'1.0.0'}}));
add('shadow-file-registry','install',['install','--ignore-scripts'],dir=>{manifest(dir,{dependencies:{dep:'file:dep.tgz',parent:'1.0.0'}});write(dir,'dep.tgz',tarballs.get('/dep-2.0.0.tgz'));});
const gitDir=path.join(root,'git-dependency');manifest(gitDir,{name:'dep',version:'2.0.0'});write(gitDir,'index.js','module.exports = 2;\n');
const gitEnv={...baseEnv,GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:path.join(root,'empty.npmrc'),GIT_AUTHOR_DATE:'2026-11-13T00:00:00Z',GIT_COMMITTER_DATE:'2026-11-13T00:00:00Z'};
for(const args of [['init','--initial-branch=main'],['add','.'],['-c','user.name=Mock Author','-c','user.email=mock@example.invalid','-c','commit.gpgsign=false','-c',`core.hooksPath=${root}/empty-hooks`,'commit','-m','Fixture']])execFileSync('git',args,{cwd:gitDir,env:gitEnv,stdio:'pipe'});
const gitSpec='git+'+pathToFileURL(gitDir).href;
add('shadow-git-registry','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{dep:gitSpec,parent:'1.0.0'}}));
add('save-git','install',['install',gitSpec,'--ignore-scripts']);
add('save-alias-range','install',['install','aliased@npm:dep@~1.0.0','--ignore-scripts']);
for(const [key,value]of [['save-prefix','~'],['save-exact','true']])add(`save-config-${key}`,'install',['install','dep@1.0.0','--ignore-scripts'],dir=>{manifest(dir);write(dir,'.npmrc',`${key}=${value}\n`);});
add('cache-revalidate-changed-packument','install',['install','changing','--ignore-scripts'],dir=>manifest(dir),{before:async ctx=>{generation=1;await ctx.exec(['install','changing','--ignore-scripts']);edit(ctx.dir,p=>{delete p.dependencies;});for(const p of ['package-lock.json','node_modules'])fs.rmSync(path.join(ctx.dir,p),{recursive:true,force:true});generation=2;}});
const lsFixture=(kind)=>(dir)=>{
  manifest(dir,{dependencies:{required:'^1.0.0'},optionalDependencies:{optional:'1.0.0'},peerDependencies:{peer:'^1.0.0',optionalPeer:'1.0.0'},peerDependenciesMeta:{optionalPeer:{optional:true}}});
  if(kind!=='missing')manifest(path.join(dir,'node_modules/required'),{name:'required',version:kind==='invalid'?'2.0.0':'1.0.0'});
  if(kind==='extraneous')manifest(path.join(dir,'node_modules/extra'),{name:'extra'});
  if(kind==='complete')manifest(path.join(dir,'node_modules/peer'),{name:'peer'});
};
for(const kind of ['missing','invalid','extraneous','complete'])for(const flags of [[],['--json'],['--all'],['--all','--json']])add(`ls-${kind}${flags.join('-')}`,'ls',['ls',...flags],lsFixture(kind));
add('ls-single-missing-json','ls',['ls','--json'],dir=>manifest(dir,{dependencies:{required:'^1.0.0'}}));
for(const flags of [[],['--json'],['--all','--json']])add(`ls-only-extraneous${flags.join('-')}`,'ls',['ls',...flags],dir=>{manifest(dir);manifest(path.join(dir,'node_modules/extra'),{name:'extra'});});
const simple=[['ci',['ci']],['uninstall',['uninstall','dep']],['update',['update']],['outdated',['outdated','--json']],['audit',['audit','--json']],['fund',['fund','--json']],['exec',['exec','--call=node -p 123']],['npx',['exec','--call=node -p 123']],['init',['init','-y','--silent']],['version',['version','patch','--no-git-tag-version']],['publish',['publish','--dry-run','--json','--ignore-scripts']],['config',['config','get','registry']],['cache',['cache','ls']],['link',['link','--ignore-scripts']],['pkg',['pkg','get','name']],['prefix',['prefix']],['root',['root']],['get',['get','registry']],['ping',['ping','--json']],['search',['search','--json','mock']],['whoami',['whoami','--json']],['rebuild',['rebuild']],['prune',['prune']],['dedupe',['dedupe']],['find-dupes',['find-dupes']],['shrinkwrap',['shrinkwrap']],['query',['query',':root']],['sbom',['sbom','--sbom-format=cyclonedx']]];
for(const [command,args]of simple)add(`command-${command}`,command,args,dir=>manifest(dir),{before:async ctx=>{if(['ci','audit','shrinkwrap'].includes(command))await ctx.exec(['install','--ignore-scripts']);}});
const installed=dir=>{manifest(dir,{dependencies:{dep:'^1.0.0'}});manifest(path.join(dir,'node_modules/dep'),{name:'dep'});};
for(const command of ['start','stop','restart','test','run'])add(`command-${command}`,command,command==='run'?['run','probe']:[command],dir=>manifest(dir,{scripts:{[command==='run'?'probe':command]:'node -p process.env.npm_lifecycle_event'}}));
for(const command of ['install-test','install-ci-test'])add(`command-${command}`,command,[command],dir=>manifest(dir,{scripts:{test:'node -p 123'}}),{before:async ctx=>{if(command==='install-ci-test')await ctx.exec(['install','--ignore-scripts']);}});
for(const [command,args]of [['ll',['ll','--json']],['explain',['explain','dep','--json']],['explore',['explore','dep','--','node','-p','123']],['edit',['edit','dep','--editor=node editor.cjs']]])add(`command-${command}`,command,args,dir=>{installed(dir);if(command==='edit')write(dir,'editor.cjs','require("fs").writeFileSync("edited.txt","edited");\n');});
for(const [command,field,url]of [['bugs','bugs','https://example.invalid/issues'],['docs','homepage','https://example.invalid/docs'],['repo','repository','https://example.invalid/repo.git']])add(`command-${command}`,command,[command,'--browser=false'],dir=>manifest(dir,{[field]:url}));
for(const [command,args]of [
  ['access',['access','list','packages','mock-user','--json']],['org',['org','ls','mock-org','--json']],['profile',['profile','get','--json']],['team',['team','ls','mock-org','--json']],['token',['token','list','--json']],['owner',['owner','ls','dep']],['dist-tag',['dist-tag','ls','dep']],['view',['view','dep@1.0.0','version','--json']],['whoami',['whoami','--json']],['logout',['logout']],['deprecate',['deprecate','dep@1.0.0','old']],['undeprecate',['undeprecate','dep@1.0.0']],['unpublish',['unpublish','dep@1.0.0','--force']],['star',['star','dep']],['unstar',['unstar','dep']],['stars',['stars','mock-user']],['stage',['stage','list','dep','--json']],['trust',['trust','list','dep','--json']],
])add(`registry-${command}`,command,args,dir=>manifest(dir),{auth:true});
for(const command of ['login','adduser'])add(`registry-${command}`,command,[command,'--auth-type=web']);
for(const command of ['login','adduser']){
  add(`registry-${command}-web-success`,command,[command,'--auth-type=web','--browser=false'],undefined,{authScenario:'web'});
  for(const authType of ['legacy','web'])add(`registry-${command}-${authType}-couch-success`,command,[command,`--auth-type=${authType}`],undefined,{input:[{prompt:'Username:',value:'mock-user'},{prompt:'Password:',value:'mock-password'},...(command==='adduser'?[{prompt:'Email (this will be public):',value:'mock@example.invalid'}]:[])]});
}
for(const command of ['approve-scripts','deny-scripts'])add(`command-${command}`,command,[command,'dep'],dir=>{installed(dir);edit(path.join(dir,'node_modules/dep'),p=>{p.scripts={install:'node -p 123'};});});
add('command-install-scripts','install-scripts',['install-scripts','ls'],installed);
add('command-set','set',['set','fund','false']);
add('command-set-script','set-script',['set-script','probe','node -p 123']);
add('command-completion','completion',['completion']);
add('command-help','help',['help']);
add('command-help-search','help-search',['help-search','install']);
add('command-doctor','doctor',['doctor','connection']);
for(const group of ['registry','environment','unknown'])add(`doctor-${group}`,'doctor',['doctor',group]);
const sbomTree=dir=>manifest(dir,{license:'MIT',dependencies:{parent:'1.0.0'},devDependencies:{dep:'2.0.0'},optionalDependencies:{changing:'1.0.0'}});
const sbomInstall={before:async ctx=>{generation=1;const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(`sbom seed failed: ${p.stderr}`);}};
for(const [name,args] of [['spdx',['--sbom-format=spdx']],['cyclonedx',['--sbom-format=cyclonedx']],['cyclonedx-application',['--sbom-format=cyclonedx','--sbom-type=application']],['omit-dev',['--sbom-format=spdx','--omit=dev']],['lock-only',['--sbom-format=cyclonedx','--package-lock-only']]])add(`sbom-populated-${name}`,'sbom',['sbom',...args],sbomTree,sbomInstall);
add('sbom-missing-format','sbom',['sbom']);
add('sbom-lock-only-without-lock','sbom',['sbom','--sbom-format=spdx','--package-lock-only']);
add('sbom-missing-dependency','sbom',['sbom','--sbom-format=spdx'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'}}));
for(const [name,args] of [
  ['list',['stage','list']],['list-json',['stage','list','--json']],['list-filter-empty',['stage','list','empty-pkg']],['list-version-spec',['stage','list','dep@1']],
  ['bare',['stage']],['view',['stage','view',STAGE_ID]],['view-json',['stage','view',STAGE_ID,'--json']],['view-missing-id',['stage','view']],['view-invalid-id',['stage','view','nope']],
  ['approve',['stage','approve',STAGE_ID]],['reject',['stage','reject',STAGE_ID]],['approve-missing-id',['stage','approve']],
])add(`stage-${name}`,'stage',args,dir=>manifest(dir),{auth:true});
for(const [name,args] of [
  ['list',['trust','list','dep']],['list-json',['trust','list','dep','--json']],['list-empty',['trust','list','parent']],['list-from-manifest',['trust','list']],
  ['revoke',['trust','revoke','dep','--id=trust-1']],['revoke-dry-run',['trust','revoke','dep','--id=trust-1','--dry-run']],['revoke-missing-id',['trust','revoke','dep']],['bare',['trust']],
])add(`trust-${name}`,'trust',args,dir=>manifest(dir,{name:'dep'}),{auth:true});
const scriptDep=(dir,fields={})=>{manifest(dir,{dependencies:{'script-dep':'file:./script-dep'},...fields});manifest(path.join(dir,'script-dep'),{name:'script-dep',version:'1.0.0',scripts:{postinstall:'node -e "require(\'fs\').writeFileSync(\'RAN.txt\',\'yes\')"'}});};
for(const [name,args,fields] of [
  ['allow-directory-none',['install','--allow-directory=none'],{}],
  ['allow-directory-root',['install','--allow-directory=root'],{}],
  ['strict-allow-scripts',['install','--strict-allow-scripts'],{}],
  ['strict-allow-scripts-approved',['install','--strict-allow-scripts'],{allowScripts:{'file:./script-dep':true}}],
  ['deny-by-name',['install'],{allowScripts:{'script-dep':false}}],
  ['allow-by-path',['install'],{allowScripts:{'file:./script-dep':true}}],
  ['advisory',['install'],{}],
  ['range-key-dropped',['install'],{allowScripts:{'script-dep@^1.0.0':true}}],
  ['dangerously-allow-all',['install','--strict-allow-scripts','--dangerously-allow-all-scripts'],{}],
])add(`policy-${name}`,'install',args,dir=>scriptDep(dir,fields));
add('policy-allow-file-none','install',['install','--allow-file=none'],dir=>{manifest(dir,{dependencies:{dep:'file:./dep.tgz'}});write(dir,'dep.tgz',tarballs.get('/dep-1.0.0.tgz'));});
add('policy-allow-registry-none','install',['install','--allow-registry=none'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'}}));
add('repeat-install-runs-prepare','install',['install'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'},scripts:{prepare:'node -e "require(\'fs\').appendFileSync(\'hooks.txt\',\'prepare\\n\')"'}}),{before:async ctx=>{const p=await ctx.exec(['install']);if(p.exit!==0)throw new Error(p.stderr);}});
const hookPkg=(name)=>dir=>{const hooks=['prepublishOnly','prepack','prepare','postpack','publish','postpublish'];manifest(dir,{name,version:'1.0.0',scripts:Object.fromEntries(hooks.map(h=>[h,`node -e "require('fs').appendFileSync('events.txt','${h}\\n')"`]))});write(dir,'index.js','module.exports=1\n');};
add('publish-hook-order','publish',['publish'],hookPkg('hooked-pkg'),{auth:true});
add('publish-rejected-skips-publish-hook','publish',['publish'],hookPkg('rejected-pkg'),{auth:true});
add('publish-provenance-unsupported-provider','publish',['publish','--provenance','--access','public','--ignore-scripts'],dir=>{manifest(dir,{name:'prov-pkg'});write(dir,'index.js','1\n');},{auth:true});
add('publish-basic-auth','publish',['publish','--ignore-scripts'],dir=>{manifest(dir,{name:'basic-pkg'});write(dir,'index.js','1\n');},{auth:'basic'});
add('publish-no-auth','publish',['publish','--ignore-scripts'],dir=>{manifest(dir,{name:'noauth-pkg'});write(dir,'index.js','1\n');});
add('publish-tarball','publish',['publish','./dep.tgz'],dir=>{manifest(dir,{name:'wrapper'});write(dir,'dep.tgz',tarballs.get('/dep-1.0.0.tgz'));},{auth:true});
add('publish-tarball-json','publish',['publish','./dep.tgz','--json'],dir=>{manifest(dir,{name:'wrapper'});write(dir,'dep.tgz',tarballs.get('/dep-1.0.0.tgz'));},{auth:true});
for(const [name,args] of [['registry-version',['pack','dep@1.0.0']],['registry-range-json',['pack','dep@^1','--json']],['registry-dry-run',['pack','dep@1.1.0','--dry-run']],['tarball-file',['pack','./dep.tgz']]])add(`pack-spec-${name}`,'pack',args,dir=>{manifest(dir);write(dir,'dep.tgz',tarballs.get('/dep-2.0.0.tgz'));});
add('json-error-ci-no-lock','ci',['ci','--json']);
add('json-error-invalid-manifest','install',['install','--json'],dir=>write(dir,'package.json','{"name":'));
add('json-error-missing-script','run',['run','nope','--json']);
add('ci-no-lock','ci',['ci']);
// A conflicting peer can nest beside its owner, unless an ancestor peers
// on that same name: that entire peer group must share the outer provider.
add('install-peer-conflict-pinned-host','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'peer-clash-pinned-host':'1.0.0'}}));
add('install-peer-conflict-free-host','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'peer-clash-free-host':'1.0.0',shared:'1.0.0'}}));
const peerClashOwner=dir=>manifest(dir,{dependencies:{'peer-clash-peer-host':'1.0.0',shared:'1.0.0'}});
for(const flags of [[],['--force'],['--strict-peer-deps','--force']])add('install-optional-peer-conflict-through-peer-owner'+flags.join(''),'install',['install','--ignore-scripts',...flags],dir=>manifest(dir,{dependencies:{'peer-clash-optional-peer-host':'1.0.0',shared:'1.0.0'}}));
for(const flags of [['--force'],['--strict-peer-deps','--force']])add('install-force-peer-conflict-root'+flags.join(''),'install',['install','--ignore-scripts',...flags],dir=>manifest(dir,{dependencies:{shared:'1.0.0','eresolve-peer-two':'1.0.0'}}));
for(const flags of [[],['--package-lock-only'],['--dry-run'],['--loglevel=error'],['--silent'],['--legacy-peer-deps']])add('install-peer-conflict-through-peer-owner'+flags.join(''),'install',['install','--ignore-scripts',...flags],peerClashOwner);
add('ci-peer-conflict-through-peer-owner','ci',['ci','--ignore-scripts'],peerClashOwner,{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}});
add('install-peer-conflict-through-peer-owner-noop','install',['install','--ignore-scripts'],peerClashOwner,{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);}});
add('install-peer-conflict-through-peer-owner-no-lock-noop','install',['install','--ignore-scripts','--no-package-lock'],peerClashOwner,{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts','--no-package-lock']);if(p.exit!==0)throw new Error(p.stderr);}});
const peerClashStaleLock=dir=>{
  peerClashOwner(dir);
  write(dir,'package-lock.json',{name:'readiness-case',version:'1.0.0',lockfileVersion:3,packages:{'':{name:'readiness-case',version:'1.0.0'},'node_modules/shared':{version:'2.0.0'}}});
};
add('install-peer-conflict-through-peer-owner-new-owner-in-lock','install',['install','--ignore-scripts'],peerClashOwner,{before:async ctx=>{
  edit(ctx.dir,p=>{delete p.dependencies['peer-clash-peer-host'];});
  const p=await ctx.exec(['install','--ignore-scripts','--package-lock-only']);if(p.exit!==0)throw new Error(p.stderr);
  edit(ctx.dir,p=>{p.dependencies['peer-clash-peer-host']='1.0.0';});
}});
add('install-peer-conflict-through-peer-owner-ignored-lock-noop','install',['install','--ignore-scripts','--no-package-lock'],peerClashStaleLock,{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts','--no-package-lock']);if(p.exit!==0)throw new Error(p.stderr);}});
add('install-nested-peer-conflict-sibling','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'peer-clash-host':'1.0.0'}}));
// Packages only a platform-skipped optional package needs are skipped with
// it and not counted as added.
add('install-platform-skipped-subtree-count','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'},optionalDependencies:{'skipped-native-parent':'1.0.0'}}));
add('install-platform-skipped-subtree-json','install',['install','--ignore-scripts','--json'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'},optionalDependencies:{'skipped-native-parent':'1.0.0'}}));
// npm warns for every reified package whose metadata is deprecated, on
// install and on ci (the note is kept in the lockfile).
add('install-deprecated-warning','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'deprecated-pkg':'1.0.0'}}));
add('install-deprecated-multiline','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'deprecated-multiline':'1.0.0'}}));
add('install-deprecated-alias','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'my-old':'npm:deprecated-pkg@1.0.0'}}));
add('install-deprecated-loglevel-error','install',['install','--ignore-scripts','--loglevel=error'],dir=>manifest(dir,{dependencies:{'deprecated-pkg':'1.0.0'}}));
add('install-deprecated-silent','install',['install','--ignore-scripts','--silent'],dir=>manifest(dir,{dependencies:{'deprecated-pkg':'1.0.0'}}));
add('install-deprecated-empty','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'deprecated-empty':'1.0.0'}}));
add('install-deprecated-noop','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'deprecated-pkg':'1.0.0'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);}});
add('ci-deprecated-warning','ci',['ci','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'deprecated-pkg':'1.0.0'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}});
const engineDep=dir=>{manifest(dir,{dependencies:{'engine-dep':'file:./engine-dep'}});manifest(path.join(dir,'engine-dep'),{name:'engine-dep',version:'1.0.0',engines:{node:'>=99.0.0'}});};
add('engines-warn','install',['install'],engineDep);
add('engines-strict','install',['install','--engine-strict'],engineDep);
add('engines-strict-force','install',['install','--engine-strict','--force'],engineDep);
const failingDep=dir=>{manifest(dir,{dependencies:{'failing-dep':'file:./failing-dep'}});manifest(path.join(dir,'failing-dep'),{name:'failing-dep',version:'1.0.0',scripts:{install:'node -e "console.log(\x27building\x27);process.exit(42)"'}});};
add('dependency-script-exit-code','install',['install'],failingDep);
add('version-flag','version',['--version']);
add('version-short-flag','version',['-v']);
add('lockfile-indent-one-line-manifest','install',['install','dep@1.0.0'],dir=>write(dir,'package.json','{"name":"readiness-case","version":"1.0.0"}'));
add('script-env-contract','run',['run','env'],dir=>manifest(dir,{scripts:{env:"node -e \"for(const k of ['npm_config_user_agent','npm_node_execpath','npm_config_local_prefix','npm_config_prefix','npm_config_global_prefix','npm_config_cache','npm_config_userconfig','npm_config_node_gyp','npm_config_npm_version'])console.log(k+'='+process.env[k])\"",child:'node -p 123',nested:"node -e \"process.exit(require('child_process').spawnSync(process.execPath,[process.env.npm_execpath,'run','child'],{stdio:'inherit'}).status)\""}}));
add('script-npm-execpath-node','run',['run','nested'],dir=>manifest(dir,{scripts:{child:'node -p 123',nested:"node -e \"process.exit(require('child_process').spawnSync(process.execPath,[process.env.npm_execpath,'run','child'],{stdio:'inherit'}).status)\""}}));
add('production-flag','install',['install','--production'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'},devDependencies:{parent:'1.0.0'}}));
add('override-conflicts-direct','install',['install'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'},overrides:{dep:'2.0.0'}}));
add('override-reference-ok','install',['install'],dir=>manifest(dir,{dependencies:{dep:'1.0.0',parent:'1.0.0'},overrides:{dep:'$dep'}}));
add('config-get-several','config',['config','get','fetch-retries','strict-ssl','save-prefix']);
for(const command of ['ci','install'])add(`lockfile-without-resolved-${command}`,command,[command],dir=>manifest(dir,{dependencies:{parent:'1.0.0'}}),{before:async ctx=>{const p=await ctx.exec(['install','--omit-lockfile-registry-resolved']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}});
add('flags-dev-optional-overlap','install',['install'],dir=>manifest(dir,{optionalDependencies:{parent:'1.0.0'},devDependencies:{dep:'1.1.0'}}));
add('flags-dev-and-prod-overlap','install',['install'],dir=>manifest(dir,{dependencies:{parent:'1.0.0'},devDependencies:{dep:'1.1.0'}}));
add('flags-omit-dev-keeps-dev-optional','install',['install','--omit=dev'],dir=>manifest(dir,{optionalDependencies:{parent:'1.0.0'},devDependencies:{dep:'1.1.0'}}));
add('flags-ci-omit-dev-keeps-dev-optional','ci',['ci','--omit=dev'],dir=>manifest(dir,{optionalDependencies:{parent:'1.0.0'},devDependencies:{dep:'1.1.0'}}),{before:async ctx=>{const p=await ctx.exec(['install']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}});
// Read-only CLI lane: advisory propagation and top-level remediation.
const auditTree=dir=>{
  manifest(dir,{dependencies:{'audit-branch':'^1.0.0'}});
  write(dir,'package-lock.json',{name:'readiness-case',version:'1.0.0',lockfileVersion:3,requires:true,packages:{'':{name:'readiness-case',version:'1.0.0',dependencies:{'audit-branch':'^1.0.0'}},'node_modules/audit-branch':{version:'1.0.0',dependencies:{'audit-leaf':'^1.0.0'}},'node_modules/audit-leaf':{version:'1.0.0'}}});
};
for(const name of ['audit-top','audit-middle'])probePackages.set(name,{name,'dist-tags':{latest:'2.0.0'},versions:Object.fromEntries(['1.0.0','1.1.0','2.0.0'].map(version=>[version,{name,version,dependencies:{[name==='audit-top'?'audit-middle':'audit-branch']:version==='2.0.0'?'^2.0.0':'^1.0.0'}}]))});
for(const [name,args]of [['json',['audit','--json']],['text',['audit']],['fix-dry-json',['audit','fix','--dry-run','--json']],['fix-dry-text',['audit','fix','--dry-run']]])add(`f1-audit-chain-${name}`,'audit',args,dir=>{
  const packages={'':{name:'readiness-case',version:'1.0.0',dependencies:{'audit-top':'^1.0.0'}}};
  for(const [name,child]of [['audit-top','audit-middle'],['audit-middle','audit-branch'],['audit-branch','audit-leaf'],['audit-leaf',null]])packages['node_modules/'+name]={version:'1.0.0',...(child?{dependencies:{[child]:'^1.0.0'}}:{})};
  manifest(dir,{dependencies:{'audit-top':'^1.0.0'}});write(dir,'package-lock.json',{name:'readiness-case',version:'1.0.0',lockfileVersion:3,requires:true,packages});
},{advisories:{'audit-leaf':[{id:106,name:'audit-leaf',url:'https://example.invalid/advisory/106',title:'Deep chain advisory',severity:'high',vulnerable_versions:'<2.0.0',cwe:[],cvss:{score:7.5,vectorString:null}}]}});
// A root-pinned vulnerable node stays in place; a lock entry without resolved is still the same node.
for(const [name,args]of [['json',['audit','fix','--dry-run','--json']],['text',['audit','fix','--dry-run']]])add(`audit-fix-dry-pinned-kept-${name}`,'audit',args,dir=>{
  manifest(dir,{dependencies:{'audit-branch':'^1.0.0','audit-leaf':'1.0.0'}});
  write(dir,'package-lock.json',{name:'readiness-case',version:'1.0.0',lockfileVersion:3,requires:true,packages:{'':{name:'readiness-case',version:'1.0.0',dependencies:{'audit-branch':'^1.0.0','audit-leaf':'1.0.0'}},'node_modules/audit-branch':{version:'1.0.0',dependencies:{'audit-leaf':'^1.0.0'}},'node_modules/audit-leaf':{version:'1.0.0'}}});
},{advisories:{'audit-leaf':[{id:108,name:'audit-leaf',url:'https://example.invalid/advisory/108',title:'Pinned advisory',severity:'high',vulnerable_versions:'<2.0.0',cwe:[],cvss:{score:7.5,vectorString:null}}]}});
// A fixed parent that drops its vulnerable dependency: npm prunes (detaches) both old nodes.
probePackages.set('audit-prune-parent',{name:'audit-prune-parent','dist-tags':{latest:'1.1.0'},versions:{'1.0.0':{name:'audit-prune-parent',version:'1.0.0',dependencies:{'audit-prune-leaf':'^1.0.0'}},'1.1.0':{name:'audit-prune-parent',version:'1.1.0'}}});
probePackages.set('audit-prune-leaf',{name:'audit-prune-leaf','dist-tags':{latest:'1.0.0'},versions:{'1.0.0':{name:'audit-prune-leaf',version:'1.0.0'}}});
for(const [name,args]of [['json',['audit','fix','--dry-run','--json']],['text',['audit','fix','--dry-run']]])add(`audit-fix-dry-pruned-dependency-${name}`,'audit',args,dir=>{
  manifest(dir,{dependencies:{'audit-prune-parent':'^1.0.0'}});
  write(dir,'package-lock.json',{name:'readiness-case',version:'1.0.0',lockfileVersion:3,requires:true,packages:{'':{name:'readiness-case',version:'1.0.0',dependencies:{'audit-prune-parent':'^1.0.0'}},'node_modules/audit-prune-parent':{version:'1.0.0',dependencies:{'audit-prune-leaf':'^1.0.0'}},'node_modules/audit-prune-leaf':{version:'1.0.0'}}});
},{advisories:{'audit-prune-leaf':[{id:107,name:'audit-prune-leaf',url:'https://example.invalid/advisory/107',title:'Pruned advisory',severity:'high',vulnerable_versions:'<2.0.0',cwe:[],cvss:{score:7.5,vectorString:null}}]}});
// reify-output under npm's default audit/fund settings, plus dry-run, --long and --json diffs.
{
  const defaults={NPM_CONFIG_AUDIT:'true',NPM_CONFIG_FUND:'true'};
  const installed=async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);};
  const tree=dir=>manifest(dir,{dependencies:{parent:'^1.0.0',dep:'^1.0.0'}});
  const vulnerable={dep:[{id:301,name:'dep',url:'https://example.invalid/advisory/301',title:'Reify advisory',severity:'high',vulnerable_versions:'<2.0.0',cwe:[],cvss:{score:7.5,vectorString:null}}]};
  for(const [name,args,before,extra] of [
    ['install-default',['install','--ignore-scripts']],
    ['install-json',['install','--ignore-scripts','--json']],
    ['install-dry-run',['install','--ignore-scripts','--dry-run']],
    ['install-dry-run-json',['install','--ignore-scripts','--dry-run','--json']],
    ['install-dry-run-installed',['install','--ignore-scripts','--dry-run'],installed],
    ['install-noop',['install','--ignore-scripts'],installed],
    ['install-change',['install','--ignore-scripts','dep@1.0.0'],installed],
    ['install-change-json',['install','--ignore-scripts','dep@1.0.0','--json'],installed],
    ['install-change-long',['install','--ignore-scripts','dep@1.0.0','--long'],installed],
    ['install-vulnerable',['install','--ignore-scripts'],undefined,{advisories:vulnerable}],
    ['install-vulnerable-json',['install','--ignore-scripts','--json'],undefined,{advisories:vulnerable}],
    ['install-silent',['install','--ignore-scripts','--silent']],
    ['ci-default',['ci','--ignore-scripts'],installed],
    ['ci-json',['ci','--ignore-scripts','--json'],installed],
    ['ci-dry-run',['ci','--ignore-scripts','--dry-run'],installed],
    ['uninstall-default',['uninstall','--ignore-scripts','parent'],installed],
    ['uninstall-json',['uninstall','--ignore-scripts','parent','--json'],installed],
    ['update-default',['update','--ignore-scripts'],installed],
    ['update-dry-run',['update','--ignore-scripts','--dry-run'],installed],
    ['dedupe-default',['dedupe','--ignore-scripts'],installed],
    ['prune-default',['prune','--ignore-scripts'],installed],
  ])add(`reify-${name}`,args[0],args,tree,{env:defaults,...(before?{before}:{}),...(extra||{})});
}
// audit fix on an installed tree: an in-range transitive fix, and a direct
// semver-major fix that needs --force.
{
  const defaults={NPM_CONFIG_AUDIT:'true',NPM_CONFIG_FUND:'true'};
  const locked=deps=>dir=>{
    const entry=(name,version,extra={})=>{const bytes=tarballs.get(`/${name}-${version}.tgz`);return {version,resolved:`${registry}${name}-${version}.tgz`,integrity:'sha512-'+createHash('sha512').update(bytes).digest('base64'),...extra};};
    const packages={'':{name:'readiness-case',version:'1.0.0',dependencies:deps}};
    if(deps.parent)packages['node_modules/parent']=entry('parent','1.0.0',{dependencies:{dep:'^1.0.0'}});
    packages['node_modules/dep']=entry('dep','1.0.0');
    manifest(dir,{dependencies:deps});write(dir,'package-lock.json',{name:'readiness-case',version:'1.0.0',lockfileVersion:3,requires:true,packages});
  };
  const ci=async ctx=>{const p=await ctx.exec(['ci','--ignore-scripts','--no-audit']);if(p.exit!==0)throw new Error(p.stderr);};
  const advisory=range=>({dep:[{id:401,name:'dep',url:'https://example.invalid/advisory/401',title:'Fix advisory',severity:'high',vulnerable_versions:range,cwe:[],cvss:{score:7.5,vectorString:null}}]});
  for(const [name,deps,range,flags] of [
    ['transitive',{parent:'^1.0.0'},'<1.1.0',[]],
    ['transitive-json',{parent:'^1.0.0'},'<1.1.0',['--json']],
    ['transitive-dry',{parent:'^1.0.0'},'<1.1.0',['--dry-run']],
    ['transitive-legacy-peer',{parent:'^1.0.0'},'<1.1.0',['--legacy-peer-deps']],
    ['direct-major',{dep:'^1.0.0'},'<2.0.0',[]],
    ['direct-major-force',{dep:'^1.0.0'},'<2.0.0',['--force']],
    ['direct-major-force-json',{dep:'^1.0.0'},'<2.0.0',['--force','--json']],
  ])add(`audit-fix-${name}`,'audit',['audit','fix','--ignore-scripts',...flags],locked(deps),{env:defaults,before:ci,advisories:advisory(range)});
}
probePackages.set('audit-bundler',{name:'audit-bundler','dist-tags':{latest:'2.0.0'},versions:Object.fromEntries(['1.0.0','1.1.0','2.0.0'].map(version=>[version,{name:'audit-bundler',version,dependencies:{'audit-leaf':version==='2.0.0'?'^2.0.0':'^1.0.0'},bundleDependencies:['audit-leaf']}]))});
for(const flags of [[],['--json']])add(`f1-audit-bundled${flags.length?'-json':''}`,'audit',['audit',...flags],dir=>{
  manifest(dir,{dependencies:{'audit-bundler':'^1.0.0'}});write(dir,'package-lock.json',{name:'readiness-case',version:'1.0.0',lockfileVersion:3,requires:true,packages:{'':{name:'readiness-case',version:'1.0.0',dependencies:{'audit-bundler':'^1.0.0'}},'node_modules/audit-bundler':{version:'1.0.0',dependencies:{'audit-leaf':'^1.0.0'},bundleDependencies:['audit-leaf']},'node_modules/audit-bundler/node_modules/audit-leaf':{version:'1.0.0',inBundle:true}}});
},{advisories:{'audit-leaf':[{id:107,name:'audit-leaf',url:'https://example.invalid/advisory/107',title:'Bundled advisory',severity:'high',vulnerable_versions:'<1.1.0',cwe:[],cvss:{score:7.5,vectorString:null}}]}});
for(const [name,range] of [['breaking','<2.0.0'],['in-range','<1.1.0'],['unfixable','*']])for(const flags of [[],['--json']])add(`cli-audit-${name}${flags.length?'-json':''}`,'audit',['audit',...flags],auditTree,{advisories:{'audit-leaf':[{id:101,name:'audit-leaf',url:'https://example.invalid/advisory/101',title:'Fixture advisory',severity:'moderate',vulnerable_versions:range,cwe:['CWE-400'],cvss:{score:5.3,vectorString:null}}]}});
for(const spec of ['1','>=1'])for(const fields of [['version'],['name','version']])for(const flags of [[],['--json']])add(`cli-view-${spec.replace('>=','gte-')}-${fields.join('-')}${flags.length?'-json':''}`,'view',['view',`dep@${spec}`,...fields,...flags]);
const fundingTree=dir=>{manifest(dir,{dependencies:{parent:'1.0.0',dep:'1.0.0'}});manifest(path.join(dir,'node_modules/parent'),{name:'parent',funding:[{type:'individual',url:'https://example.invalid/parent'},'https://example.invalid/other'],dependencies:{child:'1.0.0'}});manifest(path.join(dir,'node_modules/parent/node_modules/child'),{name:'child',funding:'https://example.invalid/child'});manifest(path.join(dir,'node_modules/dep'),{name:'dep',funding:'https://example.invalid/parent'});};
for(const flags of [[],['--json']])add(`cli-fund-tree${flags.length?'-json':''}`,'fund',['fund',...flags],fundingTree);
add('cli-fund-package','fund',['fund','dep','--browser=false'],fundingTree);
add('cli-fund-package-missing','fund',['fund','parent','--browser=false'],installed);

for(const [name,flags] of [['json',['--json']],['human',[]]])add(`cli-fund-normalize-${name}`,'fund',['fund',...flags],dir=>{
  manifest(dir,{funding:'https://example.invalid/root',dependencies:{parent:'1.0.0',dep:'1.0.0'}});
  manifest(path.join(dir,'node_modules/parent'),{name:'parent',funding:[{url:'ftp://invalid'},'https://example.invalid/partial'],dependencies:{child:'1.0.0'}});
  manifest(path.join(dir,'node_modules/parent/node_modules/child'),{name:'child',funding:{type:'individual',url:'https://example.invalid/child'}});
  manifest(path.join(dir,'node_modules/dep'),{name:'dep',funding:[]});
});
for(const which of ['1','2','9','0'])add(`cli-fund-which-${which}`,'fund',['fund','parent',`--which=${which}`,'--browser=false'],fundingTree);
const overrideTree=dir=>{manifest(dir,{dependencies:{parent:'1.0.0'},overrides:{parent:{dep:'2.0.0'}}});manifest(path.join(dir,'node_modules/parent'),{name:'parent',dependencies:{dep:'^1.0.0'}});manifest(path.join(dir,'node_modules/dep'),{name:'dep',version:'2.0.0'});};
for(const flags of [[],['--json']])add(`cli-ls-nested-override${flags.length?'-json':''}`,'ls',['ls','--all',...flags],overrideTree);
for(const flags of [[],['--json']])add(`cli-explain-nested-override${flags.length?'-json':''}`,'explain',['explain','dep',...flags],overrideTree);

const cliWorkspaceTree=dir=>{
  manifest(dir,{workspaces:['modules/*']});
  manifest(path.join(dir,'modules/a'),{name:'a',dependencies:{dep:'^1.0.0'},private:true});
  manifest(path.join(dir,'modules/b'),{name:'b',dependencies:{parent:'^1.0.0'}});
  manifest(path.join(dir,'node_modules/dep'),{name:'dep'});
  manifest(path.join(dir,'node_modules/parent'),{name:'parent'});
  for(const name of ['a','b'])fs.symlinkSync(path.join(dir,'modules',name),path.join(dir,'node_modules',name),'junction');
};
for(const [name,args] of [['workspace',['ls','-w','a']],['workspace-json',['ls','-w','a','--json']],['global',['ls','-g']]])add(`cli-ls-${name}`,'ls',args,cliWorkspaceTree,{before:async ctx=>{if(args.includes('-g'))manifest(path.join(ctx.env.NPM_CONFIG_PREFIX,process.platform==='win32'?'node_modules/dep':'lib/node_modules/dep'),{name:'dep'});}});
for(const [name,args] of [['workspace',['outdated','-w','a']],['workspace-json',['outdated','-w','a','--json']],['global',['outdated','-g']],['global-json',['outdated','-g','--json']]])add(`cli-outdated-${name}`,'outdated',args,cliWorkspaceTree,{before:async ctx=>{if(args.includes('-g'))manifest(path.join(ctx.env.NPM_CONFIG_PREFIX,process.platform==='win32'?'node_modules/dep':'lib/node_modules/dep'),{name:'dep'});}});
for(const [name,selector] of [['workspace','.workspace'],['private',':private'],['is',':is(.workspace, #dep)'],['attribute','[name|=readiness]'],['array','[keywords~=tool]']])add(`cli-query-${name}`,'query',['query',selector],dir=>{cliWorkspaceTree(dir);edit(path.join(dir,'node_modules/dep'),p=>{p.keywords=['build','tool'];});});
for(const [name,flags] of [['list',[]],['json',['--json']],['long',['-l']]])add(`cli-config-${name}`,'config',['config','list',...flags],dir=>{manifest(dir);write(dir,'.npmrc','save-prefix=~\n');});

for(const flags of [[],['--json'],['--silent']])add(`cli-audit-fix-unfixable${flags.join('')}`,'audit',['audit','fix',...flags],dir=>manifest(dir,{dependencies:{dep:'^1.0.0'}}),{before:async ctx=>{securityAdvisories={};const result=await ctx.exec(['install','--ignore-scripts']);if(result.exit!==0)throw new Error(result.stderr);},advisories:{dep:[{id:102,name:'dep',url:'https://example.invalid/advisory/102',title:'No patched release',severity:'high',vulnerable_versions:'*',cwe:[],cvss:{score:7.5,vectorString:null}}]}});

for(const flags of [[],['--json']])add(`cli-audit-multiple-severities${flags.join('')}`,'audit',['audit',...flags],auditTree,{advisories:{'audit-leaf':['low','high'].map((severity,i)=>({id:103+i,name:'audit-leaf',url: 'https://example.invalid/advisory/'+(103+i),title:severity+' advisory',severity,vulnerable_versions:'<2.0.0',cwe:[],cvss:{score:i?7.5:3,vectorString:null}}))}});
for(const flags of [[],['--json']])add(`cli-audit-authenticated${flags.join('')}`,'audit',['audit',...flags],auditTree,{auth:true,advisoryAuth:true,advisories:{'audit-leaf':[{id:105,name:'audit-leaf',url:'https://example.invalid/advisory/105',title:'Authenticated advisory',severity:'high',vulnerable_versions:'<2.0.0',cwe:[],cvss:{score:7.5,vectorString:null}}]}});
add('cli-query-workspace-with-file-link','query',['query','.workspace'],dir=>{cliWorkspaceTree(dir);edit(dir,p=>{p.dependencies={local:'file:./local'};});manifest(path.join(dir,'local'),{name:'local'});fs.symlinkSync(path.join(dir,'local'),path.join(dir,'node_modules/local'),'junction');});
// Small registry graphs isolate Arborist's placement order from network state.
const hostLibc=process.platform==='linux'&&!process.report.getReport().header.glibcVersionRuntime?'musl':'glibc';
for(const [name,versions] of Object.entries({
  branch:{'1.0.0':{dependencies:{'alpha-parent':'1.0.0',shared:'2.0.0'}}},
  'alpha-parent':{'1.0.0':{dependencies:{shared:'1.0.0'}}},
  'a-dev':{'1.0.0':{dependencies:{shared:'1.0.0'}}},
  'z-prod':{'1.0.0':{dependencies:{shared:'2.0.0'}}},
  shared:{'1.0.0':{},'2.0.0':{}},
  'a-star-peer-consumer':{'1.0.0':{peerDependencies:{shared:'*'}}},
  'pinning-optional-owner':{'1.0.0':{peerDependencies:{shared:'1.0.0'},peerDependenciesMeta:{shared:{optional:true}}}},
  'z-pinning-parent':{'1.0.0':{dependencies:{'pinning-optional-owner':'1.0.0'}}},
  'replaced-provider':{'1.0.0':{},'2.0.0':{dependencies:{'replaced-provider-child':'1.0.0'}}},
  'cycled-provider':{'1.0.0':{},'2.0.0':{dependencies:{'cycle-a':'1.0.0'}}},
  'cycle-a':{'1.0.0':{dependencies:{'cycle-b':'1.0.0'}}},
  'cycle-b':{'1.0.0':{dependencies:{'cycle-a':'1.0.0'}}},
  'a-star-cycled-consumer':{'1.0.0':{peerDependencies:{'cycled-provider':'*'}}},
  'z-cycled-pinner':{'1.0.0':{peerDependencies:{'cycled-provider':'1.0.0'},peerDependenciesMeta:{'cycled-provider':{optional:true}}}},
  'z-cycled-parent':{'1.0.0':{dependencies:{'z-cycled-pinner':'1.0.0'}}},
  'replaced-provider-child':{'1.0.0':{}},
  'a-star-replaced-consumer':{'1.0.0':{peerDependencies:{'replaced-provider':'*'}}},
  'b-replaced-pinner':{'1.0.0':{peerDependencies:{'replaced-provider':'1.0.0'},peerDependenciesMeta:{'replaced-provider':{optional:true}}}},
  'aa-shared-peer-one':{'1.0.0':{peerDependencies:{shared:'^1.0.0'}}},
  'ab-shared-peer-two':{'1.0.0':{peerDependencies:{shared:'^2.0.0'}}},
  'eresolve-peer-two':{'1.0.0':{peerDependencies:{shared:'^2.0.0'}}},
  'alias-held':{'1.0.0':{}},
  'deprecated-pkg':{'1.0.0':{deprecated:'Use shared instead.'}},
  'deprecated-empty':{'1.0.0':{deprecated:''}},
  'deprecated-multiline':{'1.0.0':{deprecated:'First line.\nSecond line.'}},
  'z-alias-optional-peer-owner':{'1.0.0':{peerDependencies:{'@alias/native':'npm:shared@>=2.0.0'},peerDependenciesMeta:{'@alias/native':{optional:true}}}},
  'steered-plugin':{'1.0.0':{peerDependencies:{shared:'^1.0.0'}},'2.0.0':{peerDependencies:{shared:'^2.0.0'}}},
  'a-steers-plugin':{'1.0.0':{peerDependencies:{'steered-plugin':'^1.0.0'}}},
  'b-steers-plugin':{'1.0.0':{peerDependencies:{'steered-plugin':'^1.0.0'}}},
  'a-steers-indirectly':{'1.0.0':{peerDependencies:{'b-steers-plugin':'1.0.0'}}},
  'z-bridge':{'1.0.0':{peerDependencies:{'steered-plugin':'^1.0.0'}},'2.0.0':{peerDependencies:{'steered-plugin':'^2.0.0'}}},
  'a-bridge-peer':{'1.0.0':{peerDependencies:{'z-bridge':'*'}}},
  'other-held':{'1.0.0':{},'2.0.0':{}},
  'z-bad-peer':{'1.0.0':{peerDependencies:{'other-held':'^2.0.0'}}},
  'alias-held-real':{'2.0.0':{}},
  'alias-held-peer-two':{'1.0.0':{peerDependencies:{'alias-held':'^2.0.0'}}},
  'eresolve-z-peer-one':{'1.0.0':{peerDependencies:{shared:'^1.0.0'}}},
  'eresolve-optional-two':{'1.0.0':{peerDependencies:{shared:'>=2.0.0'},peerDependenciesMeta:{shared:{optional:true}}}},
  'a-ws-trigger':{'1.0.0':{dependencies:{dep:'^1.0.0'}}},
  'b-ws-early':{'1.0.0':{dependencies:{shared:'2.0.0'}}},
  'z-ws-late':{'1.0.0':{dependencies:{shared:'1.0.0'}}},
  'a-ws-peer-owner':{'1.0.0':{peerDependencies:{'b-ws-peer-member':'1.0.0',shared:'*'}}},
  'b-ws-peer-member':{'1.0.0':{peerDependencies:{shared:'*'}}},
  'virtual-peer-owner':{'1.0.0':{dependencies:{'virtual-peer-plugin':'1.0.0'}}},
  'virtual-peer-plugin':{'1.0.0':{devDependencies:{dep:'^1.0.0'},peerDependencies:{dep:'>=1.0.0'},peerDependenciesMeta:{dep:{optional:true}}}},
  'virtual-peer-parent':{'1.0.0':{dependencies:{'virtual-peer-required':'1.0.0'},devDependencies:{dep:'^1.0.0'},peerDependencies:{dep:'>=2.0.0'}}},
  'virtual-peer-required':{'1.0.0':{devDependencies:{dep:'^1.0.0'},peerDependencies:{dep:'>=1.0.0'}}},
  'metadata-probe':{'1.0.0':{license:'MIT',funding:'https://example.invalid/funding',workspaces:['packages/*']}},
  'overlap-owner':{'1.0.0':{optionalDependencies:{shared:'1.0.0'},peerDependencies:{shared:'1.0.0'},peerDependenciesMeta:{shared:{optional:true}}}},
  'overlap-wrapper':{'1.0.0':{dependencies:{'overlap-owner':'1.0.0'}}},
  'overlap-missing':{'1.0.0':{optionalDependencies:{shared:'9.0.0'},peerDependencies:{shared:'2.0.0'},peerDependenciesMeta:{shared:{optional:true}}}},
  'a-late-peer':{'1.0.0':{peerDependencies:{shared:'^2.0.0'},peerDependenciesMeta:{shared:{optional:true}}}},
  'b-late-writer':{'1.0.0':{dependencies:{shared:'^1.0.0'}}},
  'b-late-required':{'1.0.0':{peerDependencies:{shared:'^1.0.0'}}},
  'a-late-peer-children':{'1.0.0':{peerDependencies:{'late-provider':'2.0.0'},peerDependenciesMeta:{'late-provider':{optional:true}}}},
  'b-late-writer-children':{'1.0.0':{dependencies:{'late-provider':'1.0.0'}}},
  'late-provider':{'1.0.0':{dependencies:{shared:'1.0.0'}},'2.0.0':{dependencies:{shared:'2.0.0'}}},
  'a-unsupported-parent':{'1.0.0':{os:[process.platform==='win32'?'darwin':'win32'],dependencies:{'shared-native':'1.0.0'}}},
  'shared-native':{'1.0.0':{os:[process.platform],cpu:[process.arch]}},
  'platform-scalar':{'1.0.0':{os:process.platform,cpu:process.arch,libc:hostLibc}},
  'platform-array':{'1.0.0':{os:[process.platform],cpu:[process.arch],libc:[hostLibc]}},
  'platform-full':{'1.0.0':{license:'MIT',libc:hostLibc}},
  'fresh-packument':{'1.0.0':{}},
  'historic-metadata':{'1.0.0':{deprecated:false,license:{type:'MIT'},bundleDependencies:[],bundledDependencies:[],scripts:{postinstall:'node -p 123'}}},
  'bundle-owner':{'1.0.0':{dependencies:{'bundled-leaf':'1.0.0'},bundleDependencies:['bundled-leaf']}},
  'peer-entry':{'1.0.0':{peerDependencies:{'peer-parent':'1.0.0'}}},
  'peer-parent':{'1.0.0':{dependencies:{shared:'1.0.0'}}},
  'z-peer-entry':{'1.0.0':{peerDependencies:{'a-peer-parent':'1.0.0'}}},
  'a-peer-parent':{'1.0.0':{dependencies:{shared:'1.0.0'}}},
  'b-regular':{'1.0.0':{dependencies:{shared:'2.0.0'}}},
  'b-mid':{'1.0.0':{dependencies:{'c-old':'2.0.0','d-new':'2.0.0'}},'2.0.0':{dependencies:{'c-old':'3.0.0','d-new':'2.0.0'}}},
  'c-old':{'1.0.0':{},'2.0.0':{dependencies:{shared:'^1.0.0'}},'3.0.0':{dependencies:{'z-passive':'2.0.0'}}},
  'd-new':{'1.0.0':{},'2.0.0':{dependencies:{shared:'^2.0.0'}}},
  'z-passive':{'1.0.0':{},'2.0.0':{dependencies:{shared:'^1.0.0'}}},
  'optional-peer-owner':{'1.0.0':{dependencies:{'peer-consumer':'1.0.0'},peerDependencies:{shared:'^1.0.0'},peerDependenciesMeta:{shared:{optional:true}}}},
  'peer-consumer':{'1.0.0':{peerDependencies:{shared:'*'}}},
  'legacy-engines':{'1.0.0':{engines:['node >= 0.8.0']}},
  'z-peer-source':{'1.0.0':{dependencies:{'a-peer-plugin':'1.0.0',shared:'2.0.0'}}},
  'a-peer-plugin':{'1.0.0':{peerDependencies:{shared:'^2.0.0'}}},
  'z-normal-peer-owner':{'1.0.0':{dependencies:{'a-broad-peer-plugin':'1.0.0',shared:'1.0.0'}}},
  'a-broad-peer-plugin':{'1.0.0':{peerDependencies:{shared:'*'}}},
  'nested-optional-owner':{'1.0.0':{dependencies:{'nested-optional-plugin':'1.0.0'}}},
  'nested-optional-plugin':{'1.0.0':{peerDependencies:{shared:'^2.0.0'},peerDependenciesMeta:{shared:{optional:true}}}},
  'legacy-owner':{'1.0.0':{license:'MIT',bin:'index.js',dependencies:{shared:'>=1.0.0'},optionalDependencies:{'legacy-native':'1.0.0'},peerDependencies:{dep:'*'},peerDependenciesMeta:{dep:{optional:true}}}},
  'skipped-native-parent':{'1.0.0':{os:[process.platform==='win32'?'darwin':'win32'],dependencies:{'skipped-native-only-dep':'1.0.0'}}},
  'skipped-native-only-dep':{'1.0.0':{}},
  'peer-clash-pinned-host':{'1.0.0':{dependencies:{'ab-shared-peer-two':'1.0.0',shared:'1.0.0'}}},
  'peer-clash-free-host':{'1.0.0':{dependencies:{'ab-shared-peer-two':'1.0.0'}}},
  'peer-clash-peer-host':{'1.0.0':{dependencies:{'ab-shared-peer-two':'1.0.0'},peerDependencies:{shared:'>=1.0.0'}}},
  'peer-clash-optional-peer-host':{'1.0.0':{dependencies:{'nested-optional-plugin':'1.0.0'},peerDependencies:{shared:'>=1.0.0'}}},
  'peer-clash-host':{'1.0.0':{dependencies:{'aa-shared-peer-one':'1.0.0','ab-shared-peer-two':'1.0.0'}}},
  'legacy-native':{'1.0.0':{license:'MIT',os:[process.platform==='win32'?'darwin':'win32']}},
  'multi-native':{'1.0.0':{os:[process.platform==='win32'?'darwin':'win32','freebsd'],cpu:[process.arch==='x64'?'arm64':'x64']}},
  'dated-pkg':{'1.0.0':{},'1.1.0':{},'2.0.0':{}},
  'dated-parent':{'1.0.0':{dependencies:{'dated-pkg':'*'}}},
  'signed-a':{'1.0.0':{}},
  'signed-b':{'1.0.0':{}},
  'signed-bad':{'1.0.0':{}},
  'unsigned-pkg':{'1.0.0':{}},
})){
  const packed={};
  for(const [version,fields]of Object.entries(versions)){
    const dir=path.join(root,'tarballs',`${name}-${version}`);manifest(dir,{name,version,...fields});write(dir,'index.js','module.exports = 1;\n');
    if(name==='bundle-owner'){
      manifest(path.join(dir,'node_modules/bundled-leaf'),{name:'bundled-leaf',license:'MIT',bin:{'bundled-leaf-cli':'bin/leaf.js'},dependencies:{'bundled-transitive':'1.0.0'}});
      write(path.join(dir,'node_modules/bundled-leaf'),'bin/leaf.js','#!/usr/bin/env node\nconsole.log("bundled leaf");\n');
      manifest(path.join(dir,'node_modules/bundled-leaf/node_modules/bundled-transitive'),{name:'bundled-transitive',license:'ISC',bin:'bin/transitive.js'});
      write(path.join(dir,'node_modules/bundled-leaf/node_modules/bundled-transitive'),'bin/transitive.js','#!/usr/bin/env node\nconsole.log("bundled transitive");\n');
    }
    const p=await packOracleFixture(dir);if(p.exit!==0)throw new Error(`pack ${name}-${version} failed: exit=${p.exit} err=${p.error} stdout=${p.stdout} stderr=${p.stderr}`);
    const bytes=fs.readFileSync(path.join(dir,`${name}-${version}.tgz`));tarballs.set(`/${name}-${version}.tgz`,bytes);
    packed[version]={name,version,...fields,dist:{tarball:`${registry}${name}-${version}.tgz`,integrity:'sha512-'+createHash('sha512').update(bytes).digest('base64')}};
  }
  probePackages.set(name,{name,'dist-tags':{latest:Object.keys(versions).at(-1)},versions:packed});
}
// Publish times for --before (served only in the full packument).
for(const name of ['dated-pkg','dated-parent'])probePackages.get(name).time={created:'2019-12-01T00:00:00.000Z',modified:'2022-01-01T00:00:00.000Z','1.0.0':'2020-01-01T00:00:00.000Z','1.1.0':'2021-01-01T00:00:00.000Z','2.0.0':'2022-01-01T00:00:00.000Z'};
probePackages.get('dated-pkg')['dist-tags'].beta='2.0.0';
// Registry signatures: two valid, one signed over the wrong message, one unsigned.
for(const name of ['signed-a','signed-b','signed-bad']){
  const mani=probePackages.get(name).versions['1.0.0'];
  mani.dist.signatures=[{keyid:signingKeyId,sig:registrySignature(`${name}@1.0.0:${name==='signed-bad'?'sha512-tampered':mani.dist.integrity}`)}];
}
add('resolver-places-parent-edges-together','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{branch:'1.0.0'}}));
add('resolver-late-optional-peer-provider','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'a-late-peer':'1.0.0','b-late-writer':'1.0.0'}}));
// A required package for another platform: EBADPLATFORM, unless --force,
// which installs it anyway.
add('install-platform-required-os-cpu','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'multi-native':'1.0.0'}}));
for(const flags of [[],['--force'],['--force','--package-lock-only']])add('install-platform-required'+flags.join(''),'install',['install','--ignore-scripts',...flags],dir=>manifest(dir,{dependencies:{'legacy-native':'1.0.0'}}));
add('materialization-shared-optional-native','install',['install','--ignore-scripts'],dir=>manifest(dir,{optionalDependencies:{'a-unsupported-parent':'1.0.0','shared-native':'1.0.0'}}));
add('resolver-late-optional-peer-required-provider','install',['install','--ignore-scripts','--silent'],dir=>manifest(dir,{dependencies:{'a-late-peer':'1.0.0','b-late-required':'1.0.0'}}));
add('cli-silent-registry-error','install',['install','--ignore-scripts','--silent'],dir=>manifest(dir,{dependencies:{'silent-missing':'1.0.0'}}));
add('resolver-late-optional-peer-children','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'a-late-peer-children':'1.0.0','b-late-writer-children':'1.0.0'}}));
add('resolver-late-optional-peer-no-save','install',['install','--ignore-scripts','--no-save'],dir=>manifest(dir,{dependencies:{'a-late-peer':'1.0.0','b-late-writer':'1.0.0'}}));
for(const owner of ['overlap-owner','overlap-wrapper','overlap-missing'])add(`resolver-optional-peer-overlap-${owner}`,'install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{[owner]:'1.0.0',shared:'2.0.0'}}));
add('resolver-depth-path-before-dev-class','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'z-prod':'1.0.0'},devDependencies:{'a-dev':'1.0.0'}}));
add('resolver-peer-flags-reach-transitives','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'peer-entry':'1.0.0'}}));
add('resolver-places-peer-set-before-expansion','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'b-regular':'1.0.0','z-peer-entry':'1.0.0'}}));
add('resolver-nesting-preserves-descendant-resolution','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'b-mid':'1.0.0','c-old':'1.0.0','d-new':'1.0.0',shared:'1.0.0'}}));
add('resolver-peer-set-uses-parent-advisory','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'optional-peer-owner':'1.0.0'}}));
add('resolver-peer-set-waits-for-sibling-provider','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{shared:'1.0.0','z-peer-source':'1.0.0'}}));
add('install-preserves-legacy-engines-lock-only','install',['install','--ignore-scripts','--package-lock-only'],dir=>manifest(dir,{dependencies:{'legacy-engines':'1.0.0'}}));
add('install-full-packument-metadata-lock-only','install',['install','--ignore-scripts','--package-lock-only'],dir=>manifest(dir,{dependencies:{'metadata-probe':'1.0.0'}}));
// Native bindings remain in the lockfile on hosts with no matching libc.
const platformForms=dir=>manifest(dir,{optionalDependencies:{'platform-scalar':'1.0.0','platform-array':'1.0.0','platform-full':'1.0.0'}});
for(const flags of [[],['--package-lock-only']])add(`install-platform-forms${flags.length?'-lock-only':''}`,'install',['install','--ignore-scripts',...flags],platformForms);
add('ci-platform-forms','ci',['ci','--ignore-scripts'],platformForms,{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}});
// lockfileVersion 1 carries no package metadata: npm inflates every entry from
// the abbreviated manifest (requires -> optional deps, os, bin; no license).
const legacyLock=dir=>{
  manifest(dir,{dependencies:{'legacy-owner':'1.0.0'}});
  const entry=(name,version,fields={})=>{const {tarball,integrity}=probePackages.get(name).versions[version].dist;return {version,resolved:tarball,integrity,...fields};};
  write(dir,'package-lock.json',{name:'readiness-case',version:'1.0.0',lockfileVersion:1,requires:true,dependencies:{
    'legacy-native':entry('legacy-native','1.0.0',{optional:true}),
    'legacy-owner':entry('legacy-owner','1.0.0',{requires:{'legacy-native':'1.0.0',shared:'>=1.0.0'}}),
    shared:entry('shared','1.0.0'),
  }});
};
for(const flags of [[],['--package-lock-only']])add(`install-v1-lockfile-hydration${flags.length?'-lock-only':''}`,'install',['install','--ignore-scripts',...flags],legacyLock);
add('ci-v1-lockfile-hydration','ci',['ci','--ignore-scripts'],legacyLock);
// Naming a hydrated package re-resolves it from full metadata (license included).
// The named package is the lock's only entry: nothing else refetches its full packument.
add('install-v1-lockfile-named-sole-lock-only','install',['install','metadata-probe@1.0.0','--ignore-scripts','--package-lock-only'],dir=>{
  manifest(dir,{dependencies:{'metadata-probe':'1.0.0'}});
  const {tarball,integrity}=probePackages.get('metadata-probe').versions['1.0.0'].dist;
  write(dir,'package-lock.json',{name:'readiness-case',version:'1.0.0',lockfileVersion:1,requires:true,dependencies:{'metadata-probe':{version:'1.0.0',resolved:tarball,integrity}}});
});
// npm-package-arg rejects protocols it does not know (yarn/pnpm workspace:, patch:, link:).
for(const [name,spec] of [['workspace','workspace:*'],['patch','patch:dep@npm%3A1.0.0#~/.yarn/patches/dep.patch'],['link','link:../elsewhere']])add(`install-unsupported-protocol-${name}`,'install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{dep:'^1.0.0'},devDependencies:{tool:spec}}));
add('install-unsupported-protocol-workspace-member','install',['install','--ignore-scripts'],dir=>{
  manifest(dir,{workspaces:['packages/*']});
  manifest(path.join(dir,'packages/a'),{name:'a',version:'1.0.0'});
  manifest(path.join(dir,'packages/b'),{name:'b',version:'1.0.0',dependencies:{a:'workspace:^'}});
});
// Only each name's effective edge is parsed: optional overrides prod, and
// legacy peer handling loads no peer edges.
add('install-unsupported-protocol-overridden-by-optional','install',['install','--ignore-scripts'],dir=>{
  manifest(dir,{dependencies:{local:'workspace:*'},optionalDependencies:{local:'file:./local'}});
  manifest(path.join(dir,'local'),{name:'local',version:'1.0.0'});
});
add('install-unsupported-protocol-legacy-peer','install',['install','--ignore-scripts','--legacy-peer-deps'],dir=>manifest(dir,{dependencies:{dep:'^1.0.0'},peerDependencies:{tool:'workspace:*'}}));
// npm links cyclic workspace siblings without complaint.
add('install-cyclic-workspaces','install',['install','--ignore-scripts'],dir=>{
  manifest(dir,{workspaces:['packages/*']});
  manifest(path.join(dir,'packages/a'),{name:'a',version:'1.0.0',dependencies:{b:'^1.0.0'}});
  manifest(path.join(dir,'packages/b'),{name:'b',version:'1.0.0',dependencies:{a:'^1.0.0'}});
});
// The full report npm writes beside the debug log, with its paths normalized.
const eresolveReport=({env})=>{const logs=path.join(env.NPM_CONFIG_CACHE,'_logs');const files=fs.existsSync(logs)?fs.readdirSync(logs).filter(f=>f.endsWith('-eresolve-report.txt')):[];return files.map(f=>fs.readFileSync(path.join(logs,f),'utf8').replaceAll(logs,'<logs>').replace(/\d{4}-\d\d-\d\dT\d\d_\d\d_\d\d_\d{3}Z-/g,'<timestamp>-'));};
// A provider placed for a `*` peer is replaced, not nested around, when a later
// package's optional peer pins a version every existing dependent accepts.
// The root's own '*' dependency is replaced too when it accepts the pin.
add('install-optional-peer-replaces-root-star-dep','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{shared:'*','z-pinning-parent':'1.0.0'}}));
for(const flags of [[],['--package-lock-only']])add('install-optional-peer-replaces-star-provider'+flags.join(''),'install',['install','--ignore-scripts',...flags],dir=>manifest(dir,{dependencies:{'a-star-peer-consumer':'1.0.0','z-pinning-parent':'1.0.0'}}));
// The replaced provider's queued dependencies go with it.
// A dependency cycle under the replaced provider goes with it.
// An aliased optional peer resolves by its alias folder only: the real
// package under its own name neither satisfies nor gets replaced for it.
add('install-optional-alias-peer-absent','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{shared:'1.0.0','z-alias-optional-peer-owner':'1.0.0'}}));
add('install-optional-peer-replace-drops-old-cycle','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'a-star-cycled-consumer':'1.0.0','z-cycled-parent':'1.0.0'}}));
add('install-optional-peer-replace-drops-old-deps','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'a-star-replaced-consumer':'1.0.0','b-replaced-pinner':'1.0.0'}}));
// npm's ERESOLVE explanation: a root-held node, a peer set placed beside
// another package's peer, and an optional peer the root pins.
for(const [name,fields,flags=[]] of [
  ['root-holds',{dependencies:{shared:'1.0.0','eresolve-peer-two':'1.0.0'}}],
  ['root-holds-strict',{dependencies:{shared:'1.0.0','eresolve-peer-two':'1.0.0'}},['--strict-peer-deps']],
  // npm loads every root edge's peer set before placing any, so the root-held
  // conflict wins over an earlier placement conflict.
  ['root-holds-before-placement',{dependencies:{'aa-shared-peer-one':'1.0.0','ab-shared-peer-two':'1.0.0'},devDependencies:{dep:'1.0.0','virtual-peer-parent':'1.0.0'}}],
  ['placed-peer',{dependencies:{'eresolve-peer-two':'1.0.0','eresolve-z-peer-one':'1.0.0'}}],
  // Root-held checks that npm settles elsewhere: an absent optional root peer,
  // an alias to another package, and a scoped override of the peer.
  ['root-optional-peer-absent',{dependencies:{shared:'1.0.0'},peerDependencies:{'eresolve-peer-two':'1.0.0'},peerDependenciesMeta:{'eresolve-peer-two':{optional:true}}}],
  ['root-peer-steered',{dependencies:{'a-steers-plugin':'1.0.0','steered-plugin':'*',shared:'1.0.0'}}],
  ['root-peer-steered-indirect',{dependencies:{'a-steers-indirectly':'1.0.0','steered-plugin':'*',shared:'1.0.0'}}],
  ['root-peer-steered-root-bridge',{dependencies:{'a-bridge-peer':'1.0.0','steered-plugin':'*',shared:'1.0.0','z-bridge':'1.0.0'}}],
  // Placement steers around the precheck's conflict, then fails elsewhere:
  // that real failure is the one reported.
  ['root-peer-steered-unrelated-failure',{dependencies:{'a-steers-plugin':'1.0.0','steered-plugin':'*',shared:'1.0.0','other-held':'1.0.0','z-bad-peer':'1.0.0'}}],
  ['root-alias-holds',{dependencies:{'alias-held':'npm:alias-held-real@*','alias-held-peer-two':'1.0.0'}}],
  // An override of an unrelated package leaves the root-held check alone.
  ['root-holds-unrelated-override',{dependencies:{'aa-shared-peer-one':'1.0.0','ab-shared-peer-two':'1.0.0'},devDependencies:{dep:'1.0.0','virtual-peer-parent':'1.0.0'},overrides:{'z-prod':'1.0.0'}}],
  ['root-holds-scoped-override',{dependencies:{shared:'1.0.0','eresolve-peer-two':'1.0.0'},overrides:{'eresolve-peer-two':{shared:'1.0.0'}}}],
  ['optional-root-pin',{devDependencies:{shared:'^1.0.0','eresolve-optional-two':'1.0.0'}}],
])add('install-eresolve-'+name,'install',['install','--ignore-scripts',...flags],dir=>manifest(dir,fields),{observe:eresolveReport});
// legacy-peer-deps / strict-peer-deps are plain config: every command and
// alias accepts them, from the command line or from .npmrc.
{
  const rootHolds=(extra={})=>dir=>manifest(dir,{dependencies:{shared:'1.0.0','eresolve-peer-two':'1.0.0',...extra}});
  const installedLegacy={before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts','--legacy-peer-deps']);if(p.exit!==0)throw new Error(p.stderr);}};
  const lockedLegacy={before:async ctx=>{await installedLegacy.before(ctx);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}};
  for(const [name,args,setup=rootHolds(),extra={}] of [
    ['dedupe',['dedupe','--ignore-scripts','--legacy-peer-deps'],rootHolds(),installedLegacy],
    ['upgrade',['upgrade','--ignore-scripts','--legacy-peer-deps']],
    ['u-strict',['u','--ignore-scripts','--strict-peer-deps']],
    ['in-strict',['in','--ignore-scripts','--strict-peer-deps']],
    ['install-clean',['install-clean','--ignore-scripts','--legacy-peer-deps'],rootHolds(),lockedLegacy],
    ['uninstall',['uninstall','dep','--ignore-scripts','--legacy-peer-deps'],rootHolds({dep:'1.0.0'}),installedLegacy],
    ['exec',['exec','--legacy-peer-deps','--call=node -p 123'],dir=>manifest(dir)],
    ['npmrc-update',['update','--ignore-scripts'],dir=>{rootHolds()(dir);write(dir,'.npmrc','legacy-peer-deps=true\n');}],
  ])add(`peer-config-${name}`,args[0],args,setup,{observe:eresolveReport,...extra});
}
// --before / before= pick only versions published on or before the date.
for(const [name,args,setup=dir=>manifest(dir),extra={}] of [
  ['range',['install','--ignore-scripts','--before=2020-06-01'],dir=>manifest(dir,{dependencies:{'dated-pkg':'^1.0.0'}})],
  ['latest-tag',['install','dated-pkg','--ignore-scripts','--before=2021-06-01']],
  ['dist-tag',['install','dated-pkg@beta','--ignore-scripts','--before=2021-06-01']],
  ['transitive',['install','--ignore-scripts','--before=2020-06-01'],dir=>manifest(dir,{dependencies:{'dated-parent':'1.0.0'}})],
  ['npmrc',['install','--ignore-scripts'],dir=>{manifest(dir,{dependencies:{'dated-pkg':'*'}});write(dir,'.npmrc','before=2020-06-01\n');}],
  ['lock-only',['install','--ignore-scripts','--package-lock-only','--before','2021-06-01T00:00:00.000Z'],dir=>manifest(dir,{dependencies:{'dated-pkg':'*'}})],
  ['etarget-range',['install','dated-pkg@^2.0.0','--ignore-scripts','--before=2021-06-01']],
  ['etarget-version',['install','dated-pkg@2.0.0','--ignore-scripts','--before=2021-06-01']],
  ['update',['update','--ignore-scripts','--before=2021-06-01'],dir=>manifest(dir,{dependencies:{'dated-pkg':'*'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts','--before=2020-06-01']);if(p.exit!==0)throw new Error(p.stderr);}}],
  ['outdated',['outdated','--json','--before=2021-06-01'],dir=>manifest(dir,{dependencies:{'dated-pkg':'*'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts','--before=2020-06-01']);if(p.exit!==0)throw new Error(p.stderr);}}],
])add(`before-${name}`,args[0],args,setup,extra);
// npm audit signatures: registry keys from /-/npm/v1/keys, ECDSA signatures per installed package.
for(const [name,deps,flags=[],extra={}] of [
  ['valid',{'signed-a':'1.0.0','signed-b':'1.0.0'}],
  ['invalid',{'signed-a':'1.0.0','signed-bad':'1.0.0'}],
  ['missing',{'signed-a':'1.0.0','unsigned-pkg':'1.0.0'}],
  ['json',{'signed-a':'1.0.0','signed-bad':'1.0.0','unsigned-pkg':'1.0.0'},['--json']],
  ['json-valid',{'signed-a':'1.0.0'},['--json']],
  ['no-keys',{'unsigned-pkg':'1.0.0'},[],{signingKeys:false}],
  ['non-registry',{'signed-a':'1.0.0',local:'file:./local'}],
  ['no-deps',{}],
])add(`audit-signatures-${name}`,'audit',['audit','signatures',...flags],dir=>{manifest(dir,{dependencies:deps});if(deps.local)manifest(path.join(dir,'local'),{name:'local',version:'1.0.0'});},{signingKeys:true,before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);},...extra});
// A link target whose folder is missing still carries the linking node's flags.
add('install-missing-link-target-dev','install',['install','--ignore-scripts','--package-lock-only'],dir=>manifest(dir,{devDependencies:{cfg:'file:packages/cfg'}}));
// npm ci links a workspace whose folder is missing, leaving a dangling link;
// with --omit=dev the link follows its dev target and is left out.
for(const flags of [[],['--omit=dev']])add('ci-missing-link-target'+flags.join(''),'ci',['ci','--ignore-scripts',...flags],dir=>{
  const root={name:'root',version:'1.0.0',workspaces:['packages/*'],devDependencies:{cfg:'file:packages/cfg'}};
  manifest(dir,root);
  write(dir,'package-lock.json',{name:'root',version:'1.0.0',lockfileVersion:3,requires:true,packages:{'':root,'node_modules/cfg':{resolved:'packages/cfg',link:true},'packages/cfg':{dev:true}}});
});
// A root that depends on itself (file:.) gets a link to the root. The link adds
// no optional-peer edges of its own, so the root's dev dependency stays dev.
// A self link that a production package also reaches (through a peer) is
// not dev, so ci --omit=dev keeps it.
// A production dependency on another copy of the root's name resolves to its
// nested copy, not the self link, which stays dev.
add('ci-omit-dev-self-link-name-nested-elsewhere','ci',['ci','--ignore-scripts','--omit=dev'],dir=>manifest(dir,{name:'shared',dependencies:{'z-prod':'1.0.0'},devDependencies:{shared:'file:.'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}});
add('ci-omit-dev-self-link-reached-by-prod','ci',['ci','--ignore-scripts','--omit=dev'],dir=>manifest(dir,{name:'b-ws-peer-member',dependencies:{'a-ws-peer-owner':'1.0.0'},devDependencies:{'b-ws-peer-member':'file:.'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}});
for(const flags of [[],['--package-lock-only']])add(`install-root-self-link-optional-peer${flags.length?'-lock-only':''}`,'install',['install','--ignore-scripts',...flags],dir=>manifest(dir,{name:'b-ws-peer-member',dependencies:{'a-ws-peer-owner':'1.0.0'},devDependencies:{'b-ws-peer-member':'file:.',dep:'^1.0.0'},peerDependencies:{dep:'*'},peerDependenciesMeta:{dep:{optional:true}}}));
// A bundled link's target has no parent in npm's tree: nothing behind it is inBundle.
for(const flags of [[],['--package-lock-only']])add(`install-bundled-link-target${flags.length?'-lock-only':''}`,'install',['install','--ignore-scripts',...flags],dir=>{
  manifest(dir,{dependencies:{x:'file:x'},bundleDependencies:['x']});
  manifest(path.join(dir,'x'),{name:'x',version:'1.0.0',dependencies:{shared:'1.0.0'}});
});
add('install-v1-lockfile-named-lock-only','install',['install','legacy-owner@1.0.0','--ignore-scripts','--package-lock-only'],legacyLock);
add('install-normalizes-historical-full-metadata','install',['install','--ignore-scripts','--package-lock-only'],dir=>manifest(dir,{dependencies:{'historic-metadata':'1.0.0'}}));
for(const flags of [[],['--package-lock-only']])add(`install-bundled-lock-entries${flags.length?'-lock-only':''}`,'install',['install','--ignore-scripts',...flags],dir=>manifest(dir,{devDependencies:{'bundle-owner':'1.0.0'}}));
// Root bundles carry inBundle but are installed normally (npm-cli's own tree).
add('ci-root-bundled-dependencies','ci',['ci','--ignore-scripts'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'},bundleDependencies:['dep']}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}});
add('ci-bundled-lock-entries','ci',['ci','--ignore-scripts'],dir=>manifest(dir,{devDependencies:{'bundle-owner':'1.0.0'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});}});
probeCacheControl.set('fresh-packument','public, max-age=300');
add('cache-fresh-packument-skips-revalidation','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'fresh-packument':'1.0.0'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);for(const name of ['package-lock.json','node_modules'])fs.rmSync(path.join(ctx.dir,name),{recursive:true,force:true});},observe:({requests})=>({packumentRequests:requests.filter(r=>r.method==='GET'&&r.url==='/fresh-packument').length})});
add('cache-clean-removes-install-store','cache',['cache','clean','--force'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(p.stderr);},observe:({env})=>({storeExists:fs.existsSync(env.RNPM_STORE_DIR)})});
for(const [name,args]of [['install',['install','dep@1.0.0','--ignore-scripts']],['alias',['i','dep@1.0.0','--ignore-scripts']],['view',['view','dep@1.0.0','version']],['ping',['ping','--json']],['custom-agent',['install','dep@1.0.0','--ignore-scripts','--user-agent=parity-probe/1.0']]])add(`registry-request-headers-${name}`,args[0],args,undefined,{observe:({requests})=>requests.filter(r=>r.method==='GET').map(({url,headers})=>({url,headers})).sort((a,b)=>a.url.localeCompare(b.url))});
add('publish-otp-required','publish',['publish','--ignore-scripts'],dir=>{manifest(dir,{name:'otp-pkg'});write(dir,'index.js','1\n');},{auth:true});
add('publish-otp-supplied','publish',['publish','--ignore-scripts','--otp','123456'],dir=>{manifest(dir,{name:'otp-pkg'});write(dir,'index.js','1\n');},{auth:true});
add('publish-otp-required-json','publish',['publish','--ignore-scripts','--json'],dir=>{manifest(dir,{name:'otp-pkg'});write(dir,'index.js','1\n');},{auth:true});
add('publish-401-invalid-token','publish',['publish','--ignore-scripts'],dir=>{manifest(dir,{name:'denied-pkg'});write(dir,'index.js','1\n');},{auth:true});
add('dist-tag-otp-required','dist-tag',['dist-tag','add','otp-pkg@1.0.0','beta'],dir=>manifest(dir,{name:'root'}),{auth:true});
add('dist-tag-otp-supplied','dist-tag',['dist-tag','add','otp-pkg@1.0.0','beta','--otp=123456'],dir=>manifest(dir,{name:'root'}),{auth:true});
add('dist-tag-ls-sorted','dist-tag',['dist-tag','ls','tags-pkg'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-bare-name-lists','dist-tag',['dist-tag','tags-pkg'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-ls-from-manifest','dist-tag',['dist-tag','ls'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-ls-json','dist-tag',['dist-tag','ls','tags-pkg','--json'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-ls-missing','dist-tag',['dist-tag','ls','missing-tags'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-ls-empty','dist-tag',['dist-tag','ls','empty-tags'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-add-already-set','dist-tag',['dist-tag','add','tags-pkg@1.0.0','latest'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-add-range-tag','dist-tag',['dist-tag','add','tags-pkg@1.0.0','^1'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-add-no-version','dist-tag',['dist-tag','add','tags-pkg'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-add-default-tag','dist-tag',['dist-tag','add','tags-pkg@1.1.0','--tag','next'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-set-alias','dist-tag',['dist-tag','set','tags-pkg@1.1.0','next'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-rm','dist-tag',['dist-tag','rm','tags-pkg','beta'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-rm-missing-tag','dist-tag',['dist-tag','rm','tags-pkg','nope'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-unknown-subcommand','dist-tag',['dist-tag','frob','tags-pkg'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-401-bearer','dist-tag',['dist-tag','add','bearer-pkg@1.0.0','beta'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('dist-tag-401-otp-heuristic','dist-tag',['dist-tag','add','heuristic-pkg@1.0.0','beta'],dir=>manifest(dir,{name:'tags-pkg'}),{auth:true});
add('install-missing-package','install',['install','nope-missing']);
add('install-missing-package-range','install',['install','nope-missing@^1.2.0']);
add('install-missing-package-invalid-name','install',['install','BadName']);
add('install-missing-transitive','install',['install'],dir=>manifest(dir,{dependencies:{'nope-missing':'^1.0.0'}}));
add('view-missing-package','view',['view','nope-missing']);
add('view-missing-package-json','view',['view','nope-missing','--json']);
// Transport failures use isolated endpoints and disable retries.
for(const command of ['view','install'])for(const [name,pkg,origin] of [['refused','dep','http://127.0.0.1:1/'],['dns','dep','http://rnpm-network-test.invalid/'],['reset','network-reset',registry],['timeout','network-timeout',registry]])add(`errors-network-${command}-${name}`,command,command==='view'?['view',pkg,'version']:['install',pkg,'--ignore-scripts'],undefined,{before:async({env})=>{env.NPM_CONFIG_REGISTRY=origin;env.NPM_CONFIG_FETCH_RETRIES='0';env.NPM_CONFIG_FETCH_TIMEOUT=name==='timeout'?'500':'10000';env.NO_PROXY='*';}});
for(const [name,flags] of [['missing',[]],['missing-lock-only',['--package-lock-only']]])add('errors-file-'+name,'install',['install','--ignore-scripts',...flags],dir=>manifest(dir,{dependencies:{x:'file:missing'}}));
add('errors-git-unreadable','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{x:'git+'+pathToFileURL(path.join(dir,'absent repo')).href}}),{before:async({env})=>{env.GIT_TERMINAL_PROMPT='0';}});
for(const [name,flags,pkg] of [['prod',[],'dep'],['dev',['--save-dev'],'dep'],['optional',['--save-optional'],'dep'],['peer',['--save-peer'],'dep'],['no-save',['--no-save'],'dep'],['transitive',[],'parent']])add('save-bundle-'+name,'install',['install',pkg+'@1.0.0','--ignore-scripts','--save-bundle',...flags]);
add('save-bundle-sort','install',['install','dep@1.0.0','--ignore-scripts','--save-bundle'],dir=>manifest(dir,{dependencies:{'foo-bar':'npm:dep@1.0.0',foo_bar:'npm:dep@1.0.0'},bundleDependencies:['foo-bar','foo_bar','foo-bar']}));
for(const [name,manifestEol,lockEol] of [['manifest-lf-lock-crlf','\n','\r\n'],['manifest-crlf-lock-lf','\r\n','\n']])add('lock-newlines-'+name,'install',['install','--ignore-scripts'],dir=>{manifest(dir,{dependencies:{dep:'1.0.0'}});write(dir,'package.json',fs.readFileSync(path.join(dir,'package.json'),'utf8').replace(/\n/g,manifestEol));const lock={name:'readiness-case',version:'1.0.0',lockfileVersion:3,requires:true,packages:{'':{name:'readiness-case',version:'1.0.0',dependencies:{dep:'1.0.0'}}}};write(dir,'package-lock.json',(JSON.stringify(lock,null,2)+'\n').replace(/\n/g,lockEol));write(dir,'node_modules/.package-lock.json',(JSON.stringify({...lock,packages:{}},null,2)+'\n').replace(/\n/g,lockEol));},{observe:({dir})=>Object.fromEntries(['package-lock.json','node_modules/.package-lock.json'].map(file=>[file,fs.readFileSync(path.join(dir,file),'utf8').match(/\r\n|\n|\r/g)]))});

const queryMetadataTree=dir=>{installed(dir);edit(path.join(dir,'node_modules/dep'),p=>{p.funding=[{type:'individual',url:'https://example.invalid/support'}];p.engines={node:'>=18'};p.private=true;});};
for(const [name,selector] of [['insensitive','[name=DEP i]'],['attr-object',':attr(engines,[node])'],['attr-object-match',':attr(engines,[node^=">="])'],['attr-array',':attr(funding,[url*="example.invalid"])'],['attr-nested',':attr(funding,:attr([type=individual]))'],['boolean-attribute','[private=true]']])add(`cli-query-${name}`,'query',['query',selector],queryMetadataTree);
add('resolver-nesting-preserves-pending-descendant-edges','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'b-mid':'2.0.0','c-old':'1.0.0','d-new':'1.0.0',shared:'1.0.0','z-passive':'1.0.0'}}));
add('resolver-peer-set-prefers-parent-dependency','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'z-normal-peer-owner':'1.0.0'}}));
add('resolver-nested-optional-peer-conflict','install',['install','--ignore-scripts'],dir=>manifest(dir,{dependencies:{'nested-optional-owner':'1.0.0',shared:'1.0.0'}}));
add('unknown-command','frobnicate-xyz',['frobnicate-xyz']);
add('unknown-command-with-args','frobnicate-xyz',['frobnicate-xyz','a','--json']);
add('install-no-package-lock-writes-hidden','install',['install','--no-package-lock','--ignore-scripts'],dir=>manifest(dir,{dependencies:{dep:'1.0.0'}}));
add('install-no-package-lock-rewrites-stale-hidden','install',['install','--no-package-lock','--ignore-scripts'],dir=>{manifest(dir,{dependencies:{dep:'1.0.0'}});write(dir,'node_modules/.package-lock.json',JSON.stringify({name:'readiness-case',version:'1.0.0',lockfileVersion:3,requires:true,packages:{}},null,4)+'\n');});
add('command-diff','diff',['diff','--diff=dep@1.0.0','--diff=dep@1.1.0']);
for(const provider of ['github','gitlab','circleci']){
  const flags=provider==='circleci'?['--org-id',STAGE_ID,'--project-id',STAGE_ID,'--pipeline-definition-id',STAGE_ID,'--vcs-origin','github.com/mock/repo','--context-id',STAGE_ID]:['--file',provider==='github'?'publish.yml':'.gitlab-ci.yml',provider==='github'?'--repository':'--project','mock/repo','--environment','prod'];
  for(const [name,extra] of [['create',['--yes']],['create-json',['--yes','--json']],['dry-run',['--dry-run']]])add(`trust-create-${provider}-${name}`,'trust',['trust',provider,'dep',...flags,'--allow-publish','--allow-stage-publish',...extra],undefined,{auth:true});
}
for(const [name,args] of [['download',['download',STAGE_ID]],['download-json',['download',STAGE_ID,'--json']],['download-missing',['download']],['download-invalid',['download','nope']]])add(`stage-${name}`,'stage',['stage',...args],undefined,{auth:true});
for(const [name,flags] of [['publish',['--ignore-scripts']],['publish-json',['--ignore-scripts','--json']],['publish-dry-run',['--dry-run','--ignore-scripts']],['publish-dry-run-json',['--dry-run','--ignore-scripts','--json']]])add(`stage-${name}`,'stage',['stage','publish',...flags],undefined,{auth:true});
for(const command of ['install','ci','uninstall','update','outdated','audit','fund'])add(`populated-${command}`,command,command==='uninstall'?['uninstall','parent']:command==='outdated'||command==='audit'||command==='fund'?[command,'--json']:[command,'--ignore-scripts'],dir=>manifest(dir,{dependencies:{parent:'^1.0.0'}}),{before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts']);if(p.exit!==0)throw new Error(`Failed populated setup: ${p.stderr}`);}});
add('cache-add-registry','cache',['cache','add','dep@1.0.0']);
add('cache-list-populated','cache',['cache','ls'],dir=>manifest(dir),{before:async ctx=>{const p=await ctx.exec(['cache','add','dep@1.0.0']);if(p.exit!==0)throw new Error(`Cache seed failed: ${p.stderr}`);}});
// --- layout parity: install strategies, --install-links, offline modes ---
// Shared transitive deps, a peer, bins at two depths, a version conflict and
// a workspace, laid out under each install strategy.
for(const [name,versions] of Object.entries({
  'lay-top-a':{'1.0.0':{bin:{'lay-a':'index.js'},dependencies:{'lay-shared':'^1.0.0','lay-mid':'1.0.0'}}},
  'lay-top-b':{'1.0.0':{dependencies:{'lay-shared':'^1.0.0','lay-peer-user':'1.0.0'}}},
  'lay-mid':{'1.0.0':{bin:{'lay-mid':'index.js'},dependencies:{'lay-shared':'^1.0.0','lay-leaf':'1.0.0'}}},
  'lay-leaf':{'1.0.0':{}},
  'lay-shared':{'1.0.0':{},'2.0.0':{}},
  'lay-peer-user':{'1.0.0':{peerDependencies:{'lay-peer-host':'^1.0.0'}}},
  'lay-peer-host':{'1.0.0':{}},
  '@lay/scoped':{'1.0.0':{dependencies:{'lay-leaf':'1.0.0'}}},
})){
  const packed={};
  // npm pack names a scoped tarball scope-name-version.tgz.
  const file=name.replace(/^@/,'').replace('/','-');
  for(const [version,fields]of Object.entries(versions)){
    const dir=path.join(root,'tarballs',`${file}-${version}`);manifest(dir,{name,version,...fields});write(dir,'index.js','module.exports = 1;\n');
    const p=await packOracleFixture(dir);if(p.exit!==0)throw new Error(`pack ${name}-${version} failed: exit=${p.exit} err=${p.error} stdout=${p.stdout} stderr=${p.stderr}`);
    const bytes=fs.readFileSync(path.join(dir,`${file}-${version}.tgz`));tarballs.set(`/${file}-${version}.tgz`,bytes);
    packed[version]={name,version,...fields,dist:{tarball:`${registry}${file}-${version}.tgz`,integrity:'sha512-'+createHash('sha512').update(bytes).digest('base64')}};
  }
  probePackages.set(name,{name,'dist-tags':{latest:Object.keys(versions).at(-1)},versions:packed});
}
// A second linked install keeps an unchanged scoped store folder: a marker
// dropped into it survives.
{
  const scoped=dir=>manifest(dir,{dependencies:{'@lay/scoped':'1.0.0','lay-top-b':'1.0.0'}});
  const linked=['install','--ignore-scripts','--install-strategy=linked'];
  add('layout-strategy-install-linked-scoped','install',linked,scoped);
  // An optional package for another platform stays out of the store.
  const foreign=dir=>manifest(dir,{dependencies:{'lay-leaf':'1.0.0'},optionalDependencies:{'multi-native':'1.0.0'}});
  add('layout-strategy-install-linked-foreign-optional','install',linked,foreign);
  add('layout-strategy-ci-linked-foreign-optional','ci',['ci','--ignore-scripts','--install-strategy=linked'],foreign,{before:async ctx=>{
    const p=await ctx.exec(linked);if(p.exit!==0)throw new Error(`linked seed failed: ${p.stderr}`);
    fs.rmSync(path.join(ctx.dir,'node_modules'),{recursive:true,force:true});
  }});
  add('layout-strategy-reinstall-linked-scoped','install',linked,scoped,{before:async ctx=>{
    const p=await ctx.exec(linked);if(p.exit!==0)throw new Error(`linked seed failed: ${p.stderr}`);
    const scope=path.join(ctx.dir,'node_modules/.store/@lay');
    for(const key of fs.readdirSync(scope))write(path.join(scope,key),'kept.txt','kept\n');
  }});
}
const layoutTree=dir=>{
  manifest(dir,{workspaces:['packages/*'],dependencies:{'lay-top-a':'1.0.0','lay-top-b':'1.0.0'}});
  manifest(path.join(dir,'packages/w'),{name:'w',version:'1.0.0',dependencies:{'lay-mid':'1.0.0','lay-shared':'^2.0.0'}});
};
const layoutSeed=(flags,remove)=>({before:async ctx=>{const p=await ctx.exec(['install','--ignore-scripts',...flags]);if(p.exit!==0)throw new Error(`layout seed failed: ${p.stderr}`);for(const name of remove)fs.rmSync(path.join(ctx.dir,name),{recursive:true,force:true});}});
for(const [name,flags] of [['nested',['--install-strategy=nested']],['shallow',['--install-strategy=shallow']],['linked',['--install-strategy=linked']],['global-style',['--global-style']],['legacy-bundling',['--legacy-bundling']]]){
  add(`layout-strategy-install-${name}`,'install',['install','--ignore-scripts',...flags],layoutTree);
  add(`layout-strategy-ls-${name}`,'ls',['ls','--all'],layoutTree,layoutSeed(flags,[]));
  add(`layout-strategy-ci-${name}`,'ci',['ci','--ignore-scripts',...flags],layoutTree,layoutSeed(flags,['node_modules','packages/w/node_modules']));
}
// --install-links packs a file: directory outside the project and installs a
// real copy; one inside the project and workspaces stay links.
const layoutLocal=folder=>dir=>{
  const local=path.join(dir,folder);
  manifest(dir,{dependencies:{local:'file:'+folder,'lay-top-b':'1.0.0'}});
  manifest(local,{name:'local',version:'1.0.0',bin:{'local-cli':'cli.js'},dependencies:{'lay-shared':'^1.0.0'}});
  write(local,'cli.js','#!/usr/bin/env node\nconsole.log("local");\n');
};
for(const [name,folder] of [['external','../local'],['internal','./local']]){
  add(`layout-install-links-${name}`,'install',['install','--ignore-scripts','--install-links'],layoutLocal(folder));
  add(`layout-install-links-${name}-ci`,'ci',['ci','--ignore-scripts','--install-links'],layoutLocal(folder),layoutSeed(['--install-links'],['node_modules']));
}
add('layout-install-links-workspace','install',['install','--ignore-scripts','--install-links'],layoutTree);
// Offline modes against a warm cache (request logs compared) and a cold one.
// Which URLs each mode contacts; npm revalidates one packument once per
// spec it resolves, a repeat count that carries no behavior of its own.
const layoutRequests=({requests})=>[...new Set(requests.map(({method,url})=>`${method} ${url}`))].sort();
const layoutOffline=dir=>manifest(dir,{dependencies:{'lay-top-b':'1.0.0'}});
for(const flag of ['--offline','--prefer-offline','--prefer-online','']){
  const tag=flag?flag.slice(2):'cache-default',flags=flag?[flag]:[];
  add(`layout-${tag}-install-warm`,'install',['install','--ignore-scripts',...flags],layoutOffline,{...layoutSeed([],['node_modules','package-lock.json']),observe:layoutRequests});
  add(`layout-${tag}-ci-warm`,'ci',['ci','--ignore-scripts',...flags],layoutOffline,{...layoutSeed([],['node_modules']),observe:layoutRequests});
  add(`layout-${tag}-install-cold`,'install',['install','--ignore-scripts',...flags],layoutOffline,{observe:layoutRequests});
  // A packument that was never cached, and a cached packument whose tarball was not.
  add(`layout-${tag}-install-missing-packument`,'install',['install','lay-mid@1.0.0','--ignore-scripts',...flags],layoutOffline,{...layoutSeed([],[]),observe:layoutRequests});
  add(`layout-${tag}-install-missing-tarball`,'install',['install','lay-shared@2.0.0','--ignore-scripts',...flags],layoutOffline,{...layoutSeed([],[]),observe:layoutRequests});
}
// --- end layout parity ---
// Only stack frames inside npm's JavaScript dependencies or Node internals differ
// by runtime. Preserve the inspected error properties, including its brace.
const normalizeJsFrames=str=>str.replace(/^npm error {5}at .*?(?:node:|[\\/]node_modules[\\/]npm[\\/]node_modules[\\/]).*\r?\n/gm,line=>line.trimEnd().endsWith('{')?'npm error {\n':'');
// npm's rollback on Windows sometimes races its own folder removal and
// warns EPERM; whether it does is timing, not behavior.
const normalizeCleanupRace=str=>str.replace(/^npm warn cleanup .*\r?\n/gm,'');
const normalize=(str,dir,config)=>normalizeJsFrames(normalizeCleanupRace(str)).replaceAll(dir.replaceAll('\\','\\\\'),'<fixture>').replaceAll(dir,'<fixture>').replaceAll(dir.replaceAll('\\','/'),'<fixture>').replaceAll(config.replaceAll('\\','\\\\'),'<config>').replaceAll(config,'<config>').replaceAll(config.replaceAll('\\','/'),'<config>').replaceAll(registry,'<registry>/').replace(/\bin \d+(?:\.\d+)?(?:ms|s|m|h)\b/g,'in <time>').replace(/("time": )\d+/g,'$10').replace(/PONG \d+ms/g,'PONG <time>').replace(/\d{4}-\d\d-\d\dT\d\d_\d\d_\d\d_\d{3}Z-debug-\d+\.log/g,'<timestamp>-debug-0.log').replace(/\d{4}-\d\d-\d\dT\d\d_\d\d_\d\d_\d{3}Z-eresolve-report\.txt/g,'<timestamp>-eresolve-report.txt').replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g,'<uuid>').replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z/g,'<iso-time>').replace(/^(npm@\d+\.\d+\.\d+) .+$/m,'$1 <npm-root>').replace(/\r\n/g,'\n');
function snapshot(dir,config){
  if(!fs.existsSync(dir))return {};
  const result={};const walk=current=>{
    let entries;
    try{entries=fs.readdirSync(current,{withFileTypes:true});}catch(e){if(e.code==='ENOENT')return;throw e;}
    for(const e of entries){
      if(e.name.startsWith('.rnpm-trash')||e.name.startsWith('.rnpm-staging')||e.name==='.rnpm_checkout_done')continue;
      const p=path.join(current,e.name),rel=path.relative(dir,p).replaceAll('\\','/');
      try{
        if(e.isSymbolicLink())result[rel]={link:normalize(fs.readlinkSync(p),dir,config)};
        else if(e.isDirectory())walk(p);
        else if(rel.endsWith('.json')){try{result[rel]=JSON.parse(normalize(fs.readFileSync(p,'utf8'),dir,config));}catch{result[rel]=createHash('sha256').update(fs.readFileSync(p)).digest('hex');}}
        else result[rel]=createHash('sha256').update(fs.readFileSync(p)).digest('hex');
      }catch(err){
        if(err.code==='ENOENT')continue;
        throw err;
      }
    }
  };walk(dir);return result;
}
const stable=v=>JSON.stringify(v,(_,value)=>value&&typeof value==='object'&&!Array.isArray(value)?Object.fromEntries(Object.entries(value).sort(([a],[b])=>a.localeCompare(b))):value);
const results=[];
try{
for(const c of cases){
  if(!matchesCase(c.name))continue;
  const result={name:c.name,command:c.command,args:c.args};
  for(const tool of ['npm','rnpm']){
    const dir=path.join(root,c.name,tool,'project'),config=path.join(root,'config',c.name,tool);fs.mkdirSync(dir,{recursive:true});write(config,'user.npmrc',c.auth==='basic'?`//127.0.0.1:${server.address().port}/:_auth=${Buffer.from('mock-user:mock-pass').toString('base64')}\n`:c.auth?`//127.0.0.1:${server.address().port}/:_authToken=mock-token\n`:'');write(config,'global.npmrc','');c.setup(dir);
    const env={...baseEnv,NPM_CONFIG_USERCONFIG:path.join(config,'user.npmrc'),NPM_CONFIG_GLOBALCONFIG:path.join(config,'global.npmrc'),NPM_CONFIG_PREFIX:path.join(config,'prefix'),NPM_CONFIG_CACHE:path.join(config,'cache'),RNPM_STORE_DIR:path.join(config,'store'),NPM_CONFIG_REGISTRY:registry,NPM_CONFIG_UPDATE_NOTIFIER:'false',NPM_CONFIG_AUDIT:'false',NPM_CONFIG_FUND:'false',NO_COLOR:'1',NPM_CONFIG_UNICODE:'true'};
    Object.assign(env,c.env||{});
    if(c.userconfig)write(config,'user.npmrc',c.userconfig);
    const exec=async args=>{const p=await run(tool==='npm'?process.execPath:binary,tool==='npm'?[npmCli,...args]:args,dir,env,c.input);return p;};
    if(c.before)await c.before({dir,env,exec});
    authScenario=c.authScenario||'';authPolls=0;securityAdvisories=c.advisories||{};securityRequireAuth=!!c.advisoryAuth;signingKeys=!!c.signingKeys;
    const start=requests.length;const p=await exec(c.args);
    write(path.join(root,'logs'),`${c.name}-${tool}.stdout`,p.stdout);write(path.join(root,'logs'),`${c.name}-${tool}.stderr`,p.stderr);
    const files=snapshot(dir,config);
    files['<userconfig>']=fs.existsSync(path.join(config,'user.npmrc'))?normalize(fs.readFileSync(path.join(config,'user.npmrc'),'utf8'),dir,config):null;
    if(c.command==='link')files['<global-prefix>']=JSON.parse(normalize(JSON.stringify(snapshot(path.join(config,'prefix'),config)),dir,config).replaceAll(`/${c.name}/${tool}/project`,`/${c.name}/<tool>/project`));
    result[tool]={exit:p.exit,execution_error:p.error,stdout:normalize(p.stdout,dir,config),stderr:normalize(p.stderr,dir,config),files,requests:requests.slice(start)};
    if(c.observe)result[tool].observation=c.observe({dir,env,requests:requests.slice(start)});
  }
  const a=result.npm,b=result.rnpm;
  const mutations=tool=>tool.requests.filter(r=>['PUT','DELETE','POST'].includes(r.method)).map(({method,url,body})=>({method,url,body:body&&typeof body==='object'&&/^org\.couchdb\.user:/.test(body._id)&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(body.date)?{...body,date:'<timestamp>'}:body}));
  result.comparison={execution:!a.execution_error&&!b.execution_error&&a.exit!==null&&b.exit!==null,exit:a.exit===b.exit,stdout:a.stdout===b.stdout,stderr:a.stderr===b.stderr,files:stable(a.files)===stable(b.files),mutations:stable(mutations(a))===stable(mutations(b))};
  if(c.observe)result.comparison.observation=stable(a.observation)===stable(b.observation);
  result.match=Object.values(result.comparison).every(Boolean);results.push(result);
  // Keep complete comparisons and raw logs without committing multi-megabyte
  // package patches into the report. Hash the full normalized stream first.
  for(const tool of ['npm','rnpm'])for(const stream of ['stdout','stderr']){
    const value=result[tool][stream];result[tool][`${stream}_sha256`]=createHash('sha256').update(value).digest('hex');
    if(value.length>16000){result[tool][`${stream}_truncated`]=true;result[tool][stream]=value.slice(0,16000);}
  }
  console.log(`${result.match?'MATCH':'DIFF'} ${c.name} ${JSON.stringify(result.comparison)}`);
}
}catch(error){results.push({name:'harness-error',match:false,error:String(error.stack||error)});console.error(error);}finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
const git=(...args)=>execFileSync('git',args,{cwd:repo,encoding:'utf8'}).trim();
const expectedCases=cases.filter(c=>matchesCase(c.name)).length;
write(path.dirname(output),path.basename(output),{head:git('rev-parse','HEAD'),binary_revision:option('--binary-revision',null),source_dirty:git('status','--porcelain','--untracked-files=no')!=='',binary_sha256:createHash('sha256').update(fs.readFileSync(binary)).digest('hex'),node:process.version,npm:execFileSync(process.execPath,[npmCli,'--version'],{env:oracleEnv,encoding:'utf8'}).trim(),platform:process.platform,root,expected_cases:expectedCases,normalization:'Fixture/config paths (including JSON escaping), loopback registry origin, CRLF, elapsed summary/ping times, and diagnostic log timestamps. JSON file key order ignored; all fields retained. Full normalized stream hashes retained; streams over 16KB truncated in this report, with complete raw streams in root/logs. Only npm/Node internal JavaScript stack frames removed; error messages and properties retained.',results});
const diffs=results.filter(r=>!r.match);
if(diffs.length>0){
  console.log(`--- DIFF SUMMARY (${diffs.length}) ---`);
  for(const d of diffs){
    const cmp=d.comparison||{};
    const reasons=[];
    if(cmp.exit===false)reasons.push(`exit npm=${d.npm?.exit} rnpm=${d.rnpm?.exit}`);
    if(cmp.stdout===false)reasons.push(`stdout npm=${JSON.stringify((d.npm?.stdout||'').slice(0,160))} rnpm=${JSON.stringify((d.rnpm?.stdout||'').slice(0,160))}`);
    if(cmp.stderr===false)reasons.push(`stderr npm=${JSON.stringify((d.npm?.stderr||'').slice(0,160))} rnpm=${JSON.stringify((d.rnpm?.stderr||'').slice(0,160))}`);
    if(cmp.files===false){
      const af=d.npm?.files||{},bf=d.rnpm?.files||{};
      const keys=[...new Set([...Object.keys(af),...Object.keys(bf)])].sort();
      const bad=keys.filter(k=>stable(af[k])!==stable(bf[k])).slice(0,3);
      reasons.push(`files[${bad.join(', ')}] npm=${JSON.stringify(af[bad[0]])?.slice(0,120)} rnpm=${JSON.stringify(bf[bad[0]])?.slice(0,120)}`);
    }
    if(cmp.mutations===false)reasons.push('mutations mismatch');
    if(cmp.observation===false)reasons.push(`obs npm=${JSON.stringify(d.npm?.observation)?.slice(0,120)} rnpm=${JSON.stringify(d.rnpm?.observation)?.slice(0,120)}`);
    console.log(`FAIL ${d.name} ${JSON.stringify(cmp)} | ${reasons.join(' ; ')}`);
  }
}
console.log(`Evidence: ${output}; ${results.filter(r=>r.match).length}/${results.length} match`);
process.exitCode=results.length>0&&results.length===expectedCases&&results.every(r=>r.match)?0:1;
