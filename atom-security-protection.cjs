/* Atom Security server middleware for Express-compatible Node applications. */
'use strict';
const net = require('node:net');

const singleHeaders=new Set(['host','content-type','content-length','content-encoding','authorization','origin','referer','user-agent','x-original-url','x-rewrite-url']);
function invalid(status,message){const error=new Error(message);error.status=status;throw error;}
function requestHeaders(req){
  const raw=req.rawHeaders||Object.entries(req.headers).flatMap(([key,value])=>[key,String(value)]);
  if(raw.length>256||raw.reduce((size,value)=>size+Buffer.byteLength(value,'latin1'),0)>32768)invalid(431,'Request headers exceed the protected limit');
  const headers=Object.create(null);
  for(let i=0;i<raw.length;i+=2){
    const name=raw[i].toLowerCase(),value=raw[i+1];
    if(!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)||/[\x00-\x08\x0a-\x1f\x7f]/.test(value))invalid(400,'Invalid request header syntax');
    if(headers[name]!==undefined&&singleHeaders.has(name))invalid(400,'Duplicate security-sensitive request header');
    headers[name]=headers[name]===undefined?value:headers[name]+', '+value;
  }
  const length=headers['content-length'],transfer=headers['transfer-encoding'];
  if(transfer!==undefined&&(length!==undefined||transfer.trim().toLowerCase()!=='chunked'))invalid(400,'Ambiguous or unsupported request framing');
  if(length!==undefined){if(!/^[0-9]{1,20}$/.test(length))invalid(400,'Invalid request content length');if(BigInt(length)>65536n)invalid(413,'Request exceeds the protected body limit');}
  if(!['identity',''].includes((headers['content-encoding']||'identity').trim().toLowerCase()))invalid(415,'This request encoding is not enabled for protection');
  if(headers['content-type']!==undefined&&!/^[!#$%&'*+.^_`|~0-9a-z-]+\/[!#$%&'*+.^_`|~0-9a-z-]+$/.test(headers['content-type'].split(';',1)[0].trim().toLowerCase()))invalid(400,'Invalid request media type');
  return headers;
}
function inspectionBody(value,headers){
  if(typeof value==='object'&&!Buffer.isBuffer(value))value=JSON.stringify(value);
  const raw=Buffer.isBuffer(value)?value:Buffer.from(String(value));
  if(raw.length>65536)invalid(413,'Request exceeds the protected body limit');
  const content=headers['content-type']||'',media=content.split(';',1)[0].trim().toLowerCase();
  const text=media.startsWith('text/')||media.endsWith('+json')||media.endsWith('+xml')||['application/json','application/graphql','application/xml','application/x-www-form-urlencoded'].includes(media);
  if(text){
    const charsets=[...content.matchAll(/(?:^|;)\s*charset\s*=\s*("[^"]*"|[^;]*)/gi)];
    if(charsets.length>1||charsets.some(match=>!['utf-8','utf8'].includes(match[1].trim().replace(/^"|"$/g,'').toLowerCase())))invalid(415,'Protected text request bodies require UTF-8');
    let decoded;try{decoded=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);}catch{invalid(400,'Request body is not valid UTF-8');}
    if(decoded.includes('\0'))invalid(400,'Text request body contains a NUL byte');
    return decoded;
  }
  const decoded=raw.toString('utf8');if(Buffer.byteLength(decoded)>65536)invalid(413,'Request exceeds the protected inspection limit');return decoded;
}
function requestTarget(req){
  const target=String(req.originalUrl||req.url),separator=target.indexOf('?');
  const path=separator<0?target:target.slice(0,separator),query=separator<0?'':target.slice(separator+1);
  if(!path.startsWith('/')||path.startsWith('//')||/[\\?#\x00-\x1f\x7f]/.test(path)||query.includes('#')||/[^\x21-\x7e]/.test(query))invalid(400,'Invalid origin-relative request target');
  if(path.length>2048||Buffer.byteLength(query)>2048)invalid(414,'Request target exceeds the protection inspection limit');
  return {path,query};
}

function decoyRoute(path,spec){
  if(typeof path!=='string'||path.length<1||path.length>2048||!path.startsWith('/')||path.includes('//')||/[\\?#%\x00-\x20\x7f-\uffff]/.test(path)||path.split('/').some(part=>part==='.'||part==='..'))throw new Error('Use a canonical ASCII decoy path without encoding, query or fragment');
  if(!spec||typeof spec!=='object'||Array.isArray(spec)||Object.keys(spec).some(key=>!['callback_path','trap_id','status','content_type','body'].includes(key)))throw new Error('Invalid decoy route configuration');
  if(typeof spec.callback_path!=='string'||/[\r\n]/.test(spec.callback_path)||!/^\/api\/v1\/blue\/deception\/trip\/[A-Za-z0-9_-]{24,256}$/.test(spec.callback_path))throw new Error('Use the exact deception callback path returned by trap registration');
  const status=spec.status??200,media=spec.content_type??'text/plain; charset=utf-8',body=spec.body??'';
  if(!Number.isInteger(status)||status<200||status>499)throw new Error('Decoy status must be an integer between 200 and 499');
  if(typeof media!=='string'||media.length>128||/[\r\n]/.test(media)||! /^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+(?:; *charset=(?:utf-8|ascii))?$/.test(media))throw new Error('Invalid decoy media type');
  if(typeof body!=='string'&&!Buffer.isBuffer(body))throw new Error('Decoy body must be text or bytes');
  const bytes=Buffer.from(body);if(bytes.length>65536)throw new Error('Decoy body exceeds 64 KB');
  if(spec.trap_id!==undefined&&(typeof spec.trap_id!=='string'||!/^trp_[a-f0-9]{32}$/.test(spec.trap_id)||/[\r\n]/.test(spec.trap_id)))throw new Error('Invalid registered trap ID');
  return {callback_path:spec.callback_path,trap_id:spec.trap_id,status,media,body:bytes};
}

function verifiedClaims(value){
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length>16||Object.entries(value).some(([name,item])=>! /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(name)||typeof item!=='string'||item.length<1||item.length>256||/[\x00-\x1f\x7f]/.test(item)))throw new Error('Invalid verified identity claims');
  return value;
}
function responsePolicy(value){
  const keys=['no_store','nosniff','hide_server','frame_options','referrer_policy','csp','hsts','csp_report_only','permissions_policy','cross_origin_opener_policy','cross_origin_resource_policy'];
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(key=>!keys.includes(key))||['no_store','nosniff','hide_server'].some(key=>key in value&&typeof value[key]!=='boolean')||('frame_options' in value&&!['DENY','SAMEORIGIN'].includes(value.frame_options))||('referrer_policy' in value&&!['no-referrer','same-origin','strict-origin-when-cross-origin'].includes(value.referrer_policy)))invalid(400,'Invalid response policy');
  for(const key of ['csp','csp_report_only','permissions_policy']){
    if(key in value&&(typeof value[key]!=='string'||!(/^[\x20-\x7e]{1,512}$/.test(value[key]))||/[\r\n]/.test(value[key])))invalid(400,'Invalid response directives');
  }
  if('hsts' in value&&typeof value.hsts!=='boolean'&&(!Number.isInteger(value.hsts)||value.hsts<300||value.hsts>63072000))invalid(400,'Invalid HSTS');
  if('cross_origin_opener_policy' in value&&!['same-origin','same-origin-allow-popups','unsafe-none'].includes(value.cross_origin_opener_policy))invalid(400,'Invalid opener policy');
  if('cross_origin_resource_policy' in value&&!['same-origin','same-site','cross-origin'].includes(value.cross_origin_resource_policy))invalid(400,'Invalid resource policy');
  return value;
}
function hardenResponse(res,policy){
  const original=res.writeHead;
  res.writeHead=function(status,message,headers){
    const supplied=typeof message==='string'?headers:message;
    if(Array.isArray(supplied)){
      const groups=new Map();
      for(let index=0;index<supplied.length;index+=2){const name=String(supplied[index]).toLowerCase();const values=groups.get(name)||[];values.push(supplied[index+1]);groups.set(name,values);}
      for(const [name,values] of groups)this.setHeader(name,values.length===1?values[0]:values);
    }else if(supplied){for(const [name,value] of Object.entries(supplied))this.setHeader(name,value);}
    if(policy.no_store){
      for(const name of ['etag','last-modified','age'])this.removeHeader(name);
      this.setHeader('Cache-Control','no-store, private');this.setHeader('Pragma','no-cache');this.setHeader('Expires','0');
      this.setHeader('CDN-Cache-Control','no-store');this.setHeader('Surrogate-Control','no-store');
    }
    if(policy.nosniff)this.setHeader('X-Content-Type-Options','nosniff');
    if(policy.hide_server){this.removeHeader('Server');this.removeHeader('X-Powered-By');}
    if(policy.frame_options)this.setHeader('X-Frame-Options',policy.frame_options);
    if(policy.referrer_policy)this.setHeader('Referrer-Policy',policy.referrer_policy);
    for(const [key,header] of Object.entries({csp:'Content-Security-Policy',csp_report_only:'Content-Security-Policy-Report-Only',permissions_policy:'Permissions-Policy',cross_origin_opener_policy:'Cross-Origin-Opener-Policy',cross_origin_resource_policy:'Cross-Origin-Resource-Policy'})){
      if(key in policy)this.setHeader(header,policy[key]);
    }
    if(policy.hsts)this.setHeader('Strict-Transport-Security','max-age='+(policy.hsts===true?31536000:policy.hsts)+'; includeSubDomains');
    return typeof message==='string'?original.call(this,status,message):original.call(this,status);
  };
}

function createProtection(options) {
  const base = new URL(options.apiBase);
  if (base.username || base.password || base.search || base.hash || (base.protocol !== 'https:' && !(base.protocol === 'http:' && ['localhost','127.0.0.1','[::1]'].includes(base.hostname)))) throw new Error('Protection requires HTTPS; loopback HTTP is supported for development.');
  if (!options.appId || !options.apiKey) throw new Error('Supply the protected app ID and its server integration key.');
  if(options.inventoryReporting!==undefined&&typeof options.inventoryReporting!=='boolean')throw new Error('Choose whether to report declared component names');
  let inventoryDue=0,inventoryRunning=false;
  const inventoryNode=options.inventoryReporting?require('node:crypto').randomUUID():'';
  function scheduleInventory(){
    if(!options.inventoryReporting||inventoryRunning||Date.now()<inventoryDue)return;
    inventoryRunning=true;inventoryDue=Date.now()+900000;
    void (async()=>{
      try{
        const fs=require('node:fs/promises'),path=require('node:path');
        const file=await fs.open(path.join(process.cwd(),'package.json'),'r');
        let raw;
        try{const stat=await file.stat();if(!stat.isFile()||stat.size>131072)throw new Error('Manifest exceeds inventory limit');const buffer=Buffer.alloc(131073);const {bytesRead}=await file.read(buffer,0,buffer.length,0);if(bytesRead>131072)throw new Error('Manifest exceeds inventory limit');raw=JSON.parse(buffer.subarray(0,bytesRead).toString('utf8'));}finally{await file.close();}
        const names=[...new Set([...Object.keys(raw.dependencies||{}),...Object.keys(raw.optionalDependencies||{})])].filter(n=>/^[a-zA-Z0-9@/._+-]{1,140}$/.test(n)).sort();
        const result=await post('components-report',{node_id:inventoryNode,source:'node-declared',components:names.slice(0,256).map(n=>'npm:'+n),sampled:names.length>256});
        if(result.accepted||result.status==='recent_inventory_retained')inventoryDue=Date.now()+43200000;
      }catch(error){console.warn('Atom Defender component inventory unavailable: '+error.name)}finally{inventoryRunning=false;}
    })();
  }
  const decoys=new Map();
  function addDecoyRoute(path,spec){
    if(!decoys.has(path)&&decoys.size>=64)throw new Error('Configure at most 64 decoy routes');
    decoys.set(path,decoyRoute(path,spec));
  }
  if(options.decoyRoutes!==undefined){
    if(!options.decoyRoutes||typeof options.decoyRoutes!=='object'||Array.isArray(options.decoyRoutes)||Object.keys(options.decoyRoutes).length>64)throw new Error('Configure at most 64 decoy routes');
    for(const [path,spec] of Object.entries(options.decoyRoutes))addDecoyRoute(path,spec);
  }
  async function serveDecoy(req,res,spec,headers,source){
    if(!['GET','HEAD'].includes(req.method)){res.setHeader('Allow','GET, HEAD');return send(res,405,'Decoy routes support GET and HEAD','',req.httpVersionMajor!==2);}
    let recorded=false;
    try{
      if(spec.trap_id){
        const result=await post('deception',{trap_id:spec.trap_id,event_id:require('node:crypto').randomUUID().replaceAll('-',''),protocol:'http',source_ip:source,path:requestTarget(req).path,probe:headers['x-atom-decoy-probe']||''});
        if(result.status!=='recorded')throw new Error('No authenticated decoy acknowledgement');
      }else{
      const response=await fetch(options.apiBase.replace(/\/$/,'')+spec.callback_path,{method:'GET',redirect:'manual',signal:AbortSignal.timeout(options.timeoutMs||3000),headers:headers['user-agent']?{'User-Agent':headers['user-agent'].slice(0,256)}:{}});
      if(response.status!==200){if(response.body)await response.body.cancel();throw new Error('Deception callback rejected');}
      const chunks=[];let size=0;
      if(!response.body)throw new Error('Missing deception acknowledgement');
      for await(const chunk of response.body){size+=chunk.length;if(size>4096)throw new Error('Deception acknowledgement exceeds the response limit');chunks.push(chunk);}
      const result=JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if(!result||Array.isArray(result)||result.status!=='recorded')throw new Error('Deception receiver did not acknowledge the hit');
      }
      recorded=true;
    }catch(error){console.error('Atom Security decoy callback failed: '+error.name);}
    if(req.aborted||res.destroyed||res.writableEnded)return;
    const body=[204,304].includes(spec.status)?Buffer.alloc(0):spec.body;
    res.statusCode=spec.status;
    for(const [name,value] of Object.entries({'Content-Type':spec.media,'Content-Length':String(body.length),'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Atom-Blue-Decoy':'served','X-Atom-Blue-Decoy-Receipt':recorded?'recorded':'unavailable'}))res.setHeader(name,value);
    return res.end(req.method==='HEAD'?undefined:body);
  }
  const inspectionHeaders=options.inspectionHeaders||[];
  if(!Array.isArray(inspectionHeaders)||inspectionHeaders.length>8||inspectionHeaders.some(name=>typeof name!=='string'||! /^[a-z0-9][a-z0-9-]{0,63}$/i.test(name)||/(?:^|-)(?:authorization|cookie|cookies|token|secret|password|credential|key)(?:-|$)/i.test(name)))throw new Error('Choose at most eight additional non-credential inspection headers.');
  const inspectionNames=[...new Set(inspectionHeaders.map(name=>name.toLowerCase()))];
  if (!!options.revokeSession !== !!options.verifySessionRevoked) throw new Error('Session revocation requires the action and a read-back callback.');
  if (options.revokeSession && !options.identify) throw new Error('Session revocation requires an authenticated identify callback.');
  let failureMode = options.failureMode || 'closed';
  if (!['open','closed'].includes(failureMode)) throw new Error('Choose open or closed failureMode.');
  const proxies = new Set(options.trustedProxyIPs || []);
  const maximum=options.maxInflight??64,perClient=options.maxInflightPerClient??8,bodyTimeout=options.bodyTimeoutMs??10000;
  if(!Number.isInteger(maximum)||maximum<1||maximum>4096||!Number.isInteger(perClient)||perClient<1||perClient>4096)throw new Error('Inflight limits must be integers from 1 to 4096');
  if(typeof bodyTimeout!=='number'||!Number.isFinite(bodyTimeout)||bodyTimeout<10||bodyTimeout>300000)throw new Error('bodyTimeoutMs must be finite and between 10 and 300000');
  const clients=new Map(),leases=new WeakMap();
  let active=0,sourceRejections=0,capacityRejections=0,bodyTimeouts=0;
  const url = options.apiBase.replace(/\/$/,'') + '/api/v1/protection/apps/' + encodeURIComponent(options.appId);
  async function post(action, body, timeoutMs=options.timeoutMs||3000) {
    const response = await fetch(url+'/'+action,{method:'POST',redirect:'manual',signal:AbortSignal.timeout(timeoutMs),headers:{'X-API-Key':options.apiKey,'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(!response.ok){const error=new Error('Protection API HTTP '+response.status);error.status=response.status;try{if(response.body)await response.body.cancel();}finally{throw error;}}
    const bytes=new Uint8Array(262144);let size=0;
    if(!response.body)invalid(400,'Invalid protection response');
    for await(const chunk of response.body){if(size+chunk.length>bytes.length)invalid(400,'Protection API response exceeds 256 KB');bytes.set(chunk,size);size+=chunk.length;}
    let result;try{result=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes.subarray(0,size)));}catch{invalid(400,'Invalid protection response');}if(!result||typeof result!=='object')invalid(400,'Invalid protection response');return result;
  }
  const ip = value => { const normalized=String(value||'').replace(/^::ffff:/,'');if(!net.isIP(normalized))throw new Error('Invalid client IP');return normalized; };
  function sourceIP(req,headers) {const peer=ip(req.socket.remoteAddress);if(proxies.has(peer)&&headers['x-forwarded-for']){const chain=headers['x-forwarded-for'].split(',');for(let i=chain.length-1;i>=0;i--){const candidate=ip(chain[i].trim());if(!proxies.has(candidate))return candidate;}}return peer;}
  function prefersHtml(req,status){
    if(!req||(status!==403&&status!==429))return false;
    const h=req.headers||{};
    if(String(h['x-requested-with']||'').toLowerCase()==='xmlhttprequest')return false;
    const dest=String(h['sec-fetch-dest']||'').toLowerCase();
    if(dest&&dest!=='document'&&dest!=='iframe'&&dest!=='frame')return false;
    const accept=String(h.accept||'').toLowerCase();
    const htmlPos=accept.indexOf('text/html');
    if(htmlPos===-1)return false;
    const jsonPos=accept.indexOf('application/json');
    return jsonPos===-1||htmlPos<jsonPos;
  }
  function escapeHtml(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
  function renderBlockHtml(id){
    const safe=escapeHtml(String(id||'').trim());
    const idDisplay=safe||'Unavailable';
    const idBlock=safe
      ?'<div class="id-wrap"><div class="field-label">ID</div><div class="id-box"><code id="atom-decision-id">'+safe+'</code><button type="button" id="atom-copy-btn" class="btn-solid sm">Copy</button></div></div>'
      :'<code id="atom-decision-id" hidden></code>';
    const script="<script>(function(){var copyBtn=document.getElementById('atom-copy-btn'),idEl=document.getElementById('atom-decision-id'),openBtn=document.getElementById('atom-open-report'),backBtn=document.getElementById('atom-back-btn'),mainView=document.getElementById('atom-main-view'),reportView=document.getElementById('atom-report-view'),form=document.getElementById('atom-report-form'),nameInput=document.getElementById('atom-reporter-name'),notesInput=document.getElementById('atom-reporter-notes'),submitBtn=document.getElementById('atom-submit-btn'),statusEl=document.getElementById('atom-report-status');if(copyBtn&&idEl){function copied(){copyBtn.textContent='Copied';setTimeout(function(){copyBtn.textContent='Copy';},1800);}copyBtn.addEventListener('click',function(){var t=idEl.textContent||'';if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(copied,function(){fb(t);});}else{fb(t);}});function fb(t){var i=document.createElement('textarea');i.value=t;i.setAttribute('readonly','');i.style.position='fixed';i.style.opacity='0';document.body.appendChild(i);i.select();try{document.execCommand('copy');copied();}catch(e){}document.body.removeChild(i);}}if(openBtn&&mainView&&reportView){openBtn.addEventListener('click',function(){mainView.hidden=true;reportView.hidden=false;if(nameInput)nameInput.focus();});}if(backBtn&&mainView&&reportView){backBtn.addEventListener('click',function(){reportView.hidden=true;mainView.hidden=false;});}if(form){form.addEventListener('submit',function(ev){ev.preventDefault();var name=(nameInput&&nameInput.value||'').trim();if(!name){if(statusEl){statusEl.textContent='Please enter your name.';statusEl.hidden=false;}return;}if(submitBtn){submitBtn.disabled=true;submitBtn.textContent='Sending...';}if(statusEl){statusEl.hidden=true;statusEl.textContent='';}fetch('/__atom_security/report',{method:'POST',headers:{'Content-Type':'application/json','Accept':'application/json'},body:JSON.stringify({decision_id:(idEl&&idEl.textContent||'').trim(),reporter_name:name,notes:(notesInput&&notesInput.value||'').trim()})}).then(function(r){return r.json().catch(function(){return {};}).then(function(d){return {ok:r.ok,data:d};});}).then(function(res){if(!res.ok)throw new Error((res.data&&(res.data.detail||res.data.error))||'Could not send report.');if(statusEl){statusEl.textContent='Report sent. Our team and AI review have received it.';statusEl.hidden=false;}if(submitBtn){submitBtn.textContent='Sent';submitBtn.disabled=true;}if(nameInput)nameInput.disabled=true;if(notesInput)notesInput.disabled=true;}).catch(function(err){if(statusEl){statusEl.textContent=err&&err.message?err.message:'Could not send report.';statusEl.hidden=false;}if(submitBtn){submitBtn.disabled=false;submitBtn.textContent='Send report';}});});}})();</script>";
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Blocked · Atom Security</title><style>:root{--bg:#ffffff;--card:#ffffff;--ink:#000000;--muted:#525252;--border:#e5e5e5;--surface:#f7f7f7;--btn-bg:#000000;--btn-ink:#ffffff;--btn-hover:#262626}@media(prefers-color-scheme:dark){:root{--bg:#000000;--card:#0a0a0a;--ink:#ffffff;--muted:#a3a3a3;--border:#262626;--surface:#141414;--btn-bg:#ffffff;--btn-ink:#000000;--btn-hover:#d4d4d4}}*{box-sizing:border-box;margin:0;padding:0}html,body{height:100%}body{background:var(--bg);color:var(--ink);font-family:\'Jost\',-apple-system,BlinkMacSystemFont,\'Segoe UI\',sans-serif;display:flex;align-items:center;justify-content:center;padding:24px;-webkit-font-smoothing:antialiased}.card{width:100%;max-width:440px;background:var(--card);border:1px solid var(--border);border-radius:12px;padding:36px 32px;text-align:center}.brand{display:inline-flex;align-items:center;gap:8px;font-family:\'JetBrains Mono\',ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;font-weight:500;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);margin-bottom:20px}h1{font-size:28px;font-weight:600;letter-spacing:-.02em;line-height:1.15;margin-bottom:10px}h2{font-size:20px;font-weight:600;letter-spacing:-.01em;line-height:1.2;margin-bottom:8px}.msg{font-size:15px;line-height:1.5;color:var(--muted);margin-bottom:24px}.id-wrap,.field{text-align:left;margin-bottom:16px}.field-label{display:block;font-family:\'JetBrains Mono\',ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin-bottom:6px}.id-box{display:flex;align-items:center;justify-content:space-between;gap:10px;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:10px 10px 10px 14px}code{font-family:\'JetBrains Mono\',ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;user-select:all}.btn-solid{appearance:none;border:0;background:var(--btn-bg);color:var(--btn-ink);font-family:\'Jost\',-apple-system,BlinkMacSystemFont,\'Segoe UI\',sans-serif;font-size:14px;font-weight:500;padding:10px 16px;border-radius:7px;cursor:pointer;transition:background .15s ease}.btn-solid.sm{flex-shrink:0;font-size:13px;padding:7px 14px;border-radius:6px}.btn-solid:hover:not(:disabled){background:var(--btn-hover)}.btn-solid:disabled{opacity:.55;cursor:default}.btn-outline{appearance:none;background:transparent;color:var(--ink);border:1px solid var(--border);font-family:\'Jost\',-apple-system,BlinkMacSystemFont,\'Segoe UI\',sans-serif;font-size:14px;font-weight:500;padding:10px 16px;border-radius:7px;cursor:pointer;transition:border-color .15s ease}.btn-outline:hover{border-color:var(--ink)}.btn-solid:focus-visible,.btn-outline:focus-visible,input:focus-visible,textarea:focus-visible{outline:2px solid var(--ink);outline-offset:2px}.hint{font-size:13px;line-height:1.5;color:var(--muted);margin-bottom:20px}.actions{display:flex;gap:10px;justify-content:center;margin-top:8px}.actions button{flex:1}input,textarea{width:100%;background:var(--surface);color:var(--ink);border:1px solid var(--border);border-radius:7px;padding:10px 12px;font-family:\'Jost\',-apple-system,BlinkMacSystemFont,\'Segoe UI\',sans-serif;font-size:14px}input[readonly]{font-family:\'JetBrains Mono\',ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;color:var(--muted)}textarea{resize:vertical;min-height:84px}.status{margin-top:14px;padding:10px 12px;border-radius:7px;border:1px solid var(--border);background:var(--surface);font-size:13px;text-align:left;color:var(--ink)}[hidden]{display:none!important}</style></head><body><main class="card" role="main" aria-labelledby="atom-blocked-title"><div class="brand"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z"/></svg><span>Atom Security</span></div><div id="atom-main-view"><h1 id="atom-blocked-title">Blocked</h1><p class="msg">This action has been blocked by Atom Security.</p>'+idBlock+'<p class="hint">Copy this ID or report it below if you feel this was a mistake.</p><button type="button" id="atom-open-report" class="btn-outline" style="width:100%">Report a mistake</button></div><div id="atom-report-view" hidden><h2>Report a mistake</h2><p class="msg">Send your details and we will review this block.</p><form id="atom-report-form" novalidate><div class="field"><label class="field-label" for="atom-reporter-name">Name</label><input id="atom-reporter-name" name="reporter_name" type="text" maxlength="120" required placeholder="Your name"></div><div class="field"><label class="field-label" for="atom-report-id">ID</label><input id="atom-report-id" type="text" readonly value="'+idDisplay+'"></div><div class="field"><label class="field-label" for="atom-reporter-notes">Additional notes</label><textarea id="atom-reporter-notes" name="notes" maxlength="1500" placeholder="What were you trying to do?"></textarea></div><div class="actions"><button type="button" id="atom-back-btn" class="btn-outline">Back</button><button type="submit" id="atom-submit-btn" class="btn-solid">Send report</button></div><div id="atom-report-status" class="status" role="status" hidden></div></form></div></main>'+script+'</body></html>';
  }
  function send(res,status,detail,id='',close=false,req=null){
    res.statusCode=status;
    if(close){res.shouldKeepAlive=false;res.setHeader('Connection','close');}
    if(id)res.setHeader('X-Atom-Blue-Decision',id);
    if(prefersHtml(req,status)){
      res.setHeader('Content-Type','text/html; charset=utf-8');
      res.setHeader('Vary','Accept');
      res.setHeader('Cache-Control','no-store');
      res.setHeader('X-Content-Type-Options','nosniff');
      res.setHeader('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'");
      return res.end(renderBlockHtml(id));
    }
    res.setHeader('Content-Type','application/json');
    if(status===403||status===429)res.setHeader('Vary','Accept');
    res.end(JSON.stringify({detail,decision_id:id}));
  }
  async function receipt(body){try{await post('complete',body);}catch(error){console.error('Atom Security enforcement receipt failed: '+error.name);}}
  function ingress(req,res,next){
    if(leases.has(req)){if(!res.destroyed&&!res.writableEnded)return next();return;}
    let source;
    try{requestTarget(req);source=sourceIP(req,requestHeaders(req));}catch(error){return send(res,error.status||400,'Invalid protected request headers, target or client address','',req.httpVersionMajor!==2);}
    const count=clients.get(source)||0;
    if(count>=perClient||active>=maximum){
      const status=count>=perClient?429:503;if(status===429)sourceRejections++;else capacityRejections++;
      res.setHeader('Retry-After','1');return send(res,status,'Protected request capacity exceeded','',req.httpVersionMajor!==2,req);
    }
    active++;clients.set(source,count+1);
    let ended=false,released=false,pending=0,timer;
    function clearBodyTimer(){if(timer){clearTimeout(timer);timer=undefined;}req.removeListener('end',clearBodyTimer);}
    function release(){
      if(released||!ended||pending)return;
      released=true;active--;const left=clients.get(source)-1;if(left)clients.set(source,left);else clients.delete(source);
      clearBodyTimer();req.removeListener('aborted',done);res.removeListener('finish',done);res.removeListener('close',done);
    }
    function done(){ended=true;clearBodyTimer();release();}
    const lease={
      hold(){pending++;let settled=false;return()=>{if(!settled){settled=true;pending--;release();}};},
      report(payload){
        const settle=lease.hold();
        function finished(){res.removeListener('close',cancelled);void receipt(payload).finally(settle);}
        function cancelled(){res.removeListener('finish',finished);settle();}
        res.once('finish',finished);res.once('close',cancelled);
      },
    };
    leases.set(req,lease);res.once('finish',done);res.once('close',done);req.once('aborted',done);
    if(!req.complete&&!req.readableEnded){
      req.once('end',clearBodyTimer);
      timer=setTimeout(()=>{
        if(req.complete||req.aborted||res.destroyed||res.writableEnded){clearBodyTimer();return;}
        bodyTimeouts++;send(res,408,'Protected request body deadline exceeded','',req.httpVersionMajor!==2);
      },bodyTimeout);
      timer.unref();
    }
    return next();
  }
  async function atomSecurity(req,res,next){
    if(!leases.has(req)){let admitted=false;ingress(req,res,()=>{admitted=true;});if(!admitted)return;}
    if(req.aborted||res.destroyed||res.writableEnded)return;
    scheduleInventory();
    const lease=leases.get(req),settle=lease.hold();
    try{
    let body,headers,path,query,source;
    try{
      headers=requestHeaders(req);
      ({path,query}=requestTarget(req));
      source=sourceIP(req,headers);
      const raw=req.atomRawBody??req.body??'';
      if(Buffer.isBuffer(raw)&&headers['content-length']!==undefined&&BigInt(raw.length)!==BigInt(headers['content-length']))invalid(400,'Request body does not match its content length');
      body=inspectionBody(raw,headers);
      if(!body&&(Number(headers['content-length']||0)>0||headers['transfer-encoding'])&&!Buffer.isBuffer(raw))invalid(400,'Install a bounded body parser before Atom Security protection');
    }catch(error){return send(res,error.status||400,'Request rejected by Atom Security: '+(error.status?error.message:'Invalid client address or request input'),'',req.httpVersionMajor!==2);}
    if(path==='\/__atom_security\/report'&&req.method==='POST'){
      let data={};
      try{data=typeof body==='string'&&body?JSON.parse(body):(req.body&&typeof req.body==='object'?req.body:{});}catch{return send(res,400,'Invalid report payload');}
      const reporter_name=String(data.reporter_name||'').trim().slice(0,120);
      if(!reporter_name)return send(res,400,'Please enter your name');
      try{
        const out=await post('report',{decision_id:String(data.decision_id||'').trim().slice(0,128),reporter_name,notes:String(data.notes||'').trim().slice(0,1500),source_ip:source});
        res.statusCode=200;res.setHeader('Content-Type','application/json');res.setHeader('Cache-Control','no-store');
        return res.end(JSON.stringify({ok:true,report_id:out.id||'',status:out.status||'reviewing'}));
      }catch(error){console.error('Atom Security block report forwarding failed: '+error.name);return send(res,502,'Could not deliver report right now');}
    }
    if(decoys.has(path))return await serveDecoy(req,res,decoys.get(path),headers,source);
    let decision,identity={},resourceAuthorized=true;
    try{
      identity=options.identify?await options.identify(req):{};
      if(!identity||typeof identity!=='object'||Array.isArray(identity)||(identity.sessionId!=null&&typeof identity.sessionId!=='string')||String(identity.sessionId||'').length>256||(identity.roles!==undefined&&(!Array.isArray(identity.roles)||identity.roles.length>32||identity.roles.some(role=>typeof role!=='string'||role.length<1||role.length>64))))throw new Error('Invalid identity metadata');
      verifiedClaims(identity.claims===undefined?{}:identity.claims);
    }catch(error){console.error('Atom Security identity unavailable: '+error.name);if(req.aborted||res.destroyed||res.writableEnded)return;return send(res,503,'Verified application identity unavailable');}
    if(req.aborted||res.destroyed||res.writableEnded)return;
    if(options.authorizeResource){
      try{const result=await options.authorizeResource(req,identity);if(typeof result!=='boolean')throw new Error('Resource authorization must return a boolean');resourceAuthorized=result;}
      catch(error){console.error('Atom Security resource authorization unavailable: '+error.name);return send(res,503,'Verified resource authorization unavailable');}
    }
    try{
      const selected={};for(const name of ['host','content-type','content-length','transfer-encoding','origin','referer','accept','accept-encoding','x-original-url','x-rewrite-url',...inspectionNames])if(headers[name])selected[name]=headers[name];
      decision=await post('evaluate',{path,query,method:req.method,resource_authorized:resourceAuthorized,source_ip:source,body_preview:body,browser_challenge_token:headers['x-atom-challenge-token']||'',session_id:identity.sessionId||'',identity_roles:identity.roles||[],identity_claims:identity.claims||{},connector_features:['response_headers'],user_agent:headers['user-agent']||'',headers:selected});
      if(!decision||!['allow','block','rate_limit','invalidate_session'].includes(decision.action)||typeof decision.decision_id!=='string'||decision.decision_id.length<1||decision.decision_id.length>128||!['open','closed'].includes(decision.failure_mode)){const error=new Error('Invalid protection decision');error.status=400;throw error;}
      failureMode=decision.failure_mode;
      if(decision.response_policy!=null)responsePolicy(decision.response_policy);
      if(decision.response_policy&&Object.keys(decision.response_policy).length&&decision.failure_mode!=='closed')invalid(400,'Response privacy requires closed failure handling');
    }catch(error){console.error('Atom Security evaluation unavailable: '+error.name);if(req.aborted||res.destroyed||res.writableEnded)return;if(failureMode==='closed'||error.status>=300&&error.status<500)return send(res,503,'Protection service unavailable');return next();}
    if(req.aborted||res.destroyed||res.writableEnded)return;
    req.atomSecurity=decision;
    const capabilities=['block_requests',...(options.revokeSession?['invalidate_sessions']:[])];
    if(decision.response_policy)capabilities.push('protect_response_headers');
    if(decision.action!=='allow'){
      let revoked=false;
      if(decision.action==='invalidate_session'&&options.revokeSession&&identity.sessionId){try{await options.revokeSession(identity.sessionId);revoked=!!(await options.verifySessionRevoked(identity.sessionId));}catch(error){console.error('Atom Security session revocation failed: '+error.name);}}
      if(req.aborted||res.destroyed||res.writableEnded)return;
      const status=decision.action==='rate_limit'?429:403;
      if(status===429)res.setHeader('Retry-After','1');
      lease.report({decision_id:decision.decision_id,outcome:'blocked',http_status:status,target_invoked:false,session_revoked:revoked,capabilities});
      return send(res,status,'Request blocked by Atom Security',decision.decision_id,false,req);
    }
    const report={decision_id:decision.decision_id,outcome:'allowed',http_status:200,target_invoked:true,session_revoked:false,capabilities};
    if(decision.response_policy)hardenResponse(res,decision.response_policy);
    res.once('finish',()=>{report.http_status=res.statusCode;});lease.report(report);
    return next();
    }finally{settle();}
  }
  atomSecurity.ingress=ingress;
  atomSecurity.addDecoyRoute=addDecoyRoute;
  atomSecurity.removeDecoyRoute=path=>decoys.delete(path);
  atomSecurity.fetchPublic=async(target,{maxBytes=131072}={})=>{
    if(typeof target!=='string'||!Number.isInteger(maxBytes)||maxBytes<1||maxBytes>131072)throw new Error('Supply a URL and response limit from 1 byte to 128 KB');
    const result=await post('fetch',{url:target,max_bytes:maxBytes},15000);
    if(typeof result.body_base64!=='string'||typeof result.decision_id!=='string'||!Number.isInteger(result.status))throw new Error('Invalid protected fetch response');
    return {...result,body:Buffer.from(result.body_base64,'base64')};
  };
  atomSecurity.resourceStatus=()=>({active,active_clients:clients.size,max_inflight:maximum,max_inflight_per_client:perClient,body_timeout_seconds:bodyTimeout/1000,source_rejections:sourceRejections,capacity_rejections:capacityRejections,body_timeouts:bodyTimeouts});
  let messageActive=0;
  atomSecurity.inspectMessage=async(message,{path,sourceIp,sessionId='',roles=[],format='text',transport='websocket',deliver}={})=>{
    if(typeof deliver!=='function')throw new Error('Supply the server delivery callback; inspection gates that callback.');
    if(!['text','json','xml','csv','form','msgpack','cbor'].includes(format))throw new Error('Unsupported content decoder');
    if(typeof message!=='string'&&!Buffer.isBuffer(message))throw new Error('Supply a text message or Buffer');
    if(Buffer.byteLength(message)>65536)throw new Error('Message exceeds 64 KiB');
    if(messageActive>=8)throw new Error('Message inspection capacity exceeded');
    messageActive++;
    try{
      const encoded=Buffer.isBuffer(message)?{message_base64:message.toString('base64')}:{message};
      const decision=await post('messages',{path,source_ip:sourceIp,session_id:sessionId,identity_roles:roles,transport,content_format:format,...encoded});
      if(!['allow','block'].includes(decision.action)||typeof decision.decision_id!=='string')throw new Error('Invalid message decision');
      if(decision.action==='block'){
        await post('message-receipt',{decision_id:decision.decision_id,outcome:'blocked'});
        return {forwarded:false,decision};
      }
      await deliver(message);
      await post('message-receipt',{decision_id:decision.decision_id,outcome:'forwarded'});
      return {forwarded:true,decision};
    }finally{messageActive--;}
  };
  return atomSecurity;
}
module.exports={createProtection};
