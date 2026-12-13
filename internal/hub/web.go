package hub

// loginHTML — форма ввода токена (отдаётся на 401 для страницы "/").
const loginHTML = `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>xenomorph-proxy — вход</title><style>
body{margin:0;display:grid;place-items:center;min-height:100vh;background:#0d1117;color:#c9d1d9;
font:14px/1.5 -apple-system,'Segoe UI',Roboto,sans-serif}
form{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:24px;width:280px}
h1{font-size:15px;margin:0 0 12px;color:#58a6ff}
input{width:100%;box-sizing:border-box;background:#0a0d12;color:#c9d1d9;border:1px solid #30363d;
border-radius:6px;padding:8px;font:13px monospace}
button{margin-top:10px;width:100%;background:#21262d;color:#c9d1d9;border:1px solid #30363d;
border-radius:6px;padding:7px;cursor:pointer}
p{color:#8b949e;font-size:12px;margin:0 0 10px}
</style></head><body>
<form onsubmit="location.replace('/?token='+encodeURIComponent(document.getElementById('t').value.trim()));return false">
<h1>xenomorph-proxy</h1><p>Введите admin.token:</p>
<input id="t" type="password" autofocus autocomplete="current-password">
<button type="submit">Войти</button>
</form></body></html>`

// adminHTML — минималистичный интерфейс управления: индикаторы состояния,
// живые логи (SSE), редактор списков сайтов, hot-reload, PAC.
const adminHTML = `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>xenomorph-proxy</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#c9d1d9;--dim:#8b949e;
--ok:#3fb950;--bad:#f85149;--warn:#d29922;--accent:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,'Segoe UI',Roboto,sans-serif}
header{display:flex;align-items:center;gap:12px;padding:12px 20px;border-bottom:1px solid var(--border)}
header h1{font-size:16px;margin:0;color:var(--accent)}
#indicator{width:12px;height:12px;border-radius:50%;background:var(--bad)}
#indicator.ok{background:var(--ok)}
main{padding:16px 20px;display:grid;grid-template-columns:1fr 1fr;gap:16px}
section{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 16px;min-width:0}
section h2{font-size:13px;margin:0 0 10px;color:var(--dim);text-transform:uppercase;letter-spacing:.05em}
table{width:100%;border-collapse:collapse;font-size:13px}
td,th{padding:4px 8px;text-align:left;border-bottom:1px solid var(--border)}
th{color:var(--dim);font-weight:500}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
.dot.ok{background:var(--ok)}.dot.bad{background:var(--bad)}
#logs{grid-column:1/3;height:280px;overflow-y:auto;background:#0a0d12;border:1px solid var(--border);
border-radius:8px;padding:10px;font:12px/1.45 SFMono-Regular,Consolas,monospace;white-space:pre-wrap}
.logline .t{color:var(--dim)}.logline .c{color:var(--accent)}
.logline.ERROR .l{color:var(--bad)}.logline.WARN .l{color:var(--warn)}
.logline.INFO .l{color:var(--ok)}.logline.DEBUG .l{color:var(--dim)}
textarea{width:100%;height:140px;background:#0a0d12;color:var(--fg);border:1px solid var(--border);
border-radius:6px;padding:8px;font:12px/1.5 SFMono-Regular,Consolas,monospace;resize:vertical}
button{background:#21262d;color:var(--fg);border:1px solid var(--border);border-radius:6px;
padding:5px 14px;cursor:pointer;font-size:13px}
button:hover{background:#30363d}
.rulefile{margin-bottom:14px}
.rulefile .head{display:flex;justify-content:space-between;align-items:center;margin-bottom:4px}
.meta{color:var(--dim);font-size:12px}
a{color:var(--accent)}
.links{font-size:12px;color:var(--dim);word-break:break-all}
</style>
</head>
<body>
<header>
<div id="indicator"></div>
<h1>xenomorph-proxy</h1>
<span class="meta" id="status"></span>
<span class="meta" id="version"></span>
<span style="flex:1"></span>
<button onclick="reloadRules()">Перезагрузить правила</button>
<button onclick="restartService()">Перезапустить сервис</button>
</header>
<main>
<section><h2>Слушатели</h2><table id="listeners"></table></section>
<section><h2>Выходные плагины</h2><table id="outputs"></table></section>
<section id="edit" style="grid-column:1/3;display:none"><h2 id="edit-title"></h2>
<textarea id="edit-yaml" style="height:220px"></textarea>
<div style="margin-top:8px"><button onclick="applyOutput()">Применить</button>
<button onclick="this.closest('section').style.display='none'">Отмена</button></div></section>
<section><h2>Правила маршрутизации</h2><div id="router"></div></section>
<section><h2>Telegram-ссылки / PAC</h2><div id="links" class="links"></div></section>
<section class="rulefile" style="grid-column:1/3"><h2>Списки сайтов</h2><div id="rules"></div></section>
<section style="grid-column:1/3"><h2>Логи</h2></section>
</main>
<div id="logs"></div>
<script>
let token=new URLSearchParams(location.search).get('token')||'';
if(token){ try{localStorage.setItem('xp-token',token);}catch(e){} }
else { try{ const s=localStorage.getItem('xp-token'); if(s){ location.replace('/?token='+encodeURIComponent(s)); } }catch(e){} }
const auth=token?('token='+encodeURIComponent(token)):'';
const $=id=>document.getElementById(id);

async function refresh(){
 try{
  const st=await (await fetch('/api/status?'+auth)).json();
  const ok=st.listeners.every(l=>l.up);
  const down=st.listeners.filter(l=>!l.up).length;
  $('indicator').classList.toggle('ok',ok);
  $('status').textContent=ok?'🟢 все слушатели подняты':'🔴 слушателей down: '+down;
  document.title=(ok?'🟢 ':'🔴 ')+'xenomorph-proxy';
  $('version').textContent='v'+st.version+' · uptime '+Math.floor(st.uptime/60)+'м';
  $('listeners').innerHTML='<tr><th>имя</th><th>тип</th><th>адрес</th><th>статус</th></tr>'+
   st.listeners.map(l=>'<tr><td>'+l.name+'</td><td>'+l.type+'</td><td>'+l.addr+'</td><td>'+
    '<span class="dot '+(l.up?'ok':'bad')+'"></span>'+(l.up?'up':'down')+'</td></tr>').join('');
  $('outputs').innerHTML='<tr><th>имя</th><th>тип</th><th>состояние</th><th>дозвоны</th><th>ошибки</th><th></th></tr>'+
   st.outputs.map(o=>{
    const off=o.enabled===false;
    const state=off?'<span class="dot" style="background:var(--dim)"></span>выведен'
     :'<span class="dot '+(o.healthy?'ok':'bad')+'"></span>'+(o.healthy?'здоров':'сбой');
    return '<tr'+(off?' style="opacity:.5"':'')+'><td>'+o.name+'</td><td>'+o.kind+'</td><td>'+state+
     '</td><td>'+o.dials+'</td><td>'+o.failed+'</td>'+
     '<td><button title="тумблер" onclick="toggleOutput(\''+o.name+'\','+(!off)+')">'+(off?'ввести':'вывести')+'</button> '+
     '<button title="конфиг" onclick="editOutput(\''+o.name+'\')">✎</button> '+
     '<button title="перезапустить" onclick="reloadOutput(\''+o.name+'\')">↻</button></td>'+
     (o.last_error?'<td style="color:var(--bad)">'+o.last_error+'</td>':'<td></td>')+'</tr>';
   }).join('');
   $('router').innerHTML='<table><tr><th>правило</th><th>группа</th><th>записей</th><th>→ плагин</th></tr>'+
    st.router.rules.map(r=>'<tr><td>'+r.name+'</td><td>'+r.name+'</td><td>'+r.count+'</td>'+
     '<td><select onchange="setRuleOutput(\''+r.name+'\',this.value)">'+
     st.outputs.map(o=>'<option '+(r.output===o.name?'selected':'')+'>'+o.name+'</option>').join('')+
     '</select></td></tr>').join('')+
    '<tr><td colspan="3">default</td><td><select onchange="setDefaultOutput(this.value)">'+
    st.outputs.map(o=>'<option '+(st.router.default===o.name?'selected':'')+'>'+o.name+'</option>').join('')+
    '</select></td></tr></table>';
  const links=Object.entries(st.tg_links||{}).map(([k,v])=>
   '<b>'+k+'</b>: <a href="'+v+'">'+v+'</a> <button class="copy" data-copy="'+v+'">⧉</button>').join('<br>')||'—';
  $('links').innerHTML=links+'<br><br>PAC: <a href="/pac?'+auth+'&host='+location.hostname+'&port=31781&type=http">/pac</a>';
  document.querySelectorAll('.copy').forEach(b=>b.onclick=()=>{navigator.clipboard.writeText(b.dataset.copy); b.textContent='✓'; setTimeout(()=>b.textContent='⧉',1200);});
 }catch(e){ $('indicator').classList.remove('ok'); $('status').textContent='🔴 нет связи с админкой'; document.title='🔴 xenomorph-proxy'; }
}

async function loadRules(){
 const rules=await (await fetch('/api/rules?'+auth)).json();
 $('rules').innerHTML=rules.map(r=>'<div class="head"><b>'+r.name+'</b> <span class="meta">'+
  r.type+' · файл: '+r.file+' → '+r.output+'</span></div>'+
  '<textarea id="rule-'+r.name+'">'+r.content.replace(/</g,'&lt;')+'</textarea>'+
  '<div style="margin:6px 0 14px"><button onclick="saveRule(\''+r.name+'\')">Сохранить «'+r.name+'»</button></div>').join('');
}

async function saveRule(name){
 const content=document.getElementById('rule-'+name).value;
 const resp=await fetch('/api/rules/save?'+auth,{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({name,content})});
 if(resp.status===204){ alert('Сохранено и перезагружено'); } else { alert('Ошибка: '+await resp.text()); }
}

async function reloadRules(){
 await fetch('/api/reload?'+auth,{method:'POST'});
 refresh(); loadRules();
}

function editOutput(name){
 const p=$('edit');
 p.style.display='block'; p.dataset.name=name;
 $('edit-title').textContent='Конфиг плагина «'+name+'» (yaml; комментарии исходного config.yaml при применении теряются)';
 fetch('/api/outputs/'+encodeURIComponent(name)+'?'+auth).then(r=>r.text()).then(t=>{$('edit-yaml').value=t;});
}
function applyOutput(){
 const name=$('edit').dataset.name;
 fetch('/api/outputs/'+encodeURIComponent(name)+'?'+auth,{method:'PUT',headers:{'Content-Type':'application/yaml'},body:$('edit-yaml').value})
  .then(async r=>{ if(r.status===204){ $('edit').style.display='none'; refresh(); } else { alert('Ошибка: '+await r.text()); }});
}
function reloadOutput(name){
 fetch('/api/outputs/'+encodeURIComponent(name)+'/reload?'+auth,{method:'POST'})
  .then(async r=>{ if(r.status===204){ refresh(); } else { alert('Ошибка: '+await r.text()); }});
}
function toggleOutput(name,on){
 fetch('/api/outputs/'+encodeURIComponent(name)+(on?'/enable':'/disable')+'?'+auth,{method:'POST'})
  .then(async r=>{ if(r.status===204){ refresh(); } else { alert('Ошибка: '+await r.text()); }});
}
function setRuleOutput(name,output){
 fetch('/api/rules/'+encodeURIComponent(name)+'/output?'+auth,{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify({output})})
  .then(async r=>{ if(r.status===204){ refresh(); loadRules(); } else { alert('Ошибка: '+await r.text()); refresh(); } });
}
function setDefaultOutput(output){
 fetch('/api/router/default?'+auth,{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify({output})})
  .then(async r=>{ if(r.status===204){ refresh(); } else { alert('Ошибка: '+await r.text()); refresh(); } });
}
function restartService(){
 if(!confirm('Перезапустить сервис? Супервизор (systemd/launchd) поднимет его заново.')) return;
 fetch('/api/service/restart?'+auth,{method:'POST'});
 setTimeout(()=>location.reload(),3000);
}

// живые логи
const logsEl=$('logs');
const es=new EventSource('/api/logs?'+auth);
es.onmessage=(ev)=>{
 const l=JSON.parse(ev.data);
 const div=document.createElement('div');
 div.className='logline '+l.level;
 div.innerHTML='<span class="t">'+l.time+'</span> <span class="l">'+l.level+'</span> <span class="c">['+l.component+']</span> '+
  l.message.replace(/&/g,'&amp;').replace(/</g,'&lt;');
 logsEl.appendChild(div);
 while(logsEl.children.length>3000) logsEl.firstChild.remove();
 logsEl.scrollTop=logsEl.scrollHeight;
};

refresh(); loadRules();
setInterval(refresh, 5000);
</script>
</body>
</html>`
