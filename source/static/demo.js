let csrf = '';
const el = id => document.getElementById(id);
async function send(method,path,data){
  if(!/^\/(?!\/)[a-zA-Z0-9/?%&=_.-]*$/.test(path)) throw Error('Use a local API path');
  const options={method,headers:{'X-CSRF-Token':csrf}};
  if(!['GET','HEAD'].includes(method)){options.headers['Content-Type']='application/json';options.body=JSON.stringify(data);}
  const r=await fetch(path,options); const raw=await r.text();
  let result;try{result=JSON.parse(raw);}catch{result=raw;}
  if(path==='/login'&&r.ok){csrf=result.csrf_token;delete result.csrf_token;}
  if(path==='/logout'&&r.ok)csrf='';
  el('output').textContent=r.status+' '+JSON.stringify(result,null,2);
}
function run(p){p.catch(e=>el('output').textContent=e.message);}
el('login').onsubmit=e=>{e.preventDefault();run(send('POST','/login',{username:el('user').value,password:el('pass').value}));el('pass').value='';};
el('logout').onclick=()=>run(send('POST','/logout',{}));
el('request').onsubmit=e=>{e.preventDefault();try{run(send(el('method').value,el('path').value,el('method').value==='GET'?{}:JSON.parse(el('body').value)));}catch(e){el('output').textContent=e.message;}};
