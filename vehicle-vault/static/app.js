const CSRF=document.querySelector('meta[name=csrf]').content;
async function api(url,method='GET',body){
  const o={method,headers:{'X-CSRF':CSRF}};
  if(body){o.headers['Content-Type']='application/json';o.body=JSON.stringify(body);}
  const r=await fetch(url,o);let d={};try{d=await r.json();}catch(e){}
  if(r.status===401&&!url.includes('login')){location='/login';}
  if(!r.ok)throw new Error(d.error||'Something went wrong.');return d;
}
function show(el,text,ok){el.className='msg '+(ok?'ok':'err');el.textContent=text;}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function form(id,url,after){
  const f=document.getElementById(id),m=f.querySelector('.msg');
  f.addEventListener('submit',async e=>{e.preventDefault();m.className='msg';
    const b=f.querySelector('button[type=submit]');b.disabled=true;
    try{const d=await api(url,'POST',Object.fromEntries(new FormData(f)));await after(d,f,m);}
    catch(x){show(m,x.message,false);}b.disabled=false;});
}
function copy(el){navigator.clipboard.writeText(el.textContent);}
