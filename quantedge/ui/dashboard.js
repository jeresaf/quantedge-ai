"use strict";
const by=id=>document.getElementById(id);
const put=(id,v)=>{by(id).textContent=String(v);};
const rows=(id,data)=>{const body=by(id);body.replaceChildren();for(const record of data){const tr=document.createElement("tr");for(const value of record){const td=document.createElement("td");td.textContent=String(value);tr.appendChild(td);}body.appendChild(tr);}};
const dec=v=>{const text=String(v);const [whole,fraction]=text.split(".");return fraction===undefined?whole:whole+"."+fraction.slice(0,8);};
async function refresh(){
  try{
    const response=await fetch("/api/status",{cache:"no-store"});
    if(!response.ok)throw Error("Snapshot unavailable");
    const data=await response.json(),p=data.portfolio;
    if(data.execution_authorized!==false||data.promotion!=="BLOCKED")throw Error("Invalid authority");
    put("notice","Historical snapshot captured "+data.captured_at+" · NOT LIVE");
    put("equity",dec(p.equity));put("cash",dec(p.cash));put("exposure",dec(p.aggregate_exposure));
    put("risk",p.suspended?"SUSPENDED":p.daily_blocked||p.weekly_blocked?"LOSS LIMIT":"MONITORING");
    rows("positions",Object.entries(p.positions).map(([s,v])=>[s,dec(v.quantity),dec(v.value),dec(v.unrealized_pnl)]));
    rows("fills",data.recent_fills.map(f=>[f.symbol,f.side,dec(f.quantity),dec(f.price),f.time]));
    for(const k of ["orders","feeds","research","strategies"])put(k,JSON.stringify(k==="orders"?p.orders:data[k],null,2));
    put("custody","Journal events: "+data.journal_events+" · Head: "+data.journal_head);
  }catch(e){
    put("notice","BLOCKED — snapshot missing or invalid. No trading authority.");
    for(const k of ["equity","cash","exposure","risk","orders","feeds","research","strategies","custody"])put(k,"—");
    rows("positions",[]);rows("fills",[]);
  }
}
refresh();
setInterval(refresh,15000);
