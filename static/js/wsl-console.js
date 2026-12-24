(() => {
"use strict";
const q = id => document.getElementById(id);
let state = null, busy = false, timer = null, actionBusy = false, settingsDirty = false, noticeTimer = null;
const preferences = {
    get(key, fallback) { try { return localStorage.getItem("sentinel.console."+key) || fallback; } catch { return fallback; } },
    set(key, value) { try { localStorage.setItem("sentinel.console."+key,value); } catch {} }
};
const valid = n => typeof n === "number" && Number.isFinite(n);
const number = n => valid(n) ? Math.round(n).toLocaleString() : "—";
function bytes(n) {
    if (!valid(n)) return "—";
    const names=["B","KiB","MiB","GiB","TiB"]; let index=0;
    while(n>=1024 && index<names.length-1){n/=1024;index++}
    return (index ? n.toFixed(n>=100?1:2) : n.toFixed(0))+" "+names[index];
}
const rate = n => valid(n) ? bytes(n)+"/s" : "—";
const pct = n => valid(n) ? n.toFixed(1)+"%" : "—";
const sum = (a,b) => valid(a)&&valid(b) ? a+b : null;
function duration(n){if(!valid(n))return "—";const s=Math.floor(n);return Math.floor(s/86400)+"d "+Math.floor(s%86400/3600)+"h "+Math.floor(s%3600/60)+"m"}
function dateLabel(s){if(!s)return "—";const d=new Date(s);return isNaN(d)? "—" : d.toLocaleString()}
function setValue(key,value){document.querySelectorAll('[data-value="'+key+'"]').forEach(el=>el.textContent=value)}
function setStatus(live,text){
    for(const id of ["agentStatus","sideDot"]){const el=q(id);if(el){el.classList.toggle("live",live);el.classList.toggle("offline",!live)}}
    if(q("agentStatus"))q("agentStatus").textContent=text;
    if(q("sideStatus"))q("sideStatus").textContent=text;
}
function appendRow(tbody,values,classes={}){
    const tr=document.createElement("tr");
    values.forEach((v,i)=>{const td=document.createElement("td");td.textContent=v;if(classes[i])td.className=classes[i];tr.append(td)});
    tbody.append(tr);
}
function emptyRow(tbody,n,text){
    const tr=document.createElement("tr"), td=document.createElement("td");td.colSpan=n;td.textContent=text;td.className="empty";tr.append(td);tbody.append(tr)
}
function renderDevices(){
    const tbody=q("deviceRows");if(!tbody)return;
    const h=state?.hotspot, detailed=tbody.dataset.detail==="true";
    const query=(q("deviceSearch")?.value||"").trim().toLowerCase();
    const clients=(h?.clients||[]).filter(r=>r.ip.toLowerCase().includes(query)).sort((a,b)=>Number(b.recently_active)-Number(a.recently_active)||b.download_bytes-a.download_bytes);
    tbody.replaceChildren();
    if(!clients.length){emptyRow(tbody,detailed?9:4,h?.available?"No matching observed clients.":"Waiting for hotspot telemetry.");return}
    for(const c of clients){
        const activity=h.live ? c.recently_active ? "Recent traffic" : "Idle" : "Last snapshot";
        const tone=h.live&&c.recently_active?"client-active":"client-idle";
        const values=detailed?[c.ip,state?.security?.neighbors?.[c.ip]||"—",rate(c.upload_bytes_per_second),rate(c.download_bytes_per_second),bytes(c.upload_bytes),bytes(c.download_bytes),number(sum(c.upload_packets,c.download_packets)),activity]:[c.ip,bytes(c.upload_bytes),bytes(c.download_bytes),activity];
        appendRow(tbody,values,{[values.length-1]:tone});
        if(detailed){const security=state?.security;const manual=security?.policy?.rules?.find(r=>r.id==="ip:"+c.ip);const td=document.createElement("td");const button=document.createElement("button");
        button.className="button"+(manual?"":" danger");button.textContent=manual?"Unblock":"Block";button.disabled=!security?.ready||(security.pending&&!security.error)||actionBusy;
        button.addEventListener("click",()=>{if(manual||confirm("Block forwarded IPv4 traffic for "+c.ip+"?"))postAction(manual?{action:"remove",id:manual.id}:{action:"add",kind:"ip",value:c.ip})});td.append(button);tbody.lastElementChild.append(td)}

    }
}
function renderLogs(){
    const tbody=q("logRows");if(!tbody)return;
    const text=(q("logSearch")?.value||"").trim().toLowerCase();
    const events=(state?.events||[]).filter(e=>(e.kind+" "+e.message).toLowerCase().includes(text));
    tbody.replaceChildren();
    for(const e of events)appendRow(tbody,[dateLabel(e.time),e.kind,e.message]);
    if(!events.length)emptyRow(tbody,3,"No matching operational events.");
}
function drawChart(){
    const c=q("trafficChart");if(!c)return;
    const rect=c.getBoundingClientRect();if(rect.width<100||rect.height<80)return;
    const dpr=Math.min(window.devicePixelRatio||1,2);
    c.width=Math.round(rect.width*dpr);c.height=Math.round(rect.height*dpr);
    const ctx=c.getContext("2d");ctx.scale(dpr,dpr);
    const w=rect.width,h=rect.height;const css=getComputedStyle(document.documentElement);
    const colors={muted:css.getPropertyValue("--muted").trim(),grid:css.getPropertyValue("--chart-grid").trim(),download:css.getPropertyValue("--blue").trim(),upload:css.getPropertyValue("--green").trim()};
    const data=state?.history||[];
    ctx.font="11px Segoe UI, sans-serif";ctx.fillStyle=colors.muted;
    if(!data.length){ctx.textAlign="center";ctx.fillText("Waiting for traffic samples",w/2,h/2);return}
    const max=Math.max(1024,...data.flatMap(r=>[r.download,r.upload]));
    const ceiling=Math.ceil(max/1024)*1024;
    const left=Math.min(78,w*.23),right=w-12,top=15,bottom=h-25;
    ctx.textAlign="right";ctx.textBaseline="middle";
    for(let i=0;i<=3;i++){const val=ceiling*(3-i)/3,y=top+(bottom-top)*i/3;ctx.strokeStyle=colors.grid;ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(right,y);ctx.stroke();ctx.fillStyle=colors.muted;ctx.fillText(rate(val),left-8,y)}
    const times=data.map(d=>new Date(d.time).getTime()),start=times[0], end=times[times.length-1];
    const x=i=>end>start?left+(right-left)*(times[i]-start)/(end-start):right;
    for(const key of ["download","upload"]){
        ctx.strokeStyle=colors[key];ctx.fillStyle=colors[key];ctx.lineWidth=2;ctx.lineJoin="round";ctx.beginPath();
        data.forEach((row,i)=>{const y=bottom-(bottom-top)*row[key]/ceiling;if(i===0)ctx.moveTo(x(i),y);else ctx.lineTo(x(i),y)});
        ctx.stroke();const last=data.length-1;ctx.beginPath();ctx.arc(x(last),bottom-(bottom-top)*data[last][key]/ceiling,3,0,Math.PI*2);ctx.fill();
    }
    ctx.fillStyle=colors.muted;ctx.textBaseline="alphabetic";
    if(times.length>1 && right-left>130){ctx.textAlign="left";ctx.fillText(new Date(start).toLocaleTimeString(),left,h-6)}
    ctx.textAlign="right";ctx.fillText(new Date(end).toLocaleTimeString(),right,h-6);
}
function render(){
    const h=state.hotspot,t=h.totals,s=state.system;
    const status=h.live?"Agent live":h.available?"Agent "+h.status:"No telemetry";
    setStatus(h.live,status);
    const values={
        downloadRate:rate(t.download_bytes_per_second),uploadRate:rate(t.upload_bytes_per_second),
        downloadBytes:bytes(t.download_bytes),uploadBytes:bytes(t.upload_bytes),
        downloadPackets:number(t.download_packets),uploadPackets:number(t.upload_packets),
        totalBytes:bytes(sum(t.upload_bytes,t.download_bytes)),totalPackets:number(sum(t.upload_packets,t.download_packets)),
        clientCount:h.available?number(h.observed_clients):"—",
        activeCount:h.live?number(h.clients.filter(c=>c.recently_active).length):"—",
        gateway:h.gateway||"—",network:h.network||"—",interface:h.interface||"—",
        cpu:pct(s.cpu),ram:pct(s.ram),disk:pct(s.disk),uptime:duration(s.uptime_seconds),
        hostname:s.hostname,os:s.os,python:s.python,monitorState:h.live?"Live":h.status
    };
    Object.entries(values).forEach(([k,v])=>setValue(k,v));
    if(q("lastUpdated"))q("lastUpdated").textContent=h.timestamp?"Agent snapshot: "+dateLabel(h.timestamp):"No agent snapshot";
    renderDevices();renderLogs();renderSecurity();drawChart();
}
async function refresh(){
    if(busy)return;busy=true;
    try{
        const r=await fetch("/api/console",{cache:"no-store",credentials:"same-origin"});
        if(r.status===401){location.replace("/login");return}
        if(!r.ok)throw Error("Unavailable");
        state=await r.json();render();
    }catch{
        setStatus(false,"Console offline");
        setValue("downloadRate","—");setValue("uploadRate","—");setValue("activeCount","—");setValue("monitorState","Unavailable");
        if(state){state.security.ready=false;state.security.capture_ready=false;state.security.active_rules=[];state.security.automatic_blocks=[];state.security.neighbors={};renderSecurity();state.hotspot.live=false;for(const client of state.hotspot.clients){client.recently_active=false;client.download_bytes_per_second=null;client.upload_bytes_per_second=null}renderDevices()}
        if(q("lastUpdated"))q("lastUpdated").textContent="Unable to refresh · displayed totals may be historical";
    }finally{busy=false}
}
function setTheme(theme){
    document.documentElement.dataset.theme=theme==="light"?"light":"dark";
    if(q("themeChoice"))q("themeChoice").value=document.documentElement.dataset.theme;
    drawChart();
}
function startTimer(){
    clearInterval(timer);
    const interval=Number(preferences.get("refresh","2000"));
    const ms=[2000,5000,10000].includes(interval)?interval:2000;
    if(q("refreshChoice"))q("refreshChoice").value=String(ms);
    timer=setInterval(refresh,ms);
}

function notice(message,good){const el=q("actionNotice");if(el){clearTimeout(noticeTimer);el.textContent=message;el.className=good?"good":"bad";noticeTimer=setTimeout(()=>{el.textContent=""},8000)}}
async function postAction(data){
    if(actionBusy)return;actionBusy=true;renderSecurity();
    try{const token=document.querySelector('meta[name="csrf-token"]')?.content||"";
        const r=await fetch("/api/security/action",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRF-Token":token},body:JSON.stringify(data)});
        const result=await r.json();if(!r.ok||!result.success)throw Error(result.message||"Request failed");
        notice(result.message,true);settingsDirty=false;await refresh();
    }catch(e){notice(e.message||"Unable to submit request",false)}
    finally{actionBusy=false;renderSecurity()}
}
function makeTable(id,items,columns,waiting){
    const tbody=q(id);if(!tbody)return;tbody.replaceChildren();
    for(const row of items)appendRow(tbody,row);
    if(!items.length)emptyRow(tbody,columns,waiting);
}
function domainButton(tbody, text, disabled, action){
    const td=document.createElement("td"),btn=document.createElement("button");
    btn.className="button"+(text==="Block domain"?" danger":"");btn.textContent=text;
    btn.disabled=disabled;btn.addEventListener("click",action);td.append(btn);tbody.lastElementChild.append(td);
}
function blockDomain(name){
    if(confirm("Block public IPv4 addresses resolved for "+name+"? Shared-IP sites may also be affected.")){
        postAction({action:"add",kind:"domain",value:name});
    }
}
function renderDomainActivity(sec){
    const tbody=q("domainActivityRows");if(!tbody)return;
    const query=(q("domainSearch")?.value||"").trim().toLowerCase();
    const records=Array.isArray(sec.domain_activity)?sec.domain_activity:(sec.names||[]);
    setValue("domainCount",number(new Set(records.map(r=>r.name)).size)+(sec.capture_ready?" hostnames":" historical hostnames"));
    const rows=records.filter(r=>(r.name+" "+(r.client||"")).toLowerCase().includes(query));
    tbody.replaceChildren();
    for(const r of rows){
        const stamp=valid(r.last_seen)?dateLabel(r.last_seen*1000):"—";
        const manual=(sec.policy?.rules||[]).find(x=>x.kind==="domain"&&x.value===r.name);
        const evidence=r.source==="DNS"?"DNS query":r.source==="TLS SNI"?"TLS ClientHello":r.source;
        appendRow(tbody,[r.name,r.client||"—",evidence,r.destination||"—",number(r.observations),stamp]);
        domainButton(tbody,manual?"Remove rule":"Block domain",!sec.ready||(sec.pending&&!sec.error)||actionBusy,()=>manual?postAction({action:"remove",id:manual.id}):blockDomain(r.name));
    }
    if(!rows.length)emptyRow(tbody,7,query?"No matching domain observations.":sec.capture_ready?"No visible hostnames yet. Generate traffic on an authorized hotspot client.":"Security capture unavailable.");
}
function renderSecurity(){
    const sec=state?.security;if(!sec)return;
    const active=(sec.active_rules||[]).filter(r=>r.state==="applied");
    const ready=sec.ready, enabled=ready&&active.length>0;
    setValue("enforcementStatus",ready?(sec.error?"Policy error":enabled?"Rules active":"Ready · no rules"):"Agent offline");
    setValue("detectionStatus",sec.capture_ready?"Monitoring":"Unavailable");
    for(const [label,kind] of [["blockedIPs","ip"],["blockedPorts","port"],["blockedDomains","domain"]])setValue(label,ready?number(active.filter(r=>r.kind===kind).length):"—");
    setValue("ruleCount",ready?number(active.length):"—");
    setValue("automaticCount",ready?number((sec.automatic_blocks||[]).length):"—");
    const alerts=(sec.events||[]).filter(e=>e.kind==="Detection");
    setValue("recentAlerts",sec.capture_ready?number(alerts.filter(e=>Date.now()-new Date(e.time).getTime()<=60000).length):"—");
    const settings=sec.policy?.settings||{};
    setValue("scanThreshold",valid(settings.scan_ports)?number(settings.scan_ports)+" ports / 10 s":"—");
    setValue("synThreshold",valid(settings.syn_burst)?number(settings.syn_burst)+" SYN / 5 s":"—");
    setValue("connectionThreshold",valid(settings.connection_rate)?number(settings.connection_rate)+" tuples / 10 s":"—");
    setValue("autoStatus",ready?(settings.auto_block?"On · temporary":"Off"):"Unavailable");
    document.querySelectorAll("[data-security-control]").forEach(el=>el.disabled=!ready||(sec.pending&&!sec.error)||actionBusy);
    if(q("policyMessage"))q("policyMessage").textContent=sec.error||(!ready?"Start the Windows security agent.":sec.pending?"Waiting for Windows acknowledgment…":"Rules shown below reflect the latest Windows agent state.");
    const tbody=q("ruleRows");
    if(tbody){tbody.replaceChildren();const rules=(sec.policy?.rules||[]).filter(r=>r.kind!=="domain");
      for(const r of rules){const actual=(sec.active_rules||[]).find(a=>a.id===r.id&&!a.automatic);appendRow(tbody,[r.kind,r.value,ready?(actual?.state||"Pending"):"Offline",(actual?.resolved||[]).join(", ")||"—"]);
      const td=document.createElement("td"),btn=document.createElement("button");btn.className="button";btn.textContent="Remove";btn.disabled=!ready||(sec.pending&&!sec.error)||actionBusy;btn.addEventListener("click",()=>postAction({action:"remove",id:r.id}));td.append(btn);tbody.lastElementChild.append(td)}
      if(!rules.length)emptyRow(tbody,5,ready?"No manual IP or port rules.":"Security agent offline.");
    }
    const domainRows=q("domainRuleRows");
    if(domainRows){
        domainRows.replaceChildren();
        const rules=(sec.policy?.rules||[]).filter(r=>r.kind==="domain");
        for(const r of rules){
            const actual=(sec.active_rules||[]).find(a=>a.id===r.id);
            appendRow(domainRows,[r.value,ready?(actual?.state||"Pending"):"Offline",(actual?.resolved||[]).join(", ")||"—"]);
            domainButton(domainRows,"Remove",!ready||(sec.pending&&!sec.error)||actionBusy,()=>postAction({action:"remove",id:r.id}));
        }
        if(!rules.length)emptyRow(domainRows,4,ready?"No domain rules.":"Security agent offline.");
    }
    renderDomainActivity(sec);
    makeTable("autoRows",(sec.automatic_blocks||[]).map(r=>[r.ip,number(r.remaining_seconds)+" s"]),2,"No temporary blocks.");
    makeTable("alertRows",alerts.map(e=>[dateLabel(e.time),e.message,e.client||"—",e.destination||"—",number(e.observations)+" "+(e.evidence||"")]),5,sec.capture_ready?"No alerts observed in this session.":"Security capture unavailable.");
    makeTable("destinationRows",(sec.destinations||[]).map(r=>[r.ip,number(r.packets)]),2,"No destination observations.");
    makeTable("protocolRows",Object.entries(sec.protocols||{}).map(([k,v])=>[k,number(v)]),2,"No protocol observations.");
    makeTable("nameRows",(sec.names||[]).map(r=>[r.name,r.source,number(r.observations)]),3,"No visible DNS/TLS names.");
    if(q("securitySettings")&&!settingsDirty){
       for(const [id,key] of [["scanPorts","scan_ports"],["synBurst","syn_burst"],["connectionRate","connection_rate"],["autoSeconds","auto_seconds"]])if(valid(settings[key]))q(id).value=settings[key];
       q("autoBlock").checked=!!settings.auto_block;
    }
}
q("ruleKind")?.addEventListener("change",e=>{q("ruleValue").placeholder=({ip:"192.168.137.65",port:"443",domain:"example.com"})[e.target.value]});
q("ruleForm")?.addEventListener("submit",e=>{e.preventDefault();const kind=q("ruleKind").value,value=q("ruleValue").value.trim();if(kind==="domain"&&!confirm("Block resolved public IPv4 addresses? Shared-IP websites may also be affected."))return;if(confirm("Apply this hotspot forwarding block?"))postAction({action:"add",kind,value})});
q("domainForm")?.addEventListener("submit",e=>{e.preventDefault();blockDomain(q("domainValue").value.trim())});
q("domainSearch")?.addEventListener("input",()=>{if(state?.security)renderDomainActivity(state.security)});
q("clearRules")?.addEventListener("click",()=>{if(confirm("Clear all manual blocks and disable automatic blocking?"))postAction({action:"clear"})});
q("securitySettings")?.addEventListener("input",()=>settingsDirty=true);
q("securitySettings")?.addEventListener("submit",e=>{e.preventDefault();const auto=q("autoBlock").checked;if(auto&&!confirm("Automatic response can temporarily disconnect a legitimate client if a heuristic alert is a false positive. Enable it?"))return;postAction({action:"settings",settings:{scan_ports:Number(q("scanPorts").value),syn_burst:Number(q("synBurst").value),connection_rate:Number(q("connectionRate").value),auto_seconds:Number(q("autoSeconds").value),auto_block:auto}})});

setTheme(preferences.get("theme","dark"));
q("themeChoice")?.addEventListener("change",e=>{preferences.set("theme",e.target.value);setTheme(e.target.value)});
q("refreshChoice")?.addEventListener("change",e=>{preferences.set("refresh",e.target.value);startTimer()});
q("deviceSearch")?.addEventListener("input",renderDevices);
q("logSearch")?.addEventListener("input",renderLogs);
document.querySelectorAll("[data-action=refresh]").forEach(el=>el.addEventListener("click",refresh));
q("exportLogs")?.addEventListener("click",()=>{const blob=new Blob([JSON.stringify(state?.events||[],null,2)],{type:"application/json"});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download="sentinel-operational-events.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)});
if(q("trafficChart") && typeof ResizeObserver!=="undefined")new ResizeObserver(drawChart).observe(q("trafficChart").parentElement);
refresh();startTimer();
})();
