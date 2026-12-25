(() => {
"use strict";
const q = id => document.getElementById(id);
let state = null, busy = false, timer = null, actionBusy = false, settingsDirty = false, noticeTimer = null, fastBusy = false, fastSnapshot = null, chartFrame = 0;
const preferences = {
    get(key, fallback) { try { return localStorage.getItem("sentinel.console."+key) || fallback; } catch { return fallback; } },
    set(key, value) { try { localStorage.setItem("sentinel.console."+key,value); return true; } catch { return false; } }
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
function identity(c){
    const raw=c.mac||state?.security?.neighbors?.[c.ip]||"";
    const mac=raw.replace(/-/g,":").toLowerCase();
    const validMac=/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)&&mac!=="00:00:00:00:00:00"&&!(parseInt(mac.slice(0,2),16)&1);
    const key="deviceAlias."+(validMac?"mac."+mac:"ip."+c.ip);
    const alias=preferences.get(key,"");
    return {key,alias,mac:validMac?mac:"—",name:alias||c.hostname||"Unknown device",source:alias?(validMac?"Your nickname":"IP-based nickname"):c.hostname?(c.hostname_source||"Reported hostname"):"Not advertised"};
}
function renameDevice(c){
    const n=identity(c);
    const value=prompt("Device nickname (leave blank to remove). "+(n.mac==="—"?"Saved for this IP; IPs may be reassigned.":"Saved for this MAC on this browser."),n.alias||c.hostname||"");
    if(value===null)return;
    const label=value.trim().slice(0,80);
    if(!preferences.set(n.key,label)){notice("Unable to save nickname in this browser.",false);return}
    renderDevices();notice(label?"Device nickname saved.":"Device nickname removed.",true);
}
function renderDevices(){
    const tbody=q("deviceRows");if(!tbody)return;
    const h=state?.hotspot, detailed=tbody.dataset.detail==="true";
    const query=(q("deviceSearch")?.value||"").trim().toLowerCase();
    const clients=(h?.clients||[]).filter(r=>{const n=identity(r);return (r.ip+" "+n.name+" "+n.mac).toLowerCase().includes(query)}).sort((a,b)=>Number(b.recently_active)-Number(a.recently_active)||b.download_bytes-a.download_bytes);
    // Preserve keyboard focus rather than replacing a control while it is in use.
    const focus=document.activeElement?.dataset?.deviceControl;
    tbody.replaceChildren();
    if(!clients.length){emptyRow(tbody,detailed?10:5,h?.available?"No matching observed clients.":"Waiting for hotspot telemetry.");return}
    for(const c of clients){
        const n=identity(c);
        const activity=h.live ? c.recently_active ? "Recent traffic" : "Idle" : "Last snapshot";
        const tone=h.live&&c.recently_active?"client-active":"client-idle";
        const values=detailed?[n.name,c.ip,n.mac,rate(c.upload_bytes_per_second),rate(c.download_bytes_per_second),bytes(c.upload_bytes),bytes(c.download_bytes),number(sum(c.upload_packets,c.download_packets)),activity]:[n.name,c.ip,bytes(c.upload_bytes),bytes(c.download_bytes),activity];
        appendRow(tbody,values,{[values.length-1]:tone});
        const nameCell=tbody.lastElementChild.firstElementChild;
        nameCell.classList.add("device-name");
        const label=document.createElement("small");label.textContent=n.source;nameCell.append(label);
        if(detailed){
            const rename=document.createElement("button");rename.className="button rename-device";rename.textContent="Rename";rename.dataset.deviceControl="rename:"+c.ip;rename.addEventListener("click",()=>renameDevice(c));nameCell.append(rename);
            const security=state?.security;const manual=security?.policy?.rules?.find(r=>r.id==="ip:"+c.ip);const td=document.createElement("td");const button=document.createElement("button");
            button.className="button"+(manual?"":" danger");button.textContent=manual?"Unblock":"Block";button.dataset.deviceControl="block:"+c.ip;button.disabled=!security?.ready||(security.pending&&!security.error)||actionBusy;
            button.addEventListener("click",()=>{if(manual||confirm("Block forwarded IPv4 traffic for "+c.ip+"?"))postAction(manual?{action:"remove",id:manual.id}:{action:"add",kind:"ip",value:c.ip})});td.append(button);tbody.lastElementChild.append(td);
        }
    }
    if(focus)Array.from(tbody.querySelectorAll("[data-device-control]")).find(el=>el.dataset.deviceControl===focus)?.focus({preventScroll:true});
}
function renderLogs(){
    const tbody=q("logRows");if(!tbody)return;
    const text=(q("logSearch")?.value||"").trim().toLowerCase();
    const events=(state?.events||[]).filter(e=>(e.kind+" "+e.message).toLowerCase().includes(text));
    tbody.replaceChildren();
    for(const e of events)appendRow(tbody,[dateLabel(e.time),e.kind,e.message]);
    if(!events.length)emptyRow(tbody,3,"No matching operational events.");
}
const chart={data:[],session:null,end:0,scale:1024,goalEnd:0,goalScale:1024,fromEnd:0,fromScale:1024,started:0,live:false};
const chartWindow=60000;
const reducedMotion=window.matchMedia("(prefers-reduced-motion: reduce)");
function drawChart(){
    const c=q("trafficChart");if(!c)return;
    const rect=c.getBoundingClientRect();if(rect.width<100||rect.height<80)return;
    const dpr=Math.min(window.devicePixelRatio||1,2),w=rect.width,h=rect.height;
    const width=Math.round(w*dpr),height=Math.round(h*dpr);
    if(c.width!==width||c.height!==height){c.width=width;c.height=height}
    const ctx=c.getContext("2d");if(!ctx)return;
    ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,w,h);
    const css=getComputedStyle(document.documentElement);
    const colors={muted:css.getPropertyValue("--muted").trim(),grid:css.getPropertyValue("--chart-grid").trim(),download:css.getPropertyValue("--blue").trim(),upload:css.getPropertyValue("--green").trim()};
    ctx.font="11px Segoe UI, sans-serif";ctx.fillStyle=colors.muted;
    if(!chart.data.length){ctx.textAlign="center";ctx.fillText("Waiting for traffic samples",w/2,h/2);return}
    const ceiling=chart.scale,end=chart.end,start=end-chartWindow;
    const left=Math.min(78,w*.23),right=w-12,top=15,bottom=h-25;
    const x=t=>left+(right-left)*(t-start)/chartWindow;
    const y=v=>bottom-(bottom-top)*v/ceiling;
    ctx.textAlign="right";ctx.textBaseline="middle";
    for(let i=0;i<=3;i++){const val=ceiling*(3-i)/3,gy=top+(bottom-top)*i/3;ctx.strokeStyle=colors.grid;ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(left,gy);ctx.lineTo(right,gy);ctx.stroke();ctx.fillStyle=colors.muted;ctx.fillText(rate(val),left-8,gy)}
    ctx.save();ctx.beginPath();ctx.rect(left,top,right-left,bottom-top+3);ctx.clip();
    for(const key of ["download","upload"]){
        ctx.strokeStyle=colors[key];ctx.fillStyle=colors[key];ctx.lineWidth=2;ctx.lineJoin="round";ctx.lineCap="round";
        ctx.beginPath();let prev=null,lastVisible=null;
        for(const row of chart.data){
            if(row.t<start-6000)continue;
            if(!prev||row.t-prev.t>6000){ctx.moveTo(x(row.t),y(row[key]))}
            else{const mid=(x(prev.t)+x(row.t))/2;ctx.bezierCurveTo(mid,y(prev[key]),mid,y(row[key]),x(row.t),y(row[key]))}
            if(row.t<=end)lastVisible=row;
            prev=row;if(row.t>end)break;
        }
        ctx.stroke();
        if(lastVisible){ctx.beginPath();ctx.arc(x(lastVisible.t),y(lastVisible[key]),2.6,0,Math.PI*2);ctx.fill()}
    }
    ctx.restore();
    ctx.fillStyle=colors.muted;ctx.textBaseline="alphabetic";
    if(right-left>130){ctx.textAlign="left";ctx.fillText(new Date(start).toLocaleTimeString(),left,h-6)}
    ctx.textAlign="right";ctx.fillText(new Date(end).toLocaleTimeString(),right,h-6);
}
function animateChart(now){
    const progress=reducedMotion.matches?1:Math.min(1,(now-chart.started)/430);
    const ease=progress<0?0:1-Math.pow(1-progress,2);
    chart.end=chart.fromEnd+(chart.goalEnd-chart.fromEnd)*ease;
    chart.scale=chart.fromScale+(chart.goalScale-chart.fromScale)*ease;
    drawChart();
    chartFrame=progress<1&&chart.live?requestAnimationFrame(animateChart):0;
}
function updateChart(snapshot){
    if(!q("trafficChart")||!snapshot)return;
    const hot=snapshot.hotspot||{};
    const data=(snapshot.history||[]).map(r=>({t:Date.parse(r.time),download:r.download,upload:r.upload})).filter(r=>valid(r.t)&&valid(r.download)&&valid(r.upload)).sort((a,b)=>a.t-b.t);
    const same=chart.session===hot.session_id;
    if(q("chartStatus"))q("chartStatus").textContent=hot.live?("Live · "+(hot.sample_interval?Number(hot.sample_interval).toFixed(2).replace(/0+$/,"").replace(/\.$/,"")+" s sampling":"sampling")):"Historical · agent offline";
    if(!data.length){if(!same){if(chartFrame)cancelAnimationFrame(chartFrame);chartFrame=0;chart.data=[];chart.session=hot.session_id;chart.end=chart.goalEnd=0;drawChart()}return}
    const end=data[data.length-1].t;
    if(same&&end<chart.goalEnd)return;
    if(same&&end===chart.goalEnd&&chart.live===hot.live)return;
    if(chartFrame)cancelAnimationFrame(chartFrame);chartFrame=0;
    const peak=Math.max(1024,...data.filter(r=>r.t>=end-chartWindow).flatMap(r=>[r.download,r.upload]));
    const quantum=Math.pow(2,Math.max(10,Math.floor(Math.log2(peak))-2));
    const desired=Math.ceil(peak/quantum)*quantum;
    const target=(!same||desired>chart.goalScale||desired<chart.goalScale*.65)?desired:chart.goalScale;
    const reset=!same||!chart.end||end-chart.end>10000||!hot.live;
    chart.session=hot.session_id;chart.data=data;chart.live=!!hot.live;
    chart.fromEnd=reset?end:chart.end;chart.goalEnd=end;
    chart.fromScale=reset?target:chart.scale;chart.goalScale=target;chart.started=performance.now();
    if(reset||reducedMotion.matches){chart.end=end;chart.scale=target;drawChart()}
    else chartFrame=requestAnimationFrame(animateChart);
}
function trafficMetrics(h){
    const t=h.totals;
    const values={downloadRate:rate(t.download_bytes_per_second),uploadRate:rate(t.upload_bytes_per_second),
        downloadBytes:bytes(t.download_bytes),uploadBytes:bytes(t.upload_bytes),downloadPackets:number(t.download_packets),uploadPackets:number(t.upload_packets),
        totalBytes:bytes(sum(t.upload_bytes,t.download_bytes)),totalPackets:number(sum(t.upload_packets,t.download_packets)),
        clientCount:h.available?number(h.observed_clients):"—",activeCount:h.live?number(h.clients.filter(c=>c.recently_active).length):"—"};
    Object.entries(values).forEach(([k,v])=>setValue(k,v));
}
async function refreshTraffic(){
    if(fastBusy||document.hidden||!q("trafficChart"))return;
    fastBusy=true;
    try{
        const r=await fetch("/api/traffic",{cache:"no-store",credentials:"same-origin",signal:AbortSignal.timeout(4000)});
        if(r.status===401){location.replace("/login");return}
        if(!r.ok)throw Error("Unavailable");
        const next=await r.json();
        fastSnapshot=next;trafficMetrics(next.hotspot);updateChart(next);
        if(q("lastUpdated"))q("lastUpdated").textContent=next.hotspot.timestamp?"Agent snapshot: "+dateLabel(next.hotspot.timestamp):"No agent snapshot";
    }catch{
        fastSnapshot=null;
        if(q("chartStatus"))q("chartStatus").textContent="Live connection interrupted";
        setValue("downloadRate","—");setValue("uploadRate","—");
    }finally{fastBusy=false}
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
    renderDevices();renderLogs();renderSecurity();
    if(q("trafficChart")){const sample=fastSnapshot||state;trafficMetrics(sample.hotspot);updateChart(sample)}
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
if(q("trafficChart")){refreshTraffic();setInterval(refreshTraffic,500);document.addEventListener("visibilitychange",()=>{if(!document.hidden)refreshTraffic()})}
})();
