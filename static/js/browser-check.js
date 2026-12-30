"use strict";
// Browser-only connection observations. This is not a packet or intrusion classifier.
const BrowserCheck = (() => {
  const median = values => {
    const xs = [...values].sort((a,b) => a-b);
    return xs.length ? (xs[Math.floor((xs.length-1)/2)] + xs[Math.floor(xs.length/2)])/2 : null;
  };
  function evaluate(samples, transport) {
    if (samples.length !== 4 || samples.some(s => typeof s.ok !== "boolean" || !Number.isFinite(s.ms) || s.ms < 0)) throw new Error("Incomplete check");
    const times = samples.filter(s => s.ok).map(s => s.ms);
    const typical = median(times), spread = times.length ? Math.max(...times)-Math.min(...times) : null;
    const reasons = [];
    if (times.length < 4) reasons.push((4-times.length)+" of 4 requests failed or timed out. Possible connection, proxy or server issue.");
    if (typical !== null && typical > 1500) reasons.push("Median application response exceeded 1.5 seconds. This includes server processing.");
    if (spread !== null && spread > 250 && Math.max(...times) > 3*Math.max(typical,1)) reasons.push("Response times varied sharply across this check.");
    if (transport === "HTTP") reasons.push("This page is not using HTTPS.");
    const suspicious = reasons.length > 0;
    if (!suspicious) reasons.push("All four requests reached the app, response timing stayed within the diagnostic rules, and page transport was expected.");
    return {suspicious, label:suspicious?"Suspicious connection signal":"Normal connection", reasons, reached:times.length, median:typical, spread, transport};
  }
  return {evaluate};
})();
if(typeof module !== "undefined" && module.exports) module.exports=BrowserCheck;
if(typeof document !== "undefined") (() => {
  const $=id=>document.getElementById(id);
  const start=$("browser-start"); if(!start) return;
  const stop=$("browser-stop"), status=$("browser-status"), result=$("browser-result"), download=$("browser-export");
  let active=null, report=null, trace=[], range=4, requestId=null;
  const save=$("save-browser-check"), saveStatus=$("save-browser-status");
  const NS="http://www.w3.org/2000/svg";
  const svgNode=(name,attrs={},text)=>{const el=document.createElementNS(NS,name);Object.entries(attrs).forEach(([k,v])=>el.setAttribute(k,String(v)));if(text!==undefined)el.textContent=text;return el;};
  function monitoring(running){const badge=$("monitor-status"),label=$("monitor-label");if(badge){badge.dataset.running=String(running);label.textContent=running?"Live Monitoring":"Ready";}}
  function renderTrace(){
    const chart=$("probe-chart"), wrap=$("probe-chart-wrap"), empty=$("probe-empty"), tooltip=$("probe-tooltip");
    if(!chart)return;
    const display=trace.slice(-range);
    $("probe-count").textContent=trace.length+" / 4 observed";
    tooltip.hidden=true;empty.hidden=display.length>0;wrap.hidden=display.length===0;
    chart.replaceChildren();if(!display.length)return;
    const W=720,H=198,left=55,right=24,top=15,bottom=166;
    const largest=Math.max(1,...display.map(v=>v.ms)),step=Math.pow(10,Math.floor(Math.log10(largest)));
    const ceiling=Math.ceil(largest/step)*step;
    const max=Math.max(10,ceiling);
    const points=display.map((s,i)=>({x:left+(W-left-right)*(display.length===1?.5:i/(display.length-1)),y:bottom-(bottom-top)*s.ms/max,s}));
    const defs=svgNode("defs"),gradient=svgNode("linearGradient",{id:"probe-fill",x1:0,x2:0,y1:0,y2:1});gradient.append(svgNode("stop",{offset:0,"stop-color":"var(--accent)","stop-opacity":".27"}),svgNode("stop",{offset:1,"stop-color":"var(--accent)","stop-opacity":"0"}));defs.append(gradient);chart.append(defs);
    for(let i=0;i<=4;i++){const y=top+(bottom-top)*i/4;chart.append(svgNode("line",{x1:left,y1:y,x2:W-right,y2:y,class:"chart-grid"}),svgNode("text",{x:left-8,y:y+3,"text-anchor":"end",class:"chart-tick"},Math.round(max*(4-i)/4)));}
    // Do not connect or fill across failed probes.
    const runs=[];let segment=[];for(const point of points){if(point.s.ok)segment.push(point);else if(segment.length){runs.push(segment);segment=[];}}if(segment.length)runs.push(segment);
    for(const run of runs){const path=run.map((p,i)=>(i?"L":"M")+p.x+" "+p.y).join(" ");if(run.length>1){chart.append(svgNode("path",{d:path+" L"+run.at(-1).x+" "+bottom+" L"+run[0].x+" "+bottom+" Z",fill:"url(#probe-fill)"}),svgNode("path",{d:path,class:"chart-line"}));}}
    points.forEach(p=>{
      chart.append(svgNode("text",{x:p.x,y:187,"text-anchor":"middle",class:"chart-tick"},"Probe "+p.s.index));
      const c=svgNode("circle",{cx:p.x,cy:p.y,r:5,class:"chart-point"+(p.s.ok?"":" failed"),tabindex:0,"aria-label":"Probe "+p.s.index+": "+p.s.ms+" milliseconds, "+(p.s.ok?"completed":"failed")});
      c.append(svgNode("title",{},"Probe "+p.s.index+" · "+p.s.ms+" ms · "+(p.s.ok?"Completed":"Failed")));
      function show(){tooltip.textContent="Probe "+p.s.index+" · "+p.s.ms+" ms · "+(p.s.ok?"Completed":"Failed");tooltip.style.left=(Math.max(16,Math.min(84,p.x/W*100)))+"%";tooltip.style.top=(p.y/H*100)+"%";tooltip.hidden=false;}
      c.addEventListener("mouseenter",show);c.addEventListener("focus",show);c.addEventListener("mouseleave",()=>tooltip.hidden=true);c.addEventListener("blur",()=>tooltip.hidden=true);chart.append(c);
    });
  }
  function spark(id,values){
    const chart=$(id);chart.replaceChildren();if(values.length<2)return;
    const max=Math.max(1,...values),min=Math.min(0,...values),points=values.map((v,i)=>[3+i/(values.length-1)*94,29-(v-min)/(max-min||1)*25]);
    const d=points.map((p,i)=>(i?"L":"M")+p.join(" ")).join(" ");
    chart.append(svgNode("path",{d:d+" L97 30 L3 30 Z",class:"fill"}),svgNode("path",{d}));
  }
  document.querySelectorAll("[data-probe-range]").forEach(b=>b.addEventListener("click",()=>{range=Number(b.dataset.probeRange);document.querySelectorAll("[data-probe-range]").forEach(p=>p.setAttribute("aria-pressed",String(p===b)));renderTrace();}));

  function estimates(){
    const c=navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    const display=(v,unit="")=>v===undefined || v===null?"Not available":String(v)+unit;
    return [["Browser online hint",navigator.onLine?"Online":"Offline"],["Effective connection type",display(c?.effectiveType)],["Estimated RTT",display(c?.rtt," ms")],["Estimated downlink",display(c?.downlink," Mbps")],["Data saver",c&&typeof c.saveData==="boolean"?(c.saveData?"On":"Off"):"Not available"]];
  }
  function transport(){
    if(location.protocol==="https:") return "HTTPS";
    if(location.hostname==="localhost" || location.hostname==="127.0.0.1" || location.hostname==="[::1]") return "Local HTTP";
    return "HTTP";
  }
  async function probe(run){
    const controller=new AbortController(); run.controller=controller;
    const timer=setTimeout(()=>controller.abort(),4000), began=performance.now();
    try {
      const response=await fetch("/diagnostic-probe",{cache:"no-store",credentials:"omit",redirect:"error",signal:controller.signal});
      const body=await response.json();
      return {ok:response.ok && body.probe==="cybershield-browser-v1",ms:Math.round(performance.now()-began)};
    } catch {return {ok:false,ms:Math.round(performance.now()-began)};}
    finally {clearTimeout(timer);}
  }
  function draw(a, samples, notes){
    $("browser-outcome").textContent=a.label;
    $("browser-outcome").classList.toggle("threat",a.suspicious);
    $("browser-verdict").textContent="Connection result";
    $("browser-signal").classList.toggle("warning",a.suspicious);
    $("browser-signal").classList.toggle("normal-signal",!a.suspicious);
    $("browser-reach").textContent=a.reached+"/4";
    $("browser-latency").textContent=a.median===null?"—":Math.round(a.median)+" ms";
    $("browser-spread").textContent=a.spread===null?"—":Math.round(a.spread)+" ms";
    $("browser-transport").textContent=a.transport;
    $("browser-reach-percent").textContent=Math.round(a.reached/4*100)+"% completed";
    const times=samples.filter(s=>s.ok).map(s=>s.ms),delta=$("browser-delta");
    const change=times.length>=2&&times[0]>0?Math.round((times.at(-1)-times[0])/times[0]*100):null;
    delta.textContent=change===null?"No valid baseline":(change>0?"+":"")+change+"% first → last";
    delta.classList.toggle("delta-positive",change!==null&&change>0);delta.classList.toggle("delta-negative",change!==null&&change<0);
    let total=0;spark("reach-spark",samples.map(s=>total+=Number(s.ok)));spark("response-spark",times);
    $("browser-signal").textContent=a.suspicious?"Unusual browser connection behavior. This is not proof of an attack.":"No abnormal connection behavior detected by these limited rules. This is not a device safety verdict.";
    $("browser-reasons").replaceChildren(...a.reasons.map(reason=>{const li=document.createElement("li");li.textContent=reason;return li;}));
    $("browser-estimates").replaceChildren(...notes.flatMap(([key,value])=>{const dt=document.createElement("dt"),dd=document.createElement("dd");dt.textContent=key;dd.textContent=value;return [dt,dd];}));
    result.hidden=false;download.disabled=false;
    requestId=Array.from(crypto.getRandomValues(new Uint8Array(16)),n=>n.toString(16).padStart(2,"0")).join("");if(save){save.disabled=false;saveStatus.textContent="";}
    report={scope:"Current browser connection to CyberShield only; no device packet capture or malware verdict",created_at:new Date().toISOString(),...a, samples, browser_estimates:Object.fromEntries(notes)};
  }
  start.addEventListener("click",async()=>{
    if(active) return;
    const run={cancelled:false,controller:null};active=run;start.disabled=true;stop.disabled=false;result.hidden=true;download.disabled=true;report=null;
    const samples=[];trace=[];renderTrace();monitoring(true);
    try{
      for(let i=0;i<4;i++){
        status.textContent="Checking request "+(i+1)+" of 4…";
        const s=await probe(run);if(run.cancelled)return;samples.push(s);trace.push({...s,index:i+1});renderTrace();
      }
      draw(BrowserCheck.evaluate(samples,transport()),samples,estimates());
      status.textContent="Check complete.";
    }catch{status.textContent="Check could not finish. Please retry.";}
    finally{if(active===run){active=null;start.disabled=false;stop.disabled=true;monitoring(false);}}
  });
  stop.addEventListener("click",()=>{if(active){active.cancelled=true;active.controller?.abort();status.textContent="Check stopped. Start again when ready.";stop.disabled=true;}});
  if(save)save.addEventListener("click",async()=>{if(!report||save.disabled)return;const id=requestId;save.disabled=true;saveStatus.textContent="Saving…";try{const response=await fetch("/history/browser/save",{method:"POST",headers:{"Content-Type":"application/json","X-CSRF-Token":save.dataset.csrf},body:JSON.stringify({request_id:id,samples:report.samples,transport:report.transport})});if(!response.ok)throw new Error();if(requestId===id)saveStatus.textContent="Saved to history.";}catch{if(requestId===id){saveStatus.textContent="Could not save. Retry.";save.disabled=false;}}});
  download.addEventListener("click",()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="cybershield-browser-check.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
})();
