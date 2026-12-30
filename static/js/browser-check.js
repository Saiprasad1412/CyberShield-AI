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
  let active=null, report=null;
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
    $("browser-signal").textContent=a.suspicious?"Unusual browser connection behavior. This is not proof of an attack.":"No abnormal connection behavior detected by these limited rules. This is not a device safety verdict.";
    $("browser-reasons").replaceChildren(...a.reasons.map(reason=>{const li=document.createElement("li");li.textContent=reason;return li;}));
    $("browser-estimates").replaceChildren(...notes.flatMap(([key,value])=>{const dt=document.createElement("dt"),dd=document.createElement("dd");dt.textContent=key;dd.textContent=value;return [dt,dd];}));
    result.hidden=false;download.disabled=false;
    report={scope:"Current browser connection to CyberShield only; no device packet capture or malware verdict",created_at:new Date().toISOString(),...a, samples, browser_estimates:Object.fromEntries(notes)};
  }
  start.addEventListener("click",async()=>{
    if(active) return;
    const run={cancelled:false,controller:null};active=run;start.disabled=true;stop.disabled=false;result.hidden=true;download.disabled=true;report=null;
    const samples=[];
    try{
      for(let i=0;i<4;i++){
        status.textContent="Checking request "+(i+1)+" of 4…";
        const s=await probe(run);if(run.cancelled)return;samples.push(s);
      }
      draw(BrowserCheck.evaluate(samples,transport()),samples,estimates());
      status.textContent="Check complete.";
    }catch{status.textContent="Check could not finish. Please retry.";}
    finally{if(active===run){active=null;start.disabled=false;stop.disabled=true;}}
  });
  stop.addEventListener("click",()=>{if(active){active.cancelled=true;active.controller?.abort();status.textContent="Check stopped. Start again when ready.";stop.disabled=true;}});
  download.addEventListener("click",()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="cybershield-browser-check.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
})();
