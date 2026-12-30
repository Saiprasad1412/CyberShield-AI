"use strict";
// Conceptual network geometry: projected in real 3D, not live telemetry.
const FlowUniverse = (() => {
  const nodes=[
    {name:"Browser check",desc:"On-demand response and connection diagnostics. No installation.",p:[-113,-45,62],color:"#56cfff",short:"BROWSER"},
    {name:"Authorized PCAP",desc:"Optional packet captures supplied by users who already have a file.",p:[-105,77,-60],color:"#65e3b8",short:"PCAP"},
    {name:"Flow extraction",desc:"Bounded parsing measures eligible TCP/UDP flow metadata.",p:[-12,105,65],color:"#56cfff",short:"EXTRACT"},
    {name:"Research model",desc:"Scores compatible packet-derived features using a validated research model.",p:[101,50,-55],color:"#b59eff",short:"MODEL"},
    {name:"Connection evidence",desc:"Browser diagnostics and packet research have distinct results and limitations.",p:[0,0,0],color:"#6be7d0",short:"EVIDENCE"},
    {name:"Reports",desc:"Download local browser observations or save optional aggregate packet summaries.",p:[112,-78,36],color:"#56cfff",short:"REPORT"}
  ];
  const links=[[0,4],[1,2],[2,3],[3,4],[4,5]];
  const project=(p,yaw,pitch,w,h)=>{
    const [x,y,z]=p,cy=Math.cos(yaw),sy=Math.sin(yaw),cx=Math.cos(pitch),sx=Math.sin(pitch);
    const rx=x*cy+z*sy,rz=-x*sy+z*cy,ry=y*cx-rz*sx,d=y*sx+rz*cx;
    const perspective=480/(480-d),fit=Math.min(w/340,h/330);
    return {x:w/2+rx*fit*perspective,y:h/2+ry*fit*perspective,z:d,scale:fit*perspective};
  };
  return {nodes,links,project};
})();
if(typeof module!=="undefined"&&module.exports)module.exports=FlowUniverse;
if(typeof document!=="undefined")(()=>{
  const canvas=document.getElementById("flow-universe");if(!canvas)return;
  const ctx=canvas.getContext("2d");if(!ctx)return;
  const {nodes,links,project}=FlowUniverse, $=id=>document.getElementById(id);
  const reduce=window.matchMedia("(prefers-reduced-motion: reduce)");
  let yaw=-.42,pitch=.36,selected=0,hover=-1,paused=reduce.matches,drag=null,raf=0,last=0,time=0,w=1,h=1,points=[];
  const rings=[];
  for(const lat of [-60,-30,0,30,60]){
    const rad=lat*Math.PI/180,r=146*Math.cos(rad),y=146*Math.sin(rad);
    rings.push(Array.from({length:73},(_,i)=>[r*Math.cos(i*Math.PI/36),y,r*Math.sin(i*Math.PI/36)]));
  }
  for(let i=0;i<6;i++){const a=i*Math.PI/6;rings.push(Array.from({length:73},(_,j)=>{const b=j*Math.PI/36;return [146*Math.sin(b)*Math.cos(a),146*Math.cos(b),146*Math.sin(b)*Math.sin(a)];}));}
  const sparkles=Array.from({length:42},(_,i)=>{const y=1-2*(i+.5)/42,phi=i*2.399963,rad=Math.sqrt(1-y*y)*146;return [rad*Math.cos(phi),y*146,rad*Math.sin(phi)];});
  function select(i){
    selected=i;const node=nodes[i];$("node-title").textContent=node.name;$("node-description").textContent=node.desc;$("node-index").textContent=String(i+1).padStart(2,"0")+" / 06";
    document.querySelectorAll("[data-stage]").forEach(b=>b.setAttribute("aria-pressed",String(Number(b.dataset.stage)===i)));draw();
  }
  function draw(){
    if(w<2||h<2)return;
    ctx.clearRect(0,0,w,h);
    const light=document.documentElement.dataset.theme==="light";
    const halo=ctx.createRadialGradient(w/2,h/2,2,w/2,h/2,Math.min(w,h)*.48);halo.addColorStop(0,light?"#2698c44d":"#1f72915e");halo.addColorStop(.65,light?"#54b8df25":"#12425c30");halo.addColorStop(1,"#0b172900");
    ctx.fillStyle=halo;ctx.fillRect(0,0,w,h);
    const pr=p=>project(p,yaw,pitch,w,h);
    ctx.lineWidth=1.05;ctx.strokeStyle=light?"#2584b167":"#65c8f75c";
    for(const ring of rings){ctx.beginPath();ring.forEach((p,i)=>{const q=pr(p);i?ctx.lineTo(q.x,q.y):ctx.moveTo(q.x,q.y);});ctx.stroke();}
    for(const p of sparkles){const q=pr(p);ctx.beginPath();ctx.arc(q.x,q.y,Math.max(.8,q.scale*(q.z>0?1.8:1)),0,Math.PI*2);ctx.fillStyle=light?(q.z>0?"#1777ae9c":"#437da55c"):(q.z>0?"#83d6ffb0":"#4c83ab68");ctx.fill();}
    points=nodes.map(node=>pr(node.p));
    links.forEach(([a,b],index)=>{
      const p=points[a],q=points[b],active=a===selected||b===selected;
      ctx.beginPath();ctx.moveTo(p.x,p.y);ctx.lineTo(q.x,q.y);ctx.strokeStyle=light?(active?"#078f989f":"#2d88c5a3"):(active?"#6de6d4ee":"#65baf4ac");ctx.lineWidth=active?1.9:1.2;ctx.shadowColor="#59d9ff";ctx.shadowBlur=active?10:4;ctx.stroke();ctx.shadowBlur=0;
      const t=(time*.00036+index*.31)%1,u=1-t,x=p.x*u+q.x*t,y=p.y*u+q.y*t;
      ctx.beginPath();ctx.arc(x,y,active?3.7:2.5,0,Math.PI*2);ctx.fillStyle=light?(active?"#087e7a":"#1266a8"):(active?"#a2ffe7":"#8ddeff");ctx.shadowColor=ctx.fillStyle;ctx.shadowBlur=10;ctx.fill();ctx.shadowBlur=0;
    });
    [...points.keys()].sort((a,b)=>points[a].z-points[b].z).forEach(i=>{
      const p=points[i],node=nodes[i],active=i===selected,hot=i===hover,core=i===4,r=Math.max(9,(core?18:12)*p.scale)+(active?3:0);
      const glow=ctx.createRadialGradient(p.x,p.y,r*.25,p.x,p.y,r*2.2);glow.addColorStop(0,node.color+"60");glow.addColorStop(1,node.color+"00");ctx.fillStyle=glow;ctx.beginPath();ctx.arc(p.x,p.y,r*2.2,0,Math.PI*2);ctx.fill();
      const face=ctx.createRadialGradient(p.x-r*.35,p.y-r*.35,1,p.x,p.y,r);face.addColorStop(0,"#2c5270");face.addColorStop(1,"#102234");ctx.beginPath();ctx.arc(p.x,p.y,r,0,Math.PI*2);ctx.fillStyle=face;ctx.fill();ctx.strokeStyle=node.color;ctx.lineWidth=active||hot?2:1.2;ctx.stroke();
      if(active||hot){ctx.beginPath();ctx.arc(p.x,p.y,r+5,0,Math.PI*2);ctx.strokeStyle=node.color+"80";ctx.lineWidth=1;ctx.stroke();}
      ctx.save();ctx.translate(p.x,p.y);ctx.scale(r/13,r/13);ctx.strokeStyle=node.color;ctx.lineWidth=1.55;ctx.lineJoin="round";ctx.lineCap="round";ctx.beginPath();
      if(i===0){ctx.rect(-6,-5,12,10);ctx.moveTo(-6,-2);ctx.lineTo(6,-2);}
      else if(i===1||i===5){ctx.rect(-4.5,-6,9,12);ctx.moveTo(-2.5,-1);ctx.lineTo(2.5,-1);ctx.moveTo(-2.5,2);ctx.lineTo(2.5,2);}
      else if(i===2){ctx.moveTo(-6,-5);ctx.lineTo(6,-5);ctx.lineTo(2,0);ctx.lineTo(2,5);ctx.lineTo(-2,3);ctx.lineTo(-2,0);ctx.closePath();}
      else if(i===3){ctx.moveTo(-6,1);ctx.lineTo(-3,1);ctx.lineTo(-1,-5);ctx.lineTo(2,5);ctx.lineTo(4,-1);ctx.lineTo(6,-1);}
      else{ctx.moveTo(0,-6);ctx.lineTo(5,-3);ctx.lineTo(5,2);ctx.lineTo(0,6);ctx.lineTo(-5,2);ctx.lineTo(-5,-3);ctx.closePath();ctx.moveTo(-2,0);ctx.lineTo(-.5,1.5);ctx.lineTo(2.5,-2);}
      ctx.stroke();ctx.restore();
      if(hot){ctx.font="600 9px JetBrains Mono, monospace";ctx.textAlign="center";ctx.fillStyle=node.color;ctx.fillText(node.short,p.x,Math.min(h-18,p.y+r+13));}
    });
  }
  function resize(){const box=canvas.getBoundingClientRect();w=box.width;h=box.height;const dpr=Math.min(devicePixelRatio||1,2);canvas.width=Math.round(w*dpr);canvas.height=Math.round(h*dpr);ctx.setTransform(dpr,0,0,dpr,0,0);draw();}
  function frame(now){raf=0;if(paused||document.hidden)return;const dt=last?Math.min(50,now-last):16;last=now;time+=dt;if(!drag&&hover<0)yaw+=dt*.00012;draw();raf=requestAnimationFrame(frame);}
  function schedule(){if(!raf&&!paused&&!document.hidden){last=0;raf=requestAnimationFrame(frame);}}
  const hit=(x,y)=>{let best=-1,bestDistance=Infinity;points.forEach((p,i)=>{const d=Math.hypot(p.x-x,p.y-y),r=Math.max(15,(i===4?20:15)*p.scale)+4;if(d<r&&d<bestDistance){best=i;bestDistance=d;}});return best;};
  function coords(e){const b=canvas.getBoundingClientRect();return [e.clientX-b.left,e.clientY-b.top];}
  canvas.addEventListener("pointerdown",e=>{if(e.button!==0)return;const [x,y]=coords(e);drag={x,y,startX:x,startY:y,moved:false};canvas.setPointerCapture(e.pointerId);$("flow-hover").hidden=true;});
  canvas.addEventListener("pointermove",e=>{const [x,y]=coords(e);if(drag){yaw+=(x-drag.x)*.011;pitch=Math.max(-1.1,Math.min(1.1,pitch+(y-drag.y)*.009));drag.moved||=Math.hypot(x-drag.startX,y-drag.startY)>5;drag.x=x;drag.y=y;draw();return;}
    hover=hit(x,y);const tip=$("flow-hover");tip.hidden=hover<0;if(hover>=0){tip.textContent=nodes[hover].name;tip.style.left=Math.max(50,Math.min(w-50,x))+"px";tip.style.top=Math.max(30,y)+"px";}draw();});
  canvas.addEventListener("pointerup",e=>{const [x,y]=coords(e);if(drag&&!drag.moved){const i=hit(x,y);if(i>=0)select(i);}drag=null;draw();});
  canvas.addEventListener("pointercancel",()=>{drag=null;hover=-1;$("flow-hover").hidden=true;draw();});
  canvas.addEventListener("pointerleave",()=>{hover=-1;$("flow-hover").hidden=true;draw();});
  canvas.addEventListener("keydown",e=>{const increments={ArrowLeft:[-.13,0],ArrowRight:[.13,0],ArrowUp:[0,-.1],ArrowDown:[0,.1]};if(increments[e.key]){e.preventDefault();yaw+=increments[e.key][0];pitch=Math.max(-1.1,Math.min(1.1,pitch+increments[e.key][1]));draw();}});
  document.querySelectorAll("[data-stage]").forEach(b=>b.addEventListener("click",()=>select(Number(b.dataset.stage))));
  $("flow-reset").addEventListener("click",()=>{yaw=-.42;pitch=.36;select(0);});
  function syncPause(){const b=$("flow-pause");b.textContent=paused?"▶":"Ⅱ";b.setAttribute("aria-label",paused?"Resume animation":"Pause animation");b.title=paused?"Resume animation":"Pause animation";}
  $("flow-pause").addEventListener("click",()=>{paused=!paused;syncPause();if(paused){cancelAnimationFrame(raf);raf=0;draw();}else schedule();});
  reduce.addEventListener("change",()=>{paused=reduce.matches;syncPause();if(paused){cancelAnimationFrame(raf);raf=0;draw();}else schedule();});
  document.addEventListener("visibilitychange",()=>{if(document.hidden){cancelAnimationFrame(raf);raf=0;}else schedule();});
  new MutationObserver(draw).observe(document.documentElement,{attributes:true,attributeFilter:["data-theme"]});new ResizeObserver(resize).observe(canvas);resize();syncPause();schedule();
})();
