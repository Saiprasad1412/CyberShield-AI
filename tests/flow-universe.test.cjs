const test=require("node:test"),assert=require("node:assert/strict");
const {nodes,links,project}=require("../static/js/flow-universe.js");
test("perspective changes with depth and view angle",()=>{const front=project([80,0,100],0,0,500,330),back=project([80,0,-100],0,0,500,330);assert(front.scale>back.scale);assert.notEqual(project([80,20,100],.5,.3,500,330).x,front.x);});
test("conceptual routes keep browser separate from research model",()=>{assert.equal(nodes.length,6);assert(links.some(([a,b])=>a===0&&b===4));assert(!links.some(([a,b])=>a===0&&b===3));for(const link of links)assert(link.every(i=>i>=0&&i<nodes.length));});
test("3D points are finite at desktop and phone dimensions",()=>{for(const [w,h] of [[520,390],[320,270]])for(const n of nodes){const p=project(n.p,.6,.4,w,h);assert([p.x,p.y,p.z,p.scale].every(Number.isFinite));assert(p.scale>0);}});
