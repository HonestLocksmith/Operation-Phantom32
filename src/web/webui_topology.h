#pragma once
// webui_topology.h - Live network topology map (force-directed canvas view).
// Route: /topology. Backend: network_map.h (/api/nm/*). Prefix: wutopo_
// PSRAM-only: pulled in by main.cpp under #ifndef PHANTOM32_LITE alongside network_map.h.

#include <Arduino.h>
#include <WebServer.h>
#include <pgmspace.h>

extern WebServer server;

static const char WUTOPO_PAGE[] PROGMEM = R"rawhtml(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Network Topology &mdash; Phantom32</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0d1117;color:#c9d1d9;font-family:system-ui,-apple-system,sans-serif}
.bar{background:#161b22;padding:0.6rem 1rem;border-bottom:1px solid #21262d;display:flex;align-items:center;justify-content:space-between}
.bar h2{font-size:0.95rem;color:#f0f6fc}
.controls{display:flex;gap:0.5rem;flex-wrap:wrap}
.btn{background:#21262d;color:#c9d1d9;border:1px solid #30363d;border-radius:5px;padding:0.3rem 0.7rem;cursor:pointer;font-size:0.78rem}
.btn:hover{background:#30363d;color:#f0f6fc}
.btn.active{background:#1f6feb;border-color:#388bfd;color:#fff}
#canvas-wrap{position:relative;overflow:hidden;background:#0a0e1a;width:100vw;height:calc(100vh - 42px)}
canvas{position:absolute;top:0;left:0}
.legend{position:absolute;bottom:1rem;right:1rem;background:rgba(22,27,34,0.9);border:1px solid #21262d;border-radius:6px;padding:0.7rem;font-size:0.75rem}
.legend-row{display:flex;align-items:center;gap:0.5rem;margin-bottom:0.3rem}
.legend-dot{width:10px;height:10px;border-radius:50%}
.info-panel{position:absolute;top:1rem;left:1rem;background:rgba(22,27,34,0.95);border:1px solid #21262d;border-radius:6px;padding:0.8rem;font-size:0.78rem;min-width:200px;max-width:280px;display:none}
.info-panel h3{font-size:0.85rem;color:#f0f6fc;margin-bottom:0.5rem}
.info-row{display:flex;justify-content:space-between;padding:0.15rem 0;border-bottom:1px solid #21262d}
.info-row:last-child{border-bottom:none}
.info-key{color:#8b949e}
.info-val{color:#c9d1d9;text-align:right;max-width:140px;overflow:hidden;text-overflow:ellipsis}
.stats-bar{position:absolute;top:1rem;right:1rem;background:rgba(22,27,34,0.95);border:1px solid #21262d;border-radius:6px;padding:0.7rem;font-size:0.75rem;min-width:140px}
.stat-line{display:flex;justify-content:space-between;padding:0.1rem 0}
.tooltip{position:absolute;background:rgba(22,27,34,0.97);border:1px solid #21262d;border-radius:4px;padding:0.4rem 0.6rem;font-size:0.72rem;color:#c9d1d9;pointer-events:none;display:none;z-index:100}
</style>
</head>
<body>
<div class="bar">
  <h2>&#x1F5FA; Network Topology</h2>
  <div class="controls">
    <button class="btn active" id="btnAPs" onclick="toggleLayer('ap',this)">APs</button>
    <button class="btn active" id="btnSTAs" onclick="toggleLayer('sta',this)">STAs</button>
    <button class="btn active" id="btnEdges" onclick="toggleLayer('edge',this)">Links</button>
    <button class="btn" onclick="resetView()">&#x1F3AF; Reset View</button>
    <button class="btn" onclick="loadData()">&#x1F504; Refresh</button>
  </div>
</div>
<div id="canvas-wrap">
  <canvas id="cv"></canvas>
  <div class="stats-bar">
    <div class="stat-line"><span style="color:#8b949e">APs</span><span id="statAp">0</span></div>
    <div class="stat-line"><span style="color:#8b949e">STAs</span><span id="statSta">0</span></div>
    <div class="stat-line"><span style="color:#8b949e">Links</span><span id="statEdge">0</span></div>
    <div class="stat-line"><span style="color:#8b949e">Frames</span><span id="statFrames">0</span></div>
  </div>
  <div class="legend">
    <div class="legend-row"><div class="legend-dot" style="background:#388bfd"></div> Access Point</div>
    <div class="legend-row"><div class="legend-dot" style="background:#3fb950"></div> Station</div>
    <div class="legend-row"><div class="legend-dot" style="background:#ff7b72"></div> Rogue AP</div>
    <div class="legend-row"><div class="legend-dot" style="background:#e3b341"></div> Mesh Node</div>
  </div>
  <div class="info-panel" id="infoPanel">
    <h3 id="infoTitle">Node Info</h3>
    <div id="infoBody"></div>
  </div>
  <div class="tooltip" id="tooltip"></div>
</div>

<script>
var cv=document.getElementById('cv'),ctx=cv.getContext('2d');
var W=0,H=0;
var nodes=[],edges=[],selected=null;
var cam={x:0,y:0,scale:1};
var drag={active:false,sx:0,sy:0,cx:0,cy:0};
var layers={ap:true,sta:true,edge:true};

var NODE_COLORS={ap:'#388bfd',sta:'#3fb950',rogue:'#ff7b72',mesh:'#e3b341'};

function resize(){
  W=cv.parentElement.clientWidth;
  H=cv.parentElement.clientHeight;
  cv.width=W; cv.height=H;
  draw();
}
window.addEventListener('resize',resize);

function resetView(){cam={x:W/2,y:H/2,scale:1};draw();}

function toggleLayer(l,btn){
  layers[l]=!layers[l];
  btn.classList.toggle('active',layers[l]);
  draw();
}

function toScreen(wx,wy){
  return {x:cam.x+wx*cam.scale,y:cam.y+wy*cam.scale};
}
function toWorld(sx,sy){
  return {x:(sx-cam.x)/cam.scale,y:(sy-cam.y)/cam.scale};
}

function nodeRadius(n){
  return n.type==='ap'?12:8;
}

function nodeColor(n){
  return NODE_COLORS[n.type]||'#8b949e';
}

function draw(){
  ctx.clearRect(0,0,W,H);
  // Grid
  ctx.strokeStyle='rgba(33,38,45,0.6)';
  ctx.lineWidth=1;
  var gs=50*cam.scale,ox=cam.x%gs,oy=cam.y%gs;
  for(var x=ox;x<W;x+=gs){ctx.beginPath();ctx.moveTo(x,0);ctx.lineTo(x,H);ctx.stroke();}
  for(var y=oy;y<H;y+=gs){ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(W,y);ctx.stroke();}

  // Edges
  if(layers.edge){
    edges.forEach(function(e){
      var sn=findNode(e.src),dn=findNode(e.dst);
      if(!sn||!dn) return;
      var sp=toScreen(sn.x,sn.y),dp=toScreen(dn.x,dn.y);
      ctx.strokeStyle=e.assoc?'rgba(56,139,253,0.5)':'rgba(139,148,158,0.3)';
      ctx.lineWidth=e.assoc?1.5:0.8;
      ctx.setLineDash(e.assoc?[]:[4,4]);
      ctx.beginPath(); ctx.moveTo(sp.x,sp.y); ctx.lineTo(dp.x,dp.y); ctx.stroke();
      ctx.setLineDash([]);
    });
  }

  // Nodes
  nodes.forEach(function(n){
    if(n.type==='ap'&&!layers.ap) return;
    if(n.type==='sta'&&!layers.sta) return;
    var p=toScreen(n.x,n.y);
    var r=nodeRadius(n)*cam.scale;
    var c=nodeColor(n);

    // Halo for selected
    if(selected&&selected.mac===n.mac){
      ctx.beginPath(); ctx.arc(p.x,p.y,r+6,0,Math.PI*2);
      ctx.fillStyle='rgba(56,139,253,0.2)'; ctx.fill();
      ctx.strokeStyle='#388bfd'; ctx.lineWidth=2;
      ctx.beginPath(); ctx.arc(p.x,p.y,r+6,0,Math.PI*2); ctx.stroke();
    }

    // Node circle
    ctx.beginPath(); ctx.arc(p.x,p.y,r,0,Math.PI*2);
    ctx.fillStyle=c+'22'; ctx.fill();
    ctx.strokeStyle=c; ctx.lineWidth=1.5;
    ctx.stroke();

    // Icon
    ctx.fillStyle=c;
    ctx.font='bold '+(Math.max(8,r*0.9))+'px system-ui';
    ctx.textAlign='center'; ctx.textBaseline='middle';
    ctx.fillText(n.type==='ap'?'R':n.type==='rogue'?'!':'D',p.x,p.y);

    // Label
    if(cam.scale>0.6){
      ctx.fillStyle='#8b949e';
      ctx.font=(Math.max(8,10*cam.scale))+'px system-ui';
      ctx.textAlign='center';
      var lbl=n.label||(n.mac.slice(-5));
      ctx.fillText(lbl.length>12?lbl.slice(0,12)+'…':lbl,p.x,p.y+r+10*cam.scale);
    }

    // Active pulse
    if(n.active&&n.type==='ap'){
      var age=Date.now()/1000%2;
      var alpha=Math.sin(age*Math.PI)*0.3;
      ctx.beginPath(); ctx.arc(p.x,p.y,r+8*cam.scale,0,Math.PI*2);
      ctx.strokeStyle=c+'55'; ctx.lineWidth=1;
      ctx.globalAlpha=alpha; ctx.stroke(); ctx.globalAlpha=1;
    }
  });
}

function findNode(mac){
  for(var i=0;i<nodes.length;i++) if(nodes[i].mac===mac) return nodes[i];
  return null;
}

function layout(){
  // Simple force-directed layout
  var W2=800,H2=600;
  var centers={ap:{x:0,y:0},sta:{x:0,y:0}};
  if(nodes.length===0) return;
  var i,j,n,fx,fy,dx,dy,d;
  // Initialize positions if not set
  nodes.forEach(function(nd){
    if(!nd.x) nd.x=(Math.random()-0.5)*W2;
    if(!nd.y) nd.y=(Math.random()-0.5)*H2;
    nd.vx=nd.vx||0; nd.vy=nd.vy||0;
  });
  // 20 iterations of force simulation
  for(var iter=0;iter<20;iter++){
    for(i=0;i<nodes.length;i++){
      fx=0;fy=0;
      // Repulsion
      for(j=0;j<nodes.length;j++){
        if(i===j) continue;
        dx=nodes[i].x-nodes[j].x; dy=nodes[i].y-nodes[j].y;
        d=Math.sqrt(dx*dx+dy*dy)+0.01;
        var F=Math.min(1200/(d*d),50);
        fx+=dx/d*F; fy+=dy/d*F;
      }
      // Edge attraction
      edges.forEach(function(e){
        var src=findNode(e.src),dst=findNode(e.dst);
        if(!src||!dst) return;
        if(nodes[i]===src||nodes[i]===dst){
          var other=nodes[i]===src?dst:src;
          dx=other.x-nodes[i].x; dy=other.y-nodes[i].y;
          d=Math.sqrt(dx*dx+dy*dy)+0.01;
          var F2=d*0.03;
          fx+=dx/d*F2; fy+=dy/d*F2;
        }
      });
      // Center pull
      fx-=nodes[i].x*0.01; fy-=nodes[i].y*0.01;
      nodes[i].vx=(nodes[i].vx+fx)*0.6;
      nodes[i].vy=(nodes[i].vy+fy)*0.6;
    }
    for(i=0;i<nodes.length;i++){
      nodes[i].x+=nodes[i].vx;
      nodes[i].y+=nodes[i].vy;
    }
  }
  cam.x=W/2; cam.y=H/2; cam.scale=1;
}

function loadData(){
  Promise.all([
    fetch('/api/nm/nodes?per=100').then(function(r){return r.json()}).catch(function(){return {nodes:[]}}),
    fetch('/api/nm/edges?per=200').then(function(r){return r.json()}).catch(function(){return {edges:[]}}),
    fetch('/api/nm/summary').then(function(r){return r.json()}).catch(function(){return {}})
  ]).then(function(results){
    var nd=results[0],ed=results[1],sm=results[2];
    // Update nodes (keep positions of existing ones)
    var existing={};
    nodes.forEach(function(n){existing[n.mac]=n});
    nodes=(nd.nodes||[]).map(function(n){
      var old=existing[n.mac];
      return {mac:n.mac,type:n.type,label:n.label,channel:n.ch,rssi:n.rssi,
              active:n.active,
              x:old?old.x:undefined,y:old?old.y:undefined,vx:0,vy:0};
    });
    edges=(ed.edges||[]).map(function(e){
      return {src:e.src,dst:e.dst,frames:e.frames,assoc:e.assoc,rssi:e.rssi};
    });
    layout();
    document.getElementById('statAp').textContent=sm.aps||0;
    document.getElementById('statSta').textContent=sm.stas||0;
    document.getElementById('statEdge').textContent=sm.edges||0;
    document.getElementById('statFrames').textContent=sm.frames||0;
    draw();
  });
}

// Mouse events
var lastMouse={x:0,y:0};
cv.addEventListener('mousedown',function(e){
  var wp=toWorld(e.offsetX,e.offsetY);
  // Check node click
  for(var i=nodes.length-1;i>=0;i--){
    var n=nodes[i];
    var p=toScreen(n.x,n.y);
    var r=nodeRadius(n)*cam.scale+6;
    if(Math.abs(e.offsetX-p.x)<r&&Math.abs(e.offsetY-p.y)<r){
      selected=n;
      showInfo(n);
      draw(); return;
    }
  }
  selected=null;
  document.getElementById('infoPanel').style.display='none';
  drag.active=true; drag.sx=e.offsetX; drag.sy=e.offsetY;
  drag.cx=cam.x; drag.cy=cam.y;
  draw();
});
cv.addEventListener('mousemove',function(e){
  if(drag.active){
    cam.x=drag.cx+(e.offsetX-drag.sx);
    cam.y=drag.cy+(e.offsetY-drag.sy);
    draw(); return;
  }
  // Tooltip on hover
  var tt=document.getElementById('tooltip');
  for(var i=nodes.length-1;i>=0;i--){
    var n=nodes[i];
    var p=toScreen(n.x,n.y);
    var r=nodeRadius(n)*cam.scale+4;
    if(Math.abs(e.offsetX-p.x)<r&&Math.abs(e.offsetY-p.y)<r){
      tt.style.left=(e.offsetX+12)+'px'; tt.style.top=(e.offsetY-10)+'px';
      tt.style.display='block';
      tt.textContent=n.mac+(n.label?' ('+n.label+')':'')+' Ch:'+n.channel+' '+n.rssi+'dBm';
      return;
    }
  }
  tt.style.display='none';
});
cv.addEventListener('mouseup',function(){drag.active=false;});
cv.addEventListener('wheel',function(e){
  e.preventDefault();
  var factor=e.deltaY>0?0.85:1/0.85;
  var mx=e.offsetX,my=e.offsetY;
  cam.x=mx+(cam.x-mx)*factor;
  cam.y=my+(cam.y-my)*factor;
  cam.scale*=factor;
  cam.scale=Math.max(0.1,Math.min(5,cam.scale));
  draw();
},{passive:false});

function showInfo(n){
  var panel=document.getElementById('infoPanel');
  panel.style.display='block';
  document.getElementById('infoTitle').textContent=n.mac;
  var rows=[
    ['Type', n.type],['Label',n.label||'—'],
    ['Channel',n.channel],['RSSI',n.rssi+' dBm'],
    ['Active',n.active?'Yes':'No']
  ];
  document.getElementById('infoBody').innerHTML=rows.map(function(r){
    return '<div class="info-row"><span class="info-key">'+r[0]+'</span><span class="info-val">'+r[1]+'</span></div>';
  }).join('');
}

// Touch support
var lastTouch=null,pinchDist=0;
cv.addEventListener('touchstart',function(e){
  if(e.touches.length===1){
    drag.active=true;
    drag.sx=e.touches[0].clientX;
    drag.sy=e.touches[0].clientY;
    drag.cx=cam.x; drag.cy=cam.y;
  } else if(e.touches.length===2){
    drag.active=false;
    var dx=e.touches[0].clientX-e.touches[1].clientX;
    var dy=e.touches[0].clientY-e.touches[1].clientY;
    pinchDist=Math.sqrt(dx*dx+dy*dy);
  }
  e.preventDefault();
},{passive:false});
cv.addEventListener('touchmove',function(e){
  if(e.touches.length===1&&drag.active){
    cam.x=drag.cx+(e.touches[0].clientX-drag.sx);
    cam.y=drag.cy+(e.touches[0].clientY-drag.sy);
    draw();
  } else if(e.touches.length===2){
    var dx=e.touches[0].clientX-e.touches[1].clientX;
    var dy=e.touches[0].clientY-e.touches[1].clientY;
    var d=Math.sqrt(dx*dx+dy*dy);
    var factor=d/pinchDist;
    pinchDist=d;
    var mx=(e.touches[0].clientX+e.touches[1].clientX)/2;
    var my=(e.touches[0].clientY+e.touches[1].clientY)/2;
    cam.x=mx+(cam.x-mx)*factor;
    cam.y=my+(cam.y-my)*factor;
    cam.scale*=factor;
    cam.scale=Math.max(0.1,Math.min(5,cam.scale));
    draw();
  }
  e.preventDefault();
},{passive:false});
cv.addEventListener('touchend',function(e){drag.active=false;},{passive:false});

// Auto-refresh
setInterval(loadData,8000);

resize();
loadData();
</script>
</body>
</html>
)rawhtml";

inline void wutopo_routes() {
  server.on("/topology", HTTP_GET, []() { server.send_P(200, "text/html", WUTOPO_PAGE); });
}
