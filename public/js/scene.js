/* NULL//VOID — bold black line-art backdrop on white.
   Strong black wireframe geometry with crisp edge lines: a morphing double-shell orb
   wrapped in dashed orbit rings, sharp-edged drifting solids, a dense contour field,
   a perspective floor grid and a black particle field. Light white fog only at the far
   horizon so detail stays crisp up front. Smooth slow eased motion, no post-processing.
   Degrades: no WebGL / no THREE -> nothing; reduced-motion -> static frame;
   tab hidden -> paused. Visual only; never touches app logic. */
(function () {
  'use strict';
  var canvas = document.getElementById('bg-canvas');
  if (!canvas || typeof THREE === 'undefined') return;

  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var small = window.innerWidth < 760;

  var renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas: canvas, antialias: true, alpha: true, powerPreference: 'high-performance' });
  } catch (e) { return; }
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, small ? 1.5 : 2));
  renderer.setClearColor(0x000000, 0);

  var scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(0x000000, 0.0062); // only softens the far horizon

  var camera = new THREE.PerspectiveCamera(58, 1, 0.1, 400);
  camera.position.set(0, 2, 58);

  var INK = 0xf1efe9;

  // ---- shared GLSL: 3D simplex noise (Ashima, public domain) ----
  var SNOISE = [
    'vec3 mod289(vec3 x){return x-floor(x*(1.0/289.0))*289.0;}',
    'vec4 mod289(vec4 x){return x-floor(x*(1.0/289.0))*289.0;}',
    'vec4 permute(vec4 x){return mod289(((x*34.0)+1.0)*x);}',
    'vec4 taylorInvSqrt(vec4 r){return 1.79284291400159-0.85373472095314*r;}',
    'float snoise(vec3 v){',
    '  const vec2 C=vec2(1.0/6.0,1.0/3.0);const vec4 D=vec4(0.0,0.5,1.0,2.0);',
    '  vec3 i=floor(v+dot(v,C.yyy));vec3 x0=v-i+dot(i,C.xxx);',
    '  vec3 g=step(x0.yzx,x0.xyz);vec3 l=1.0-g;vec3 i1=min(g.xyz,l.zxy);vec3 i2=max(g.xyz,l.zxy);',
    '  vec3 x1=x0-i1+C.xxx;vec3 x2=x0-i2+C.yyy;vec3 x3=x0-D.yyy;',
    '  i=mod289(i);',
    '  vec4 p=permute(permute(permute(i.z+vec4(0.0,i1.z,i2.z,1.0))+i.y+vec4(0.0,i1.y,i2.y,1.0))+i.x+vec4(0.0,i1.x,i2.x,1.0));',
    '  float n_=0.142857142857;vec3 ns=n_*D.wyz-D.xzx;',
    '  vec4 j=p-49.0*floor(p*ns.z*ns.z);',
    '  vec4 x_=floor(j*ns.z);vec4 y_=floor(j-7.0*x_);',
    '  vec4 x=x_*ns.x+ns.yyyy;vec4 y=y_*ns.x+ns.yyyy;vec4 h=1.0-abs(x)-abs(y);',
    '  vec4 b0=vec4(x.xy,y.xy);vec4 b1=vec4(x.zw,y.zw);',
    '  vec4 s0=floor(b0)*2.0+1.0;vec4 s1=floor(b1)*2.0+1.0;vec4 sh=-step(h,vec4(0.0));',
    '  vec4 a0=b0.xzyw+s0.xzyw*sh.xxyy;vec4 a1=b1.xzyw+s1.xzyw*sh.zzww;',
    '  vec3 p0=vec3(a0.xy,h.x);vec3 p1=vec3(a0.zw,h.y);vec3 p2=vec3(a1.xy,h.z);vec3 p3=vec3(a1.zw,h.w);',
    '  vec4 norm=taylorInvSqrt(vec4(dot(p0,p0),dot(p1,p1),dot(p2,p2),dot(p3,p3)));',
    '  p0*=norm.x;p1*=norm.y;p2*=norm.z;p3*=norm.w;',
    '  vec4 m=max(0.6-vec4(dot(x0,x0),dot(x1,x1),dot(x2,x2),dot(x3,x3)),0.0);m=m*m;',
    '  return 42.0*dot(m*m,vec4(dot(p0,x0),dot(p1,x1),dot(p2,x2),dot(p3,x3)));',
    '}'
  ].join('\n');

  // ---- morph injector: breathe a standard material's surface via snoise ----
  function morph(material, disp, sp1, sp2, freq) {
    material.onBeforeCompile = function (shader) {
      shader.uniforms.uTime = { value: 0 };
      material.userData.shader = shader;
      shader.vertexShader = 'uniform float uTime;\n' + SNOISE + '\n' + shader.vertexShader;
      shader.vertexShader = shader.vertexShader.replace('#include <begin_vertex>', [
        'vec3 dir=normalize(position);',
        'float n=snoise(dir*' + freq.toFixed(2) + '+vec3(0.0,0.0,uTime*' + sp1.toFixed(3) + '));',
        'float n2=snoise(dir*' + (freq * 2.0).toFixed(2) + '-vec3(uTime*' + sp2.toFixed(3) + '));',
        'float d=n*0.66+n2*0.34;',
        'vec3 transformed=position+dir*d*' + disp.toFixed(2) + ';'
      ].join('\n'));
    };
    return material;
  }
  function tick(material, t) { if (material.userData.shader) material.userData.shader.uniforms.uTime.value = t; }
  function wire(opacity) { return new THREE.MeshBasicMaterial({ color: INK, wireframe: true, transparent: true, opacity: opacity, fog: true }); }
  function lines(opacity) { return new THREE.LineBasicMaterial({ color: INK, transparent: true, opacity: opacity, fog: true }); }

  // dashed circle (technical orbit ring)
  function ring(r, seg, opacity, dash, gap) {
    var pts = [];
    for (var i = 0; i <= seg; i++) { var a = i / seg * Math.PI * 2; pts.push(new THREE.Vector3(Math.cos(a) * r, Math.sin(a) * r, 0)); }
    var l = new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts),
      new THREE.LineDashedMaterial({ color: INK, dashSize: dash, gapSize: gap, transparent: true, opacity: opacity, fog: true }));
    l.computeLineDistances();
    return l;
  }

  // ---- hero orb: bold morphing wireframe + inner shell + orbit rings ----
  var orbGroup = new THREE.Group();
  orbGroup.position.set(24, 8, -10);
  scene.add(orbGroup);

  var orbOuterMat = morph(wire(1), 2.2, 0.22, 0.14, 1.3);
  orbGroup.add(new THREE.Mesh(new THREE.IcosahedronGeometry(11, small ? 6 : 8), orbOuterMat));

  var orbInnerMat = morph(wire(1), 1.4, -0.17, 0.11, 1.8);
  var orbInner = new THREE.Mesh(new THREE.IcosahedronGeometry(6.6, small ? 3 : 4), orbInnerMat);
  orbGroup.add(orbInner);

  // solid black core gives the orb weight
  var core = new THREE.Mesh(new THREE.IcosahedronGeometry(2.2, 1), new THREE.MeshBasicMaterial({ color: INK, fog: true }));
  orbGroup.add(core);
  var coreEdge = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.IcosahedronGeometry(3.4, 1)), lines(1));
  orbGroup.add(coreEdge);

  var rings = new THREE.Group(); orbGroup.add(rings);
  var ringDefs = [
    { r: 15.5, tilt: [1.25, 0.2, 0], op: 1, d: 1.4, g: 0.7 },
    { r: 17.5, tilt: [0.4, 1.1, 0.3], op: 0.95, d: 0.5, g: 0.6 },
    { r: 20, tilt: [1.6, -0.5, 0.8], op: 0.9, d: 2.4, g: 1.2 }
  ];
  var ringObjs = [];
  for (var ri = 0; ri < ringDefs.length; ri++) {
    var rd = ringDefs[ri], rl = ring(rd.r, 180, rd.op, rd.d, rd.g);
    rl.rotation.set(rd.tilt[0], rd.tilt[1], rd.tilt[2]);
    rings.add(rl); ringObjs.push(rl);
  }

  // ---- atom detail: electron orbits, electrons, gyroscope, tick rings ----
  function ellipse(rx, ry, seg, opacity) {
    var pts = [];
    for (var i = 0; i <= seg; i++) { var a = i / seg * Math.PI * 2; pts.push(new THREE.Vector3(Math.cos(a) * rx, Math.sin(a) * ry, 0)); }
    return new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts), lines(opacity));
  }
  function tickRing(r, count, opacity) {
    var v = [];
    for (var i = 0; i < count; i++) {
      var a = i / count * Math.PI * 2, len = (i % 10 === 0) ? 1.7 : (i % 5 === 0 ? 1.0 : 0.45);
      var c = Math.cos(a), s = Math.sin(a);
      v.push(c * r, s * r, 0, c * (r + len), s * (r + len), 0);
    }
    var g = new THREE.BufferGeometry(); g.setAttribute('position', new THREE.Float32BufferAttribute(v, 3));
    return new THREE.LineSegments(g, lines(opacity));
  }

  // three electron orbits at classic atom angles, each a bold track + hairline twin
  var orbits = [];
  var eGeo = new THREE.SphereGeometry(0.6, 14, 14), eMat = new THREE.MeshBasicMaterial({ color: INK, fog: true });
  var orbitTilt = [0, Math.PI / 3, -Math.PI / 3];
  for (var oi = 0; oi < orbitTilt.length; oi++) {
    var og = new THREE.Group();
    og.rotation.set(1.15, 0.25, orbitTilt[oi]);
    og.add(ellipse(18.5, 6.4, 180, 1));
    og.add(ellipse(19.3, 7.1, 180, 0.6));
    var el = new THREE.Mesh(eGeo, eMat); og.add(el);
    var halo = ring(1.5, 36, 1, 0.3, 0.22); og.add(halo);
    orbGroup.add(og);
    orbits.push({ e: el, h: halo, rx: 18.5, ry: 6.4, sp: 0.55 + oi * 0.18, ph: oi * 2.1 });
  }

  // gyroscope: three orthogonal hoops hugging the core
  var gyro = new THREE.Group();
  var gyroRot = [[0, 0, 0], [Math.PI / 2, 0, 0], [0, Math.PI / 2, 0]];
  for (var gi = 0; gi < gyroRot.length; gi++) {
    var hoop = ellipse(4.7, 4.7, 72, 1);
    hoop.rotation.set(gyroRot[gi][0], gyroRot[gi][1], gyroRot[gi][2]);
    gyro.add(hoop);
  }
  orbGroup.add(gyro);

  // measurement rings: graduated tick marks + solid base circles
  var ticksOuter = new THREE.Group();
  ticksOuter.add(tickRing(22.5, 180, 1));
  ticksOuter.add(ellipse(22.5, 22.5, 200, 1));
  ticksOuter.rotation.set(1.25, 0.2, 0);
  orbGroup.add(ticksOuter);
  var ticksInner = new THREE.Group();
  ticksInner.add(tickRing(13, 120, 0.95));
  ticksInner.add(ellipse(13, 13, 160, 0.9));
  ticksInner.rotation.set(0.4, 1.1, 0.3);
  orbGroup.add(ticksInner);
  orbGroup.scale.setScalar(0.88);

  // figures ignore the white fog so they stay pure, bold black (never washed to grey)
  function noFog(obj) { obj.traverse(function (o) { if (o.material) o.material.fog = false; }); }
  // ---- sharp-edged drifting solids (crisp edges + faint inner wireframe) ----
  var solids = new THREE.Group(); scene.add(solids);
  var solidDefs = [
    { g: new THREE.OctahedronGeometry(4.2, 0), pos: [-30, 14, -6] },
    { g: new THREE.IcosahedronGeometry(3.4, 0), pos: [-36, -12, -2] },
    { g: new THREE.DodecahedronGeometry(3.2, 0), pos: [37, -15, -12] },
    { g: new THREE.TetrahedronGeometry(4, 0), pos: [42, 13, -4] },
    { g: new THREE.BoxGeometry(4, 4, 4), pos: [-20, 23, 6] },
    { g: new THREE.OctahedronGeometry(2.6, 0), pos: [15, 21, 6] },
    { g: new THREE.IcosahedronGeometry(2.4, 0), pos: [-46, 2, -16] },
    { g: new THREE.TetrahedronGeometry(2.6, 0), pos: [50, -2, -18] }
  ];
  var orbs = [];
  for (var si = 0; si < solidDefs.length; si++) {
    var sd = solidDefs[si];
    var holder = new THREE.Group();
    holder.add(new THREE.LineSegments(new THREE.EdgesGeometry(sd.g), lines(1)));
    var inner = new THREE.Mesh(sd.g, wire(0.8)); inner.scale.setScalar(0.62); holder.add(inner);
    holder.position.set(sd.pos[0], sd.pos[1], sd.pos[2]);
    holder.userData = { sp: 0.15 + Math.random() * 0.2, ph: Math.random() * 6.28, by: sd.pos[1], rx: Math.random() - 0.5, ry: Math.random() - 0.5 };
    solids.add(holder); orbs.push(holder);
  }
  noFog(orbGroup); noFog(solids);

  // ---- wave floor: faint mesh + dense topographic ridgelines riding the same wave ----
  var WAVE = [
    'float w=sin(position.x*0.12+uTime*0.6)*2.2+cos(position.y*0.15+uTime*0.45)*2.2;',
    'float n=snoise(vec3(position.xy*0.045,uTime*0.06))*3.0;',
    'float fine=snoise(vec3(position.xy*0.16,uTime*0.1))*0.7;',
    'transformed.z+=w+n+fine;'
  ].join('\n');
  var waveMats = [];
  function waveify(material, lift) {
    material.onBeforeCompile = function (shader) {
      shader.uniforms.uTime = { value: 0 };
      material.userData.shader = shader;
      shader.vertexShader = 'uniform float uTime;\n' + SNOISE + '\n' + shader.vertexShader;
      shader.vertexShader = shader.vertexShader.replace('#include <begin_vertex>',
        'vec3 transformed=position;\n' + WAVE + '\ntransformed.z+=' + lift.toFixed(2) + ';');
    };
    waveMats.push(material);
    return material;
  }
  var floor = new THREE.Group();
  floor.rotation.x = -Math.PI / 2; floor.position.set(0, -24, -30);
  scene.add(floor);
  // light rig: soft sky/ground fill + a low key light so the terrain shows real relief
  scene.add(new THREE.HemisphereLight(0xffffff, 0xb9b9b4, 0.85));
  var sun = new THREE.DirectionalLight(0xffffff, 0.95);
  sun.position.set(-50, 45, 25);
  scene.add(sun);

  // shaded terrain surface: flat-shaded so every facet catches the light (relief you can read)
  floor.add(new THREE.Mesh(
    new THREE.PlaneGeometry(340, 340, small ? 90 : 170, small ? 90 : 170),
    waveify(new THREE.MeshStandardMaterial({ color: 0x121214, roughness: 0.95, metalness: 0, flatShading: true, fog: true }), -0.25)
  ));
  floor.add(new THREE.Mesh(new THREE.PlaneGeometry(340, 340, small ? 56 : 110, small ? 56 : 110), waveify(wire(0.2), 0)));

  // ridgelines: many horizontal strokes across depth; every 5th one is drawn heavier
  var RL = small ? 42 : 76, RP = small ? 150 : 240, span = 340, half = span / 2;
  var rv = [], rb = [];
  for (var li = 0; li < RL; li++) {
    var yy = -half + li * (span / (RL - 1));
    var dst = (li % 5 === 0) ? rb : rv;
    for (var pi = 0; pi < RP - 1; pi++) {
      var x0 = -half + pi * (span / (RP - 1)), x1 = -half + (pi + 1) * (span / (RP - 1));
      dst.push(x0, yy, 0, x1, yy, 0);
    }
  }
  function segGeo(arr) { var g = new THREE.BufferGeometry(); g.setAttribute('position', new THREE.Float32BufferAttribute(arr, 3)); return g; }
  floor.add(new THREE.LineSegments(segGeo(rv), waveify(lines(0.62), 0.12)));
  floor.add(new THREE.LineSegments(segGeo(rb), waveify(lines(1), 0.2)));

  // sparse depth strokes for a sharp engineered mesh feel
  var dv = [], DC = small ? 18 : 30, DP = small ? 120 : 200;
  for (var di = 0; di < DC; di++) {
    var xx = -half + di * (span / (DC - 1));
    for (var dj = 0; dj < DP - 1; dj++) {
      var y0 = -half + dj * (span / (DP - 1)), y1 = -half + (dj + 1) * (span / (DP - 1));
      dv.push(xx, y0, 0, xx, y1, 0);
    }
  }
  floor.add(new THREE.LineSegments(segGeo(dv), waveify(lines(0.45), 0.1)));

  // ---- distant mountain ridges: layered silhouettes that fade into the haze ----
  var ridges = new THREE.Group(); scene.add(ridges);
  var ridgeDefs = [
    { z: -105, base: -24, amp: 1.0, seed: 1.3, fill: 0x141418, line: 1 },
    { z: -130, base: -24, amp: 1.35, seed: 4.1, fill: 0x16161a, line: 0.85 },
    { z: -158, base: -24, amp: 1.7, seed: 7.7, fill: 0x18181c, line: 0.7 }
  ];
  function ridgeHeight(x, s, amp) {
    return (7 * Math.sin(x * 0.021 + s) + 4.2 * Math.sin(x * 0.053 + s * 2.1) +
            2.1 * Math.sin(x * 0.13 + s * 3.3) + 0.8 * Math.sin(x * 0.37 + s * 5.1) + 9) * amp;
  }
  for (var mi = 0; mi < ridgeDefs.length; mi++) {
    var md = ridgeDefs[mi], cols = small ? 140 : 260, width = 720;
    var mg = new THREE.PlaneGeometry(width, 1, cols, 1), mp = mg.attributes.position, top = [];
    for (var vi = 0; vi < mp.count; vi++) {
      var vx = mp.getX(vi);
      if (mp.getY(vi) > 0) {
        var hy = ridgeHeight(vx, md.seed, md.amp);
        mp.setY(vi, hy); top.push(new THREE.Vector3(vx, hy, 0.05));
      } else {
        mp.setY(vi, 0);
      }
    }
    mp.needsUpdate = true;
    var mtn = new THREE.Group();
    mtn.add(new THREE.Mesh(mg, new THREE.MeshBasicMaterial({ color: md.fill, fog: true })));
    top.sort(function (a, b) { return a.x - b.x; });
    mtn.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(top), lines(md.line)));
    mtn.position.set(0, md.base, md.z);
    ridges.add(mtn);
  }

  // ---- fine dust: a second, smaller, slower particle layer for atmospheric depth ----
  var FN = small ? 600 : 1400;
  var fpos = new Float32Array(FN * 3);
  for (var fi = 0; fi < FN; fi++) {
    fpos[fi * 3] = (Math.random() - 0.5) * 300; fpos[fi * 3 + 1] = -20 + Math.random() * 90;
    fpos[fi * 3 + 2] = -140 + Math.random() * 170;
  }
  var fgeo = new THREE.BufferGeometry(); fgeo.setAttribute('position', new THREE.BufferAttribute(fpos, 3));

  // ---- perspective ceiling grid (adds depth + structure up top) ----
  var grid = new THREE.GridHelper(400, 50, INK, INK);
  grid.material.transparent = true; grid.material.opacity = 0.1; grid.material.fog = true;
  grid.position.set(0, 46, -60);
  scene.add(grid);

  // ---- black particle field ----
  function dotTex() {
    var c = document.createElement('canvas'); c.width = c.height = 32; var x = c.getContext('2d');
    var g = x.createRadialGradient(16, 16, 0, 16, 16, 16);
    g.addColorStop(0, 'rgba(255,255,255,1)'); g.addColorStop(0.45, 'rgba(255,255,255,0.85)'); g.addColorStop(1, 'rgba(255,255,255,0)');
    x.fillStyle = g; x.fillRect(0, 0, 32, 32);
    var t = new THREE.Texture(c); t.needsUpdate = true; return t;
  }
  var N = small ? 700 : 1500, SX = 320, SY = 185, ZN = 32, ZF = -200;
  var ppos = new Float32Array(N * 3);
  for (var i = 0; i < N; i++) {
    ppos[i * 3] = (Math.random() - 0.5) * SX; ppos[i * 3 + 1] = (Math.random() - 0.5) * SY;
    ppos[i * 3 + 2] = ZF + Math.random() * (ZN - ZF);
  }
  var pgeo = new THREE.BufferGeometry(); pgeo.setAttribute('position', new THREE.BufferAttribute(ppos, 3));
  var dots = new THREE.Points(pgeo, new THREE.PointsMaterial({
    size: small ? 1.3 : 1.05, map: dotTex(), color: INK, transparent: true,
    opacity: 0.75, depthWrite: false, sizeAttenuation: true, fog: true
  }));
  scene.add(dots);
  var fineDust = new THREE.Points(fgeo, new THREE.PointsMaterial({
    size: small ? 0.6 : 0.45, map: dotTex(), color: INK, transparent: true,
    opacity: 0.45, depthWrite: false, sizeAttenuation: true, fog: true
  }));
  scene.add(fineDust);

  // ==== premium upper-field detail: horizon instrument, back grid, monolith, schematic ====
  // (1) a large survey/celestial ring rising from behind the ridges — the front-view focal point
  var horizon = new THREE.Group();
  horizon.position.set(1, 5, -108);
  horizon.add(ellipse(20, 20, 220, 0.42));              // main crisp circle
  horizon.add(ring(23, 200, 0.22, 2.4, 1.7));            // outer dashed orbit
  horizon.add(ring(16, 160, 0.26, 0.6, 0.5));            // inner dashed orbit
  var horizonTick = tickRing(20, 168, 0.34); horizon.add(horizonTick); // graduated ticks
  horizon.add(new THREE.LineSegments(segGeo([-34, 0, 0, 34, 0, 0]), lines(0.16))); // datum line
  horizon.add(new THREE.LineSegments(segGeo([-1.6, 0, 0, 1.6, 0, 0, 0, -1.6, 0, 0, 1.6, 0]), lines(0.4))); // centre cross
  scene.add(horizon); noFog(horizon);

  // (2) faint vertical back-wall grid — structure + depth in the sky, melts into the haze
  var backGrid = new THREE.GridHelper(520, 42, INK, INK);
  backGrid.rotation.x = Math.PI / 2;
  backGrid.material.transparent = true; backGrid.material.opacity = 0.055; backGrid.material.fog = true;
  backGrid.position.set(0, 22, -172);
  scene.add(backGrid);

  // (3) big faint wireframe monolith upper-left — a counterweight to the orb on the right
  var monolith = new THREE.Group();
  monolith.position.set(-33, 21, -38);
  var bigGeo = new THREE.IcosahedronGeometry(8.5, 1);
  monolith.add(new THREE.LineSegments(new THREE.EdgesGeometry(bigGeo), lines(0.32)));
  monolith.add(new THREE.Mesh(bigGeo, wire(0.12)));
  var monoHalo = ring(12.5, 140, 0.24, 1.3, 1.0); monoHalo.rotation.set(1.2, 0.3, 0); monolith.add(monoHalo);
  var monoTicks = tickRing(12.5, 96, 0.18); monoTicks.rotation.copy(monoHalo.rotation); monolith.add(monoTicks);
  scene.add(monolith); noFog(monolith);

  // (4) thin schematic constellation — a few nodes across the upper field, linked where close
  var constel = new THREE.Group(); scene.add(constel);
  var cNodes = [
    [-20, 30, -30], [-6, 39, -46], [11, 33, -34], [23, 41, -52],
    [-28, 13, -22], [16, 27, -26], [-13, 22, -34], [31, 19, -44]
  ];
  var cseg = [];
  for (var ci = 0; ci < cNodes.length; ci++) {
    for (var cj = ci + 1; cj < cNodes.length; cj++) {
      var ddx = cNodes[ci][0] - cNodes[cj][0], ddy = cNodes[ci][1] - cNodes[cj][1], ddz = cNodes[ci][2] - cNodes[cj][2];
      if (Math.sqrt(ddx * ddx + ddy * ddy + ddz * ddz) < 25) cseg.push(cNodes[ci][0], cNodes[ci][1], cNodes[ci][2], cNodes[cj][0], cNodes[cj][1], cNodes[cj][2]);
    }
  }
  constel.add(new THREE.LineSegments(segGeo(cseg), lines(0.15)));
  var cnpos = new Float32Array(cNodes.length * 3);
  for (var ni = 0; ni < cNodes.length; ni++) { cnpos[ni * 3] = cNodes[ni][0]; cnpos[ni * 3 + 1] = cNodes[ni][1]; cnpos[ni * 3 + 2] = cNodes[ni][2]; }
  var cngeo = new THREE.BufferGeometry(); cngeo.setAttribute('position', new THREE.BufferAttribute(cnpos, 3));
  constel.add(new THREE.Points(cngeo, new THREE.PointsMaterial({ size: 1.2, map: dotTex(), color: INK, transparent: true, opacity: 0.5, depthWrite: false, fog: true })));
  noFog(constel);

  // ---- sizing ----
  function sizeRenderer() {
    var w = window.innerWidth, h = window.innerHeight;
    renderer.setSize(w, h, false);
    camera.aspect = w / h; camera.updateProjectionMatrix();
    // keep the whole atom (orbits + tick rings) inside narrower viewports; shifted right
    var a = w / h;
    orbGroup.scale.setScalar(a < 0.9 ? 0.6 : a < 1.3 ? 0.72 : 0.88);
    orbGroup.position.x = a < 0.9 ? 14 : a < 1.3 ? 22 : 30;
  }
  window.addEventListener('resize', sizeRenderer);
  sizeRenderer();

  // ---- interaction (smooth lerped parallax) ----
  var tmx = 0, tmy = 0, mx = 0, my = 0;
  window.addEventListener('pointermove', function (e) {
    tmx = e.clientX / window.innerWidth - 0.5; tmy = e.clientY / window.innerHeight - 0.5;
  }, { passive: true });

  var running = true, startT = performance.now();

  function frame(t) {
    var sc = (typeof window.__neonScroll === 'number') ? window.__neonScroll : (window.pageYOffset || 0);
    mx += (tmx - mx) * 0.04; my += (tmy - my) * 0.04;

    camera.position.x = mx * 16;
    camera.position.y = 2 - my * 10 + Math.min(sc * 0.010, 14);
    camera.position.z = 58 - Math.min(sc * 0.018, 24);
    camera.lookAt(0, 1, -22);

    tick(orbOuterMat, t); tick(orbInnerMat, t);
    for (var wm = 0; wm < waveMats.length; wm++) tick(waveMats[wm], t);
    for (var q = 0; q < orbits.length; q++) {
      var ob = orbits[q], ang = t * ob.sp + ob.ph;
      ob.e.position.set(Math.cos(ang) * ob.rx, Math.sin(ang) * ob.ry, 0);
      ob.h.position.copy(ob.e.position);
    }
    gyro.rotation.y = t * 0.3; gyro.rotation.x = t * 0.17;
    ticksOuter.rotation.z = t * 0.03; ticksInner.rotation.z = -t * 0.05;
    orbGroup.rotation.y = t * 0.06 + mx * 0.3;
    orbGroup.rotation.x = Math.sin(t * 0.12) * 0.1 + my * 0.15;
    orbInner.rotation.y = -t * 0.09; orbInner.rotation.z = t * 0.05;
    core.rotation.y = t * 0.4; coreEdge.rotation.y = -t * 0.25; coreEdge.rotation.x = t * 0.15;
    for (var r = 0; r < ringObjs.length; r++) ringObjs[r].rotation.z = t * (0.05 + r * 0.03) * (r % 2 ? -1 : 1);
    orbGroup.position.y = 8 + Math.sin(t * 0.4) * 1.2;

    for (var j = 0; j < orbs.length; j++) {
      var o = orbs[j], u = o.userData;
      o.rotation.x += 0.004 * u.rx + 0.0016; o.rotation.y += 0.004 * u.ry + 0.002;
      o.position.y = u.by + Math.sin(t * u.sp + u.ph) * 2.4;
    }

    if (running) {
      var p = pgeo.attributes.position.array;
      for (var k = 0; k < N; k++) {
        var zi = k * 3 + 2; p[zi] += 0.06;
        if (p[zi] > ZN) { p[zi] = ZF; p[k * 3] = (Math.random() - 0.5) * SX; p[k * 3 + 1] = (Math.random() - 0.5) * SY; }
      }
      pgeo.attributes.position.needsUpdate = true;
    }
    dots.rotation.z = t * 0.006;
    fineDust.position.x = Math.sin(t * 0.05) * 6;
    fineDust.position.y = Math.sin(t * 0.07 + 1.3) * 1.5;

    horizonTick.rotation.z = t * 0.02;
    monolith.rotation.y = t * 0.07; monolith.rotation.x = Math.sin(t * 0.1) * 0.08;
    monoHalo.rotation.z = -t * 0.06;
    constel.rotation.y = Math.sin(t * 0.03) * 0.05 + mx * 0.08;

    renderer.render(scene, camera);
  }

  function loop() { if (!running) return; requestAnimationFrame(loop); frame((performance.now() - startT) / 1000); }

  frame(0);
  requestAnimationFrame(function () { canvas.classList.add('on'); });

  if (reduce) { running = false; frame(0.6); }
  else {
    document.addEventListener('visibilitychange', function () {
      running = !document.hidden; if (running) { startT = performance.now() - 600; loop(); }
    });
    loop();
  }
})();
