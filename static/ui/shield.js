/*
 * The sign-in scene: a steel shield stands on a scanner platform, a scan line passes
 * over it and prints the lock, and glass packages circle around it.
 *
 * Raw WebGL 2, no library and no video. Everything is drawn from code.
 * The page works without it: a still picture of the same scene takes its place when
 * WebGL 2 is missing or lost. The loop stops off screen, in a hidden tab, and when
 * the person asks for reduced motion (one finished frame is drawn instead).
 */
(function () {
  "use strict";
  const quiet = window.matchMedia("(prefers-reduced-motion: reduce)");
  const TAU = Math.PI * 2;
  const TOP = -1.34; // height of the platform
  const GROUND = -1.62;
  const REST = 9.4; // the moment shown when nothing may move

  /* ---------- small math kit, column major ---------- */
  function multiply(a, b) {
    const out = new Float32Array(16);
    for (let c = 0; c < 4; c += 1) for (let r = 0; r < 4; r += 1) out[c * 4 + r] = a[r] * b[c * 4] + a[4 + r] * b[c * 4 + 1] + a[8 + r] * b[c * 4 + 2] + a[12 + r] * b[c * 4 + 3];
    return out;
  }
  function perspective(fov, aspect, near, far) {
    const f = 1 / Math.tan(fov / 2);
    const d = 1 / (near - far);
    return [f / aspect, 0, 0, 0, 0, f, 0, 0, 0, 0, (far + near) * d, -1, 0, 0, 2 * far * near * d, 0];
  }
  function unit(v) { const l = Math.hypot(v[0], v[1], v[2]) || 1; return [v[0] / l, v[1] / l, v[2] / l]; }
  function cross(a, b) { return [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]; }
  function dot(a, b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
  function lookAt(eye, to) {
    const z = unit([eye[0] - to[0], eye[1] - to[1], eye[2] - to[2]]);
    const x = unit(cross([0, 1, 0], z));
    const y = cross(z, x);
    return [x[0], y[0], z[0], 0, x[1], y[1], z[1], 0, x[2], y[2], z[2], 0, -dot(x, eye), -dot(y, eye), -dot(z, eye), 1];
  }
  function place(x, y, z, scale, rx, ry, rz) {
    const s = scale === undefined ? 1 : scale;
    const cx = Math.cos(rx || 0), sx = Math.sin(rx || 0), cy = Math.cos(ry || 0), sy = Math.sin(ry || 0), cz = Math.cos(rz || 0), sz = Math.sin(rz || 0);
    return new Float32Array([
      (cy * cz + sy * sx * sz) * s, cx * sz * s, (-sy * cz + cy * sx * sz) * s, 0,
      (-cy * sz + sy * sx * cz) * s, cx * cz * s, (sy * sz + cy * sx * cz) * s, 0,
      sy * cx * s, -sx * s, cy * cx * s, 0, x, y, z, 1]);
  }
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const ease = (a, b, v) => { const t = clamp((v - a) / (b - a), 0, 1); return t * t * (3 - 2 * t); };
  function random(seed) { let s = seed; return () => { s = (s * 16807) % 2147483647; return s / 2147483647; }; }

  /* ---------- geometry: position, normal, two free numbers ---------- */
  function mesh() {
    const out = [];
    return {
      out,
      quad(a, b, c, d) { [a, b, c, a, c, d].forEach((v) => out.push(v[0], v[1], v[2], v[3], v[4], v[5], v[6] || 0, v[7] || 0)); },
      data() { return new Float32Array(out); }
    };
  }

  function roundBox(hx, hy, hz, r) {
    const m = mesh();
    const half = [hx, hy, hz];
    const steps = (h) => [-h, -h + r * 0.12, -h + r * 0.45, -h + r, h - r, h - r * 0.45, h - r * 0.12, h];
    const vertex = (p) => {
      const inner = p.map((v, i) => clamp(v, -half[i] + r, half[i] - r));
      const n = unit([p[0] - inner[0], p[1] - inner[1], p[2] - inner[2]]);
      return [inner[0] + n[0] * r, inner[1] + n[1] * r, inner[2] + n[2] * r, n[0], n[1], n[2], -1, 0];
    };
    for (let axis = 0; axis < 3; axis += 1) {
      const u = (axis + 1) % 3, w = (axis + 2) % 3;
      const us = steps(half[u]), ws = steps(half[w]);
      [-1, 1].forEach((side) => {
        for (let i = 0; i < 7; i += 1) for (let j = 0; j < 7; j += 1) {
          const at = (a, b) => { const p = [0, 0, 0]; p[axis] = side * half[axis]; p[u] = us[a]; p[w] = ws[b]; return vertex(p); };
          if (side > 0) m.quad(at(i, j), at(i + 1, j), at(i + 1, j + 1), at(i, j + 1));
          else m.quad(at(i, j), at(i, j + 1), at(i + 1, j + 1), at(i + 1, j));
        }
      });
    }
    return m.data();
  }

  function outline() {
    const right = [];
    const bend = (a, b, c, n) => { for (let i = 0; i < n; i += 1) { const t = i / n, k = 1 - t; right.push([k * k * a[0] + 2 * k * t * b[0] + t * t * c[0], k * k * a[1] + 2 * k * t * b[1] + t * t * c[1]]); } };
    bend([0, 1.27], [0.4, 1.02], [0.93, 1.0], 7);
    bend([0.93, 1.0], [0.97, 0.98], [0.955, 0.9], 2);
    bend([0.955, 0.9], [0.9, 0.45], [0.9, 0.1], 4);
    bend([0.9, 0.1], [0.8, -0.78], [0, -1.3], 11);
    const left = right.slice(1).map((p) => [-p[0], p[1]]);
    return right.concat([[0, -1.3]], left.reverse());
  }

  function shieldMesh(line) {
    const m = mesh();
    const n = line.length;
    const steps = [0, 0.22, 0.42, 0.6, 0.76, 0.9, 1];
    const front = (i, rho) => {
      const p = line[i % n], x = p[0] * rho, y = p[1] * rho;
      const k = unit([x * 0.34, y * 0.2, 1]);
      return [x, y, 0.14 + 0.17 * (1 - rho * rho), k[0], k[1], k[2], x / 2.8 + 0.5, y / 2.8 + 0.5];
    };
    const sides = line.map((p, i) => { const a = line[(i + n - 1) % n], b = line[(i + 1) % n]; return unit([-(b[1] - a[1]), b[0] - a[0], 0]); });
    const wall = (i, scale, z, normal) => { const p = line[i % n], k = normal || sides[i % n]; return [p[0] * scale, p[1] * scale, z, k[0], k[1], k[2], -1, 0]; };
    for (let i = 0; i < n; i += 1) {
      for (let s = 0; s < steps.length - 1; s += 1) m.quad(front(i, steps[s]), front(i, steps[s + 1]), front(i + 1, steps[s + 1]), front(i + 1, steps[s]));
      // Two steel plates with a gap between them, so the edge reads as layers.
      [[1, 0.14, 0.05], [0.955, 0.05, -0.02], [1.015, -0.02, -0.15]].forEach((w) => m.quad(wall(i, w[0], w[1]), wall(i, w[0], w[2]), wall(i + 1, w[0], w[2]), wall(i + 1, w[0], w[1])));
      m.quad(wall(i, 0.95, -0.02, [0, 0, 1]), wall(i, 1.015, -0.02, [0, 0, 1]), wall(i + 1, 1.015, -0.02, [0, 0, 1]), wall(i + 1, 0.95, -0.02, [0, 0, 1]));
      m.quad(wall(i, 0, -0.15, [0, 0, -1]), wall(i, 1.015, -0.15, [0, 0, -1]), wall(i + 1, 1.015, -0.15, [0, 0, -1]), wall(i + 1, 0, -0.15, [0, 0, -1]));
    }
    return m.data();
  }

  function tube(points, radius, sides, closed) {
    // Points are 3D. The second free number runs from 0 to 1 along the tube.
    const m = mesh();
    const count = points.length;
    const frames = points.map((p, i) => {
      const a = points[closed ? (i + count - 1) % count : Math.max(0, i - 1)], b = points[closed ? (i + 1) % count : Math.min(count - 1, i + 1)];
      const t = unit([b[0] - a[0], b[1] - a[1], b[2] - a[2]]);
      const u = unit(cross(t, Math.abs(t[2]) > 0.9 ? [0, 1, 0] : [0, 0, 1]));
      return {u, w: cross(t, u)};
    });
    const at = (i, j) => {
      const k = i % count, b = (j / sides) * TAU, f = frames[k];
      const n = [0, 1, 2].map((q) => f.u[q] * Math.cos(b) + f.w[q] * Math.sin(b));
      return [points[k][0] + n[0] * radius, points[k][1] + n[1] * radius, points[k][2] + n[2] * radius, n[0], n[1], n[2], -1, i / count];
    };
    const last = closed ? count : count - 1;
    for (let i = 0; i < last; i += 1) for (let j = 0; j < sides; j += 1) m.quad(at(i, j), at(i + 1, j), at(i + 1, j + 1), at(i, j + 1));
    return m.data();
  }

  function circle(radius, count) { return Array.from({length: count}, (_, i) => [Math.cos((i / count) * TAU) * radius, 0, Math.sin((i / count) * TAU) * radius]); }

  function shackle() {
    const points = [[-0.185, 0.2, 0], [-0.185, 0.3, 0]];
    for (let i = 0; i <= 18; i += 1) { const a = Math.PI - (i / 18) * Math.PI; points.push([Math.cos(a) * 0.185, 0.36 + Math.sin(a) * 0.2, 0]); }
    points.push([0.185, 0.3, 0], [0.185, 0.2, 0]);
    return tube(points, 0.052, 12, false);
  }

  function rays() {
    const m = mesh();
    const at = (i, h) => { const a = (i / 48) * TAU, r = 0.62 + h * 0.75; return [Math.cos(a) * r, TOP + 0.02 + h * 2.9, Math.sin(a) * r, Math.cos(a), 0, Math.sin(a), i / 48, h]; };
    for (let i = 0; i < 48; i += 1) for (let j = 0; j < 6; j += 1) m.quad(at(i, j / 6), at(i + 1, j / 6), at(i + 1, (j + 1) / 6), at(i, (j + 1) / 6));
    return m.data();
  }

  function flat(size, y) {
    const m = mesh();
    const at = (x, z) => [x * size, y, z * size, 0, 1, 0, x, z];
    m.quad(at(-1, 1), at(1, 1), at(1, -1), at(-1, -1));
    return m.data();
  }

  // Board traces around the platform. The same lines are printed on the floor and carry the light pulses.
  function traces() {
    const next = random(4711);
    const out = [];
    for (let k = 0; k < 92; k += 1) {
      const side = k % 4;
      const along = (next() - 0.5) * 3.6;
      let p = [along, 1.5 + next() * 0.6];
      const path = [p];
      const parts = 2 + Math.floor(next() * 3);
      for (let i = 0; i < parts; i += 1) {
        const run = 0.35 + next() * 1.1;
        const lean = i % 2 ? (along > 0 ? 1 : -1) * run * 0.7 : 0;
        p = [p[0] + lean, p[1] + run];
        path.push(p);
      }
      // The board is turned by 45 degrees, like the platform on it.
      const turn = side * (Math.PI / 2) + Math.PI / 4;
      out.push(path.map((q) => [q[0] * Math.cos(turn) - q[1] * Math.sin(turn), q[0] * Math.sin(turn) + q[1] * Math.cos(turn)]));
    }
    return out;
  }

  function board(paths) {
    const size = 1024, reach = 7;
    const canvas = document.createElement("canvas");
    canvas.width = size;
    canvas.height = size;
    const pen = canvas.getContext("2d");
    const at = (v) => (v / reach * 0.5 + 0.5) * size;
    pen.fillStyle = "#000";
    pen.fillRect(0, 0, size, size);
    pen.lineJoin = "round";
    paths.forEach((path, i) => {
      pen.strokeStyle = pen.fillStyle = i % 5 ? "rgba(255,255,255,.4)" : "rgba(255,255,255,.75)";
      pen.lineWidth = i % 5 ? 2 : 3;
      pen.beginPath();
      path.forEach((p, k) => (k ? pen.lineTo(at(p[0]), at(p[1])) : pen.moveTo(at(p[0]), at(p[1]))));
      pen.stroke();
      const end = path[path.length - 1];
      pen.beginPath();
      pen.arc(at(end[0]), at(end[1]), 4.5, 0, TAU);
      pen.fill();
    });
    return canvas;
  }

  /* ---------- shaders ---------- */
  const HEAD = "precision highp float;varying vec3 P;varying vec3 N;varying vec3 O;varying vec2 T;uniform vec3 eye;uniform float time;uniform float day;const vec3 CY=vec3(.16,.88,.93);const vec3 GR=vec3(.20,.92,.50);float hash(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}vec4 shine(vec3 c){float i=max(c.r,max(c.g,c.b));float a=clamp(i*1.15,0.,1.);return mix(vec4(c,0.),vec4(c/max(i,.001)*vec3(.2,.68,.70)*a,a),day);}";
  const VERTEX = "attribute vec3 p;attribute vec3 n;attribute vec2 t;uniform mat4 m;uniform mat4 v;varying vec3 P;varying vec3 N;varying vec3 O;varying vec2 T;void main(){vec4 w=m*vec4(p,1.);P=w.xyz;N=mat3(m)*n;O=p;T=t;gl_Position=v*w;}";
  const SCREEN = "attribute vec3 p;varying vec2 q;void main(){q=p.xy*.5+.5;gl_Position=vec4(p.xy,0.,1.);}";
  // Studio light as a function: a tall soft box on the left, a thin one on the right, teal from the platform.
  const ENV = "vec3 env(vec3 r){float up=smoothstep(-.35,1.,r.y);float l=smoothstep(.34,.02,abs(r.x+.5-.25*r.y))*smoothstep(-.35,.35,r.y);float k=smoothstep(.16,.0,abs(r.x-.72))*smoothstep(-.6,.2,r.y);vec3 c=vec3(.62,.7,.76)*(.05+.2*up)+vec3(.93,.98,1.)*(l*1.15+k*.8);c+=vec3(.80,.87,.92)*day*(.42+.38*up);return c+vec3(.03,.62,.62)*smoothstep(.15,-.9,r.y)*mix(.55,.3,day);}";
  const METAL = HEAD + ENV + "uniform sampler2D map;uniform float scan;uniform float lock;uniform float glow;uniform vec3 base;uniform mat4 m;void main(){vec3 n=normalize(N);float wear=.5,cave=1.;if(T.x>=0.){vec4 k=texture2D(map,T);vec2 d=(k.xy-.5)*2.;n=normalize(n+mat3(m)*vec3(d,0.)*1.25);wear=k.z;cave=k.w;}vec3 e=normalize(eye-P);vec3 r=reflect(-e,n);float f=.3+.7*pow(1.-max(dot(n,e),0.),4.);vec3 c=base*(.35+.65*max(dot(n,normalize(vec3(-.45,.8,.6))),0.))*(.75+.5*wear);c+=env(r)*f*(.5+.8*wear)*.95;c+=vec3(.5,.58,.62)*pow(max(dot(n,normalize(vec3(-.3,.75,.75))),0.),10.)*(.10+.22*wear);c*=mix(mix(.22,.56,day),1.,cave);c=mix(c,c*vec3(.93,.99,1.03),day);vec3 ring=vec3(0.," + (TOP + 0.05).toFixed(2) + ",0.)-P;float q=length(ring.xz)-.8;float near=1./(1.+3.5*(ring.y*ring.y+max(q,0.)*max(q,0.)));c+=mix(CY,GR,.35)*near*glow*(.06+.5*max(dot(n,normalize(ring+vec3(0.,-.001,0.))),0.))*mix(.5,.28,day);if(T.x>=0.){vec3 l=vec3(0.,-.06,.62)-O;float d2=dot(l,l);c+=CY*lock*(.05+.95*max(dot(normalize(vec3((texture2D(map,T).xy-.5)*2.,1.)),normalize(l)),0.))*mix(.10,.045,day)/(.1+d2)*cave;}float s=O.y-scan;if(T.y>-5.){float b=exp(-s*s*2600.)*1.6+exp(-s*s*90.)*.28+smoothstep(.55,0.,s)*step(0.,s)*.07;b*=step(-1.5,scan);c=mix(c+CY*b,mix(c,vec3(.0,.66,.72),clamp(b*.95,0.,1.)),day);}gl_FragColor=vec4(c,1.);}";
  const FLOOR = HEAD + "uniform sampler2D map;uniform vec3 ground;uniform float glow;void main(){float r=length(P.xz);float t=texture2D(map,T*.5+.5).r;vec3 c=ground*.9+vec3(.012,.018,.022);float near=exp(-r*.62);c+=vec3(.02,.4,.4)*near*glow*.62;c+=vec3(.1,.5,.5)*t*(.16+1.25*near*glow);vec2 g=abs(fract((mat2(.7071,-.7071,.7071,.7071)*P.xz)*.5)-.5);c*=1.-.25*smoothstep(.49,.5,max(g.x,g.y));float shade=smoothstep(1.3,2.2,abs(P.x)+abs(P.z));c*=.45+.55*shade;vec3 w=ground*mix(.80,1.,smoothstep(1.2,2.6,abs(P.x)+abs(P.z)));w=mix(w,vec3(.55,.88,.90),near*.42);w=mix(w,vec3(.30,.60,.67),t*(.30+.75*near));w*=1.-.05*smoothstep(.49,.5,max(g.x,g.y));c=mix(c,w,day);gl_FragColor=vec4(mix(c,ground,smoothstep(2.6,6.2,r)),1.);}";
  const RINGS = HEAD + "uniform float on;float band(float r,float a,float b){return smoothstep(a-.006,a+.004,r)*smoothstep(b+.006,b-.004,r);}float arc(float a,float from,float len){float d=fract((a-from)/6.2832);return smoothstep(0.,.004,d)*smoothstep(len+.004,len,d);}void main(){float r=length(P.xz);float a=atan(P.z,P.x);float t=time;vec3 c=vec3(0.);float open=on;c+=CY*band(r,.60,.625)*1.15*open;c+=CY*band(r,.0,.60)*.10*smoothstep(.1,.6,r)*open;float mixer=smoothstep(.2,.8,.5+.5*sin(a+t*.35));vec3 hue=mix(CY,GR,mixer);c+=hue*band(r,.73,.85)*(arc(a,t*.42,.27)+arc(a,t*.42+2.5,.20)+arc(a,t*.42+4.4,.12))*.85*open;c+=hue*band(r,.73,.85)*.10*open;c+=CY*band(r,.91,.955)*(arc(a,-t*.6+.6,.34)+arc(a,-t*.6+3.6,.22))*.8*open;c+=hue*band(r,1.04,1.055)*.30*open;c+=mix(GR,CY,fract(a/6.2832))*band(r,1.38,1.402)*(arc(a,t*.3,.36)+arc(a,t*.3+3.4,.24))*1.1*open;c+=CY*band(r,1.385,1.395)*.12*open;float halo=exp(-pow((r-.8)*3.2,2.))*.18+exp(-pow((r-1.39)*9.,2.))*.06;c+=mix(CY,GR,.3)*halo*open;gl_FragColor=shine(c);}";
  const RAYS = HEAD + "uniform float on;void main(){float a=T.x*6.2832;float s=.45+.3*sin(a*9.+time*.5)+.25*sin(a*23.-time*.9);s=max(s,0.);vec3 e=normalize(eye-P);float side=pow(abs(dot(normalize(N),e)),1.4);float fall=pow(1.-T.y,2.2);gl_FragColor=shine(mix(CY,vec3(.1,.62,.8),T.y)*s*side*fall*on*.36);}";
  const LOCK = HEAD + "uniform float shown;void main(){vec2 cell=floor(O.xy*26.);float edge=(O.y+.28)/.92;float bits=hash(cell+3.);if(edge>shown*1.25-bits*.2)discard;vec3 n=normalize(N);vec3 e=normalize(eye-P);float f=pow(1.-abs(dot(n,e)),1.6);vec2 g=abs(fract(O.xy*13.)-.5);float wire=smoothstep(.44,.5,max(g.x,g.y))*step(.45,hash(floor(O.xy*13.)));float chip=step(.8,hash(floor(O.xy*13.)+floor(time*.8)))*.16;float front=smoothstep(.2,.8,abs(O.z)*10.)*step(abs(O.y),.26);vec2 k=O.xy-vec2(0.,.02);float hole=min(length(k-vec2(0.,.045))-.052,max(abs(k.x)-.022-max(-k.y,0.)*.16,max(k.y-.04,-k.y-.1)));float inside=smoothstep(.004,-.004,hole)*front;float rim=exp(-pow(hole*60.,2.))*front;vec3 c=CY*(.66+.6*f)+vec3(.45,1.,1.)*(wire*.10+chip*.6+.06)+vec3(.7,1.,1.)*(rim*.45+f*f*.35);vec3 w=mix(vec3(.0,.60,.68),vec3(.08,.80,.84),clamp((O.y+.26)/.8,0.,1.))*(.92+.22*max(n.y,0.)+.10*n.x)+vec3(.35,.5,.5)*(f*f*.5+wire*.12+chip*.4+rim*.35);c=mix(c,w,day);c=mix(c,vec3(.01,.13,.16),inside);float front2=exp(-pow((edge-shown*1.15)*16.,2.))*step(shown,.99);c+=vec3(.7,1.,1.)*front2;float a=mix(mix(.86,.97,max(inside,f)),.97,day);gl_FragColor=vec4(c*a,a);}";
  const GLASS = HEAD + ENV + "uniform float back;uniform float core;uniform float fade;void main(){vec3 n=normalize(N)*back;vec3 e=normalize(eye-P);float d=max(dot(n,e),0.);if(core>.5){float w=.5+.5*d;vec3 k=mix(CY*(.35+.75*w),vec3(.02,.62,.69)*(.8+.4*w),day);float o=mix(.8,.92,day);gl_FragColor=vec4(k*mix(1.,o,day)*fade,o*fade);return;}float f=pow(1.-d,2.4);vec3 a=abs(O);float hi=max(a.x,max(a.y,a.z));float lo=min(a.x,min(a.y,a.z));float mid=a.x+a.y+a.z-hi-lo;float rim=smoothstep(.72,.98,mid);vec3 r=reflect(-e,n);vec3 c=env(r)*(.22+.8*f)+vec3(.72,.95,1.)*rim*.30+CY*(.035+.16*f);float k=.10+.35*f+.22*rim;vec3 w=mix(vec3(.82,.93,.96),vec3(.20,.52,.60),clamp(rim*.75+f*.45,0.,1.))+vec3(.9)*pow(max(r.y,0.),9.)*.35;float j=.20+.35*f+.42*rim;gl_FragColor=vec4(mix(c,w*j,day)*fade,mix(k,j,day)*fade);}";
  const RAIL = HEAD + "uniform float on;void main(){float a=T.y;if(a>on)discard;vec3 n=normalize(N);vec3 e=normalize(eye-P);float f=pow(1.-abs(dot(n,e)),1.5);float d=fract(a*128.);float dash=smoothstep(.1,.2,d)*smoothstep(.72,.6,d);float run=pow(.5+.5*sin(a*18.85-time*1.3),5.)+.5*pow(.5+.5*sin(a*12.566+time*.8),9.);vec3 c=vec3(.42,.62,.66)*(.12+.5*f)+vec3(.6,1.,1.)*dash*run*.95;float k=.2+.3*f;vec3 w=mix(vec3(.52,.64,.70),vec3(.0,.58,.65),clamp(dash*run*1.4,0.,1.));float j=.42+.3*f+.5*dash*run;gl_FragColor=mix(vec4(c,k),vec4(w*min(j,1.),min(j,1.)),day);}";
  const SPARK_V = "attribute vec3 p;attribute vec3 n;uniform mat4 v;uniform float unit;varying float b;void main(){b=n.y;gl_Position=v*vec4(p,1.);gl_PointSize=max(n.x*unit/gl_Position.w,1.);}";
  const SPARK = "precision mediump float;varying float b;uniform float day;void main(){float d=length(gl_PointCoord-.5)*2.;float c=smoothstep(.42,.2,d);float h=pow(max(1.-d,0.),2.5);float a=clamp((c*.95+h*.35)*b,0.,1.);gl_FragColor=mix(vec4((vec3(.75,1.,1.)*c+vec3(.16,.88,.93)*h*.7)*b,0.),vec4(vec3(.0,.56,.64)*a,a),day);}";
  // Printed once into a texture: plates, grooves and rivets of the shield as a normal map.
  const bake = (n) => "precision highp float;varying vec2 q;uniform vec2 line[" + n + "];float hash(float x){return fract(sin(x*91.17)*43758.5453);}float sd(vec2 p){float d=dot(p-line[0],p-line[0]);float s=1.;vec2 j=line[" + (n - 1) + "];for(int i=0;i<" + n + ";i++){vec2 a=line[i];vec2 e=j-a;vec2 w=p-a;vec2 b=w-e*clamp(dot(w,e)/dot(e,e),0.,1.);d=min(d,dot(b,b));bool x=p.y>=a.y;bool y=p.y<j.y;bool z=e.x*w.y>e.y*w.x;if((x&&y&&z)||(!x&&!y&&!z))s=-s;j=a;}return s*sqrt(d);}float bump(float d,float r){return smoothstep(r,r*.45,d);}float H(vec2 p){float d=-sd(p);vec2 c=p-vec2(0.,.06);float r=length(c);float a=atan(c.x,c.y)/6.28318;float s=a*10.;float g=(.5-abs(fract(s)-.5))*.628318*r;float rib=step(.5,fract(floor(s+.5)*.5))*smoothstep(.10,.085,g);float h=smoothstep(0.,.028,d)*(1.-smoothstep(.118,.136,d));float zone=smoothstep(.15,.172,d)*smoothstep(.475,.5,r);h+=zone*smoothstep(.008,.024,mix(g,abs(g-.092),step(.5,rib)+0.))*(.62+.5*rib);h+=smoothstep(.385,.40,r)*(1.-smoothstep(.448,.465,r))*.95*step(.15,d);float b=fract(a*22.)-.5;h+=bump(length(vec2(b/22.*6.28318*r,d-.066)),.02)*.55;h+=zone*bump(length(vec2(g-.135,d-.205)),.017)*.5;h+=bump(length(vec2(g-.14,r-.545)),.015)*.45*zone;return h;}void main(){vec2 p=(q-.5)*2.8;float e=.0045;float h=H(p);vec2 g=vec2(H(p+vec2(e,0.))-H(p-vec2(e,0.)),H(p+vec2(0.,e))-H(p-vec2(0.,e)))/(2.*e)*.022;vec3 n=normalize(vec3(-g,1.));vec2 c=p-vec2(0.,.06);float a=atan(c.x,c.y);float w=hash(floor(a*260.))*.5+hash(floor(a*71.)+9.)*.3+hash(floor(p.y*9.)+floor(a*1.6)*7.)*.2;float cave=smoothstep(0.,.5,h);gl_FragColor=vec4(n.xy*.5+.5,w,cave);}";
  const BRIGHT = "precision mediump float;varying vec2 q;uniform sampler2D a;uniform vec2 px;void main(){vec3 c=vec3(0.);for(int i=0;i<4;i++){vec2 o=vec2(i<2?-1.:1.,(i==0||i==2)?-1.:1.);vec3 s=texture2D(a,q+o*px).rgb;float l=max(s.g,s.b);c+=s*smoothstep(.42,.95,l);}gl_FragColor=vec4(c*.25,1.);}";
  const BLUR = "precision mediump float;varying vec2 q;uniform sampler2D a;uniform vec2 px;void main(){vec3 c=texture2D(a,q).rgb*.227;c+=(texture2D(a,q+px*1.385).rgb+texture2D(a,q-px*1.385).rgb)*.3162;c+=(texture2D(a,q+px*3.231).rgb+texture2D(a,q-px*3.231).rgb)*.0703;gl_FragColor=vec4(c,1.);}";
  const FINISH = "precision highp float;varying vec2 q;uniform sampler2D a;uniform sampler2D b;uniform sampler2D c;uniform float day;void main(){vec3 s=texture2D(a,q).rgb;vec3 l=s+texture2D(b,q).rgb*.55+texture2D(c,q).rgb*.75;s=mix(l/(1.+max(l-.8,0.)*.6),s,day);float n=fract(sin(dot(gl_FragCoord.xy,vec2(12.9898,78.233)))*43758.5453);gl_FragColor=vec4(s+(n-.5)/200.,1.);}";

  function program(gl, vertex, fragment) {
    const make = (type, source) => { const s = gl.createShader(type); gl.shaderSource(s, source); gl.compileShader(s); return s; };
    const prog = gl.createProgram();
    const parts = [make(gl.VERTEX_SHADER, vertex), make(gl.FRAGMENT_SHADER, fragment)];
    parts.forEach((s) => gl.attachShader(prog, s));
    ["p", "n", "t"].forEach((name, i) => gl.bindAttribLocation(prog, i, name));
    gl.linkProgram(prog);
    const places = {};
    const at = (name) => (name in places ? places[name] : (places[name] = gl.getUniformLocation(prog, name)));
    return {
      prog,
      check() { if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) throw new Error(parts.map((s) => gl.getShaderInfoLog(s)).join(" ") || "link"); },
      use(values) {
        gl.useProgram(prog);
        Object.keys(values).forEach((name) => {
          const v = values[name];
          if (typeof v === "number") gl.uniform1f(at(name), v);
          else if (v.length === 16) gl.uniformMatrix4fv(at(name), false, v);
          else if (v.length === 3) gl.uniform3fv(at(name), v);
          else gl.uniform2fv(at(name), v);
        });
      },
      unit(name, slot) { gl.useProgram(prog); gl.uniform1i(at(name), slot); }
    };
  }

  function mount(holder, options) {
    const canvas = holder.querySelector("canvas");
    let gl = null;
    try { gl = canvas.getContext("webgl2", {alpha: false, antialias: false, depth: false, powerPreference: "low-power"}); } catch (err) { gl = null; }
    if (!gl) { holder.dataset.state = "fallback"; return null; }

    const buffers = [];
    const buffer = (data, use) => { const id = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, id); gl.bufferData(gl.ARRAY_BUFFER, data, use || gl.STATIC_DRAW); buffers.push(id); return {id, count: data.length / 8}; };
    const texture = (w, h, source, mip) => {
      const id = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, id);
      if (source) gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, source);
      else gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, mip ? gl.LINEAR_MIPMAP_LINEAR : gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      return id;
    };
    const target = (w, h) => { const tex = texture(w, h); const id = gl.createFramebuffer(); gl.bindFramebuffer(gl.FRAMEBUFFER, id); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, tex, 0); return {id, tex, w, h}; };

    const line = outline();
    const paths = traces();
    let S, G, steel, floorMap;
    const sharp = gl.getExtension("EXT_texture_filter_anisotropic");
    try {
      S = {
        metal: program(gl, VERTEX, METAL), floor: program(gl, VERTEX, FLOOR), rings: program(gl, VERTEX, RINGS), rays: program(gl, VERTEX, RAYS),
        lock: program(gl, VERTEX, LOCK), glass: program(gl, VERTEX, GLASS), rail: program(gl, VERTEX, RAIL), spark: program(gl, SPARK_V, SPARK),
        bake: program(gl, SCREEN, bake(line.length)), bright: program(gl, SCREEN, BRIGHT), blur: program(gl, SCREEN, BLUR), finish: program(gl, SCREEN, FINISH)
      };
      Object.keys(S).forEach((name) => S[name].check());
      const pipe = [];
      [[1, 1], [-1, 1], [1, -1], [-1, -1]].forEach((d) => pipe.push(...tube([[d[0] * 0.78, GROUND + 0.07, d[1] * 0.78], [d[0] * 1.3, GROUND + 0.07, d[1] * 1.12], [d[0] * 1.7, GROUND + 0.07, d[1] * 1.2], [d[0] * 5.6, GROUND + 0.07, d[1] * 3.6]], 0.052, 10, false)));
      G = {
        screen: buffer(new Float32Array([-1, -1, 0, 0, 0, 0, 0, 0, 3, -1, 0, 0, 0, 0, 0, 0, -1, 3, 0, 0, 0, 0, 0, 0])),
        shield: buffer(shieldMesh(line)), lockBody: buffer(roundBox(0.335, 0.265, 0.11, 0.07)), shackle: buffer(shackle()),
        cube: buffer(roundBox(1, 1, 1, 0.16)), tier: buffer(roundBox(1.02, 0.09, 1.02, 0.05)), base: buffer(roundBox(1.17, 0.1, 1.17, 0.05)),
        pipes: buffer(new Float32Array(pipe)), rail: buffer(tube(circle(1.4, 120), 0.022, 8, true)), rays: buffer(rays()),
        floor: buffer(flat(7, GROUND)), rings: buffer(flat(1.6, TOP + 0.012))
      };
      floorMap = texture(0, 0, board(paths), true);
      gl.generateMipmap(gl.TEXTURE_2D);
      if (sharp) gl.texParameterf(gl.TEXTURE_2D, sharp.TEXTURE_MAX_ANISOTROPY_EXT, 8);
    } catch (err) {
      if (window.console) console.warn("The sign-in scene is off:", err.message);
      holder.dataset.state = "fallback";
      return null;
    }

    const bind = (item) => {
      gl.bindBuffer(gl.ARRAY_BUFFER, item.id);
      [0, 1, 2].forEach((i) => { gl.enableVertexAttribArray(i); gl.vertexAttribPointer(i, i === 2 ? 2 : 3, gl.FLOAT, false, 32, i * 12); });
    };
    const paint = (item) => { bind(item); gl.drawArrays(gl.TRIANGLES, 0, item.count); };
    const useTexture = (slot, id) => { gl.activeTexture(gl.TEXTURE0 + slot); gl.bindTexture(gl.TEXTURE_2D, id); };

    // Print the steel once.
    const mould = target(1024, 1024);
    gl.viewport(0, 0, 1024, 1024);
    S.bake.use({});
    gl.uniform2fv(gl.getUniformLocation(S.bake.prog, "line"), new Float32Array(line.flat()));
    paint(G.screen);
    steel = mould.tex;
    gl.bindTexture(gl.TEXTURE_2D, steel);
    gl.generateMipmap(gl.TEXTURE_2D);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
    if (sharp) gl.texParameterf(gl.TEXTURE_2D, sharp.TEXTURE_MAX_ANISOTROPY_EXT, 8);
    S.metal.unit("map", 0); S.floor.unit("map", 0); S.bright.unit("a", 0); S.blur.unit("a", 0);
    S.finish.unit("a", 0); S.finish.unit("b", 1); S.finish.unit("c", 2);

    /* Sparks: two dotted streams and the pulses on the board, in one buffer that is refilled. */
    const next = random(99);
    const pulses = Array.from({length: 46}, (_, i) => ({path: paths[(i * 7) % paths.length], at: next(), pace: 0.1 + next() * 0.16}));
    const streams = [{radius: 1.5, height: 0.62, lean: 0.3, spin: 0.34, count: 46, from: 0.2}, {radius: 1.62, height: 0.2, lean: -0.22, spin: -0.26, count: 40, from: 2.6}, {radius: 1.36, height: -0.78, lean: 0.06, spin: 0.5, count: 44, from: 4.2}];
    const total = pulses.length + streams.reduce((sum, s) => sum + s.count, 0);
    const sparkData = new Float32Array(total * 8);
    const sparks = buffer(sparkData, gl.DYNAMIC_DRAW);
    const cubes = Array.from({length: 11}, (_, i) => ({
      radius: 1.32 + next() * 0.34, height: [0.72, -0.42, 0.28, -0.72, 0.5, -0.12, -0.6, 0.08, 0.86, -0.82, 0.36][i], size: [0.125, 0.135, 0.1, 0.13, 0.06, 0.12, 0.075, 0.115, 0.05, 0.11, 0.065][i],
      from: i * 2.39996 + 0.6, spin: 0.2 + next() * 0.12, lean: (next() - 0.5) * 0.3, tumble: 0.25 + next() * 0.5
    }));

    let frame = 0, seen = false, dead = false, still = false, last = 0, clock = 0, quality = 1, slow = 0, counted = 0;
    let stage = null;
    const aim = {x: 0, y: 0}, look = {x: 0, y: 0};
    const eyeAt = [0, 2.0, 6.7];

    function ground() {
      const found = /(\d+)[, ]+(\d+)[, ]+(\d+)/.exec(getComputedStyle(holder).backgroundColor) || [0, 12, 20, 36];
      return [found[1] / 255, found[2] / 255, found[3] / 255];
    }
    let tone = ground();
    // A bright room needs ink instead of light: glows become teal print on the pale floor.
    const daylight = () => (tone[0] + tone[1] + tone[2] > 1.5 ? 1 : 0);

    function fit() {
      const ratio = Math.min(window.devicePixelRatio || 1, 1.75) * quality;
      const w = Math.max(2, Math.round(canvas.clientWidth * ratio)), h = Math.max(2, Math.round(canvas.clientHeight * ratio));
      if (stage && stage.w === w && stage.h === h) return;
      dropStage();
      canvas.width = w;
      canvas.height = h;
      const samples = Math.min(4, gl.getParameter(gl.MAX_SAMPLES));
      const id = gl.createFramebuffer(), color = gl.createRenderbuffer(), depth = gl.createRenderbuffer();
      gl.bindRenderbuffer(gl.RENDERBUFFER, color);
      gl.renderbufferStorageMultisample(gl.RENDERBUFFER, samples, gl.RGBA8, w, h);
      gl.bindRenderbuffer(gl.RENDERBUFFER, depth);
      gl.renderbufferStorageMultisample(gl.RENDERBUFFER, samples, gl.DEPTH_COMPONENT24, w, h);
      const flatImage = target(w, h);
      const half = (d) => [target(Math.max(1, w / d | 0), Math.max(1, h / d | 0)), target(Math.max(1, w / d | 0), Math.max(1, h / d | 0))];
      gl.bindFramebuffer(gl.FRAMEBUFFER, id);
      gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.RENDERBUFFER, color);
      gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, depth);
      stage = {w, h, id, color, depth, flatImage, near: half(4), far: half(12)};
    }
    function dropStage() {
      if (!stage) return;
      gl.deleteFramebuffer(stage.id);
      gl.deleteRenderbuffer(stage.color);
      gl.deleteRenderbuffer(stage.depth);
      [stage.flatImage, ...stage.near, ...stage.far].forEach((t) => { gl.deleteFramebuffer(t.id); gl.deleteTexture(t.tex); });
      stage = null;
    }

    function fillSparks(t) {
      let k = 0;
      const put = (x, y, z, size, bright) => { sparkData[k] = x; sparkData[k + 1] = y; sparkData[k + 2] = z; sparkData[k + 3] = size; sparkData[k + 4] = bright; k += 8; };
      const on = ease(2.6, 4.2, t);
      pulses.forEach((pulse) => {
        const path = pulse.path;
        const way = ((pulse.at + t * pulse.pace) % 1) * (path.length - 1);
        const i = Math.min(Math.floor(way), path.length - 2), f = way - i;
        put(path[i][0] + (path[i + 1][0] - path[i][0]) * f, GROUND + 0.02, path[i][1] + (path[i + 1][1] - path[i][1]) * f, 0.05, on * Math.sin((way / (path.length - 1)) * Math.PI) * 0.85);
      });
      streams.forEach((s, n) => {
        const shown = ease(1.2 + n * 0.5, 2.6 + n * 0.5, t);
        for (let i = 0; i < s.count; i += 1) {
          const a = s.from + t * s.spin + (i / s.count) * 2.5 * Math.sign(s.spin);
          const wave = Math.sin(i * 1.7 + t * 2) * 0.018;
          put(Math.cos(a) * s.radius, s.height + Math.sin(a) * s.lean + wave, Math.sin(a) * s.radius, 0.026 + 0.03 * ((i * 37) % 10) / 10, shown * Math.pow(i / s.count, 1.6) * 1.1);
        }
      });
      gl.bindBuffer(gl.ARRAY_BUFFER, sparks.id);
      gl.bufferSubData(gl.ARRAY_BUFFER, 0, sparkData);
    }

    function pass(to, shader, values, sources) {
      gl.bindFramebuffer(gl.FRAMEBUFFER, to ? to.id : null);
      gl.viewport(0, 0, to ? to.w : stage.w, to ? to.h : stage.h);
      sources.forEach((id, i) => useTexture(i, id));
      shader.use(values);
      paint(G.screen);
    }

    function draw(step) {
      if (dead) return;
      fit();
      clock += step;
      const t = quiet.matches ? REST : clock;
      look.x += (aim.x - look.x) * Math.min(1, step * 3);
      look.y += (aim.y - look.y) * Math.min(1, step * 3);
      const aspect = stage.w / stage.h;
      const back = aspect < 0.95 ? 0.95 / aspect : 1;
      const eye = [(eyeAt[0] + look.x * 0.5) * back, (eyeAt[1] - look.y * 0.3) * back, eyeAt[2] * back];
      const v = multiply(perspective(0.63, aspect, 0.5, 40), lookAt(eye, [0, -0.08, 0]));

      // Opening: the shield rises out of the light, the scan passes, the lock is printed.
      const grow = ease(0.1, 1.5, t);
      const size = 0.28 + 0.72 * grow + Math.sin(grow * Math.PI) * 0.05;
      const yaw = -1.25 * (1 - ease(0.1, 2, t)) + Math.sin(Math.max(0, t - 2) * 0.5) * 0.62 + look.x * 0.22;
      const body = place(0, 0.14 + Math.sin(t * 0.9) * 0.03 - (1 - grow) * 0.25, 0, size, 0.02 + look.y * 0.05, yaw, 0);
      const beat = (Math.max(0, t - 0.7)) % 7.2;
      const scan = t > 0.7 && beat < 1.9 ? 1.42 - (beat / 1.9) * 2.85 : -9;
      const printed = ease(1.9, 3.1, t);
      const ringsOn = ease(0, 0.9, t);
      const glow = 0.3 + 0.7 * ringsOn;
      const still1 = place(0, 0, 0);
      const day = daylight();
      const metal = (night, light) => (day ? light : night);
      const base = {v, eye, time: t, day};

      gl.bindFramebuffer(gl.FRAMEBUFFER, stage.id);
      gl.viewport(0, 0, stage.w, stage.h);
      gl.clearColor(tone[0], tone[1], tone[2], 1);
      gl.disable(gl.BLEND);
      gl.enable(gl.DEPTH_TEST);
      gl.depthMask(true);
      gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);

      useTexture(0, floorMap);
      S.floor.use({...base, m: still1, ground: tone, glow});
      paint(G.floor);
      useTexture(0, steel);
      const turned = Math.PI / 4;
      S.metal.use({...base, scan: -9, lock: 0, glow, base: metal([0.035, 0.045, 0.055], [0.56, 0.62, 0.67]), m: place(0, GROUND + 0.09, 0, 1, 0, turned, 0)});
      paint(G.base);
      S.metal.use({base: metal([0.035, 0.045, 0.055], [0.68, 0.74, 0.79]), m: place(0, TOP - 0.09, 0, 1, 0, turned, 0)});
      paint(G.tier);
      S.metal.use({m: still1, base: metal([0.06, 0.08, 0.09], [0.42, 0.5, 0.56])});
      paint(G.pipes);
      S.metal.use({m: body, scan, lock: printed, base: metal([0.2, 0.225, 0.235], [0.56, 0.61, 0.65])});
      paint(G.shield);

      gl.enable(gl.BLEND);
      gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
      gl.depthMask(false);
      S.rings.use({...base, m: still1, on: ringsOn});
      paint(G.rings);

      gl.depthMask(true);
      if (printed > 0.001) {
        S.lock.use({...base, shown: printed, m: multiply(body, place(0, -0.12, 0.5))});
        gl.enable(gl.CULL_FACE);
        paint(G.shackle);
        paint(G.lockBody);
        gl.disable(gl.CULL_FACE);
      }
      gl.depthMask(false);

      const order = cubes.map((cube, i) => {
        const a = cube.from + t * cube.spin;
        return {cube, shown: ease(0.5 + i * 0.16, 1.5 + i * 0.16, t), x: Math.cos(a) * cube.radius, y: cube.height + Math.sin(a) * cube.lean + Math.sin(t * 0.7 + i) * 0.05, z: Math.sin(a) * cube.radius, i};
      }).sort((a, b) => a.z - b.z);
      const drawCubes = (list) => list.forEach((item) => {
        if (item.shown <= 0) return;
        const s = item.cube.size * item.shown, w = t * item.cube.tumble;
        const at = (k) => place(item.x, item.y, item.z, s * k, w, w * 0.8 + item.i, w * 0.3);
        S.glass.use({...base, m: at(1), back: -1, core: 0, fade: item.shown * 0.6});
        gl.enable(gl.CULL_FACE);
        gl.cullFace(gl.FRONT);
        paint(G.cube);
        gl.cullFace(gl.BACK);
        S.glass.use({m: at(0.42), back: 1, core: 1, fade: item.shown});
        paint(G.cube);
        S.glass.use({m: at(1), core: 0});
        paint(G.cube);
        gl.disable(gl.CULL_FACE);
      });
      drawCubes(order.filter((item) => item.z < 0));
      S.rays.use({...base, m: still1, on: 0.16 + 1.1 * ease(0, 0.5, t) * (1 - ease(1.6, 3.6, t))});
      paint(G.rays);
      const rail = ease(2.4, 4, t);
      if (rail > 0.001) {
        S.rail.use({...base, m: place(0, -0.62, 0, 1, 0.05, t * 0.06, 0.03), on: rail * 1.01});
        paint(G.rail);
      }
      drawCubes(order.filter((item) => item.z >= 0));
      fillSparks(t);
      S.spark.use({v, day, unit: stage.h * 1.5});
      bind(sparks);
      gl.drawArrays(gl.POINTS, 0, total);

      gl.disable(gl.BLEND);
      gl.disable(gl.DEPTH_TEST);
      gl.bindFramebuffer(gl.READ_FRAMEBUFFER, stage.id);
      gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, stage.flatImage.id);
      gl.blitFramebuffer(0, 0, stage.w, stage.h, 0, 0, stage.w, stage.h, gl.COLOR_BUFFER_BIT, gl.NEAREST);
      const soft = (pair, source, spread) => {
        pass(pair[0], S.bright === source.shader ? S.bright : S.blur, {px: source.px}, [source.tex]);
        for (let i = 0; i < 2; i += 1) {
          pass(pair[1], S.blur, {px: [spread / pair[0].w, 0]}, [pair[0].tex]);
          pass(pair[0], S.blur, {px: [0, spread / pair[0].h]}, [pair[1].tex]);
        }
      };
      if (!day) soft(stage.near, {shader: S.bright, tex: stage.flatImage.tex, px: [1 / stage.w, 1 / stage.h]}, 1);
      if (!day) soft(stage.far, {shader: S.blur, tex: stage.near[0].tex, px: [1 / stage.near[0].w, 0]}, 1.4);
      pass(null, S.finish, {day}, [stage.flatImage.tex, stage.near[0].tex, stage.far[0].tex]);
    }

    function loop(now) {
      frame = 0;
      if (dead || !seen || document.hidden || quiet.matches) return;
      const gap = last ? now - last : 16;
      last = now;
      // A machine without a GPU gets a smaller picture first, then a still one.
      if (gap < 400) {
        counted += 1;
        if (gap > 34) slow += 1;
        if (counted >= 40) {
          if (slow > 26) {
            if (quality > 0.8) quality = 0.75;
            else { still = true; clock = REST; quality = 1; draw(0); holder.dataset.state = "still"; return; }
          }
          counted = 0;
          slow = 0;
        }
      }
      draw(Math.min(gap, 50) / 1000);
      frame = requestAnimationFrame(loop);
    }
    function sleep() { if (frame) cancelAnimationFrame(frame); frame = 0; }
    function wake() {
      if (dead) return;
      if (quiet.matches || still) { draw(0); return; }
      if (!frame && seen && !document.hidden) { last = 0; frame = requestAnimationFrame(loop); }
    }

    const watcher = new IntersectionObserver((entries) => { seen = entries[entries.length - 1].isIntersecting; if (seen) wake(); else sleep(); });
    const onHidden = () => (document.hidden ? sleep() : wake());
    const onPointer = (event) => {
      if (event.pointerType === "touch") return;
      aim.x = (event.clientX / window.innerWidth - 0.5) * 2;
      aim.y = (event.clientY / window.innerHeight - 0.5) * 2;
    };
    const onTheme = new MutationObserver(() => requestAnimationFrame(() => { if (dead) return; tone = ground(); if (!frame) draw(0); }));
    const onResize = new ResizeObserver(() => { if (!frame) draw(0); });
    const onLost = (event) => { event.preventDefault(); destroy(); holder.dataset.state = "fallback"; };

    function destroy() {
      if (dead) return;
      dead = true;
      sleep();
      watcher.disconnect();
      onTheme.disconnect();
      onResize.disconnect();
      document.removeEventListener("visibilitychange", onHidden);
      window.removeEventListener("pointermove", onPointer);
      quiet.removeEventListener("change", onHidden);
      canvas.removeEventListener("webglcontextlost", onLost);
      dropStage();
      buffers.forEach((id) => gl.deleteBuffer(id));
      gl.deleteFramebuffer(mould.id);
      [steel, floorMap].forEach((id) => gl.deleteTexture(id));
      Object.keys(S).forEach((name) => gl.deleteProgram(S[name].prog));
      const lose = gl.getExtension("WEBGL_lose_context");
      if (lose) lose.loseContext();
      // A lost context cannot come back on the same canvas, so leave a fresh one.
      canvas.replaceWith(canvas.cloneNode(false));
    }

    if (options && options.at) clock = options.at;
    draw(0);
    holder.dataset.state = "live";
    watcher.observe(canvas);
    document.addEventListener("visibilitychange", onHidden);
    window.addEventListener("pointermove", onPointer, {passive: true});
    quiet.addEventListener("change", onHidden);
    onTheme.observe(document.documentElement, {attributes: true, attributeFilter: ["class"]});
    onResize.observe(canvas);
    canvas.addEventListener("webglcontextlost", onLost);
    return {destroy, frame(at) { sleep(); clock = at; draw(0); }};
  }

  window.ShieldScene = {mount};
})();
