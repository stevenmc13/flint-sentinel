/* Flint Sentinel — Live Blocked Attacks Geolocation World Map */
(function () {
  "use strict";

  const MIN_LAT = -58;
  const MAX_LAT = 82;
  const LAT_SPAN = MAX_LAT - MIN_LAT;

  // Built-in simplified world landmass fallback (lon, lat) used immediately until 110m country TopoJSON loads
  const FALLBACK_LAND_POLYGONS = [
    // North America
    [[-168,66],[-162,70],[-140,70],[-125,70],[-110,68],[-95,62],[-82,63],[-78,52],[-64,60],[-55,52],[-60,46],[-67,45],[-70,42],[-75,35],[-81,31],[-80,25],[-83,29],[-90,29],[-97,26],[-97,19],[-87,21],[-84,10],[-78,8],[-84,10],[-92,15],[-105,20],[-110,24],[-117,32],[-122,37],[-124,48],[-135,57],[-150,60],[-162,55],[-166,60],[-168,66]],
    // Greenland
    [[-52,60],[-42,60],[-34,68],[-20,74],[-18,81],[-42,83],[-62,81],[-72,76],[-58,70],[-52,60]],
    // Cuba / Caribbean
    [[-85,22],[-80,23],[-74,20],[-78,20],[-85,22]],
    // South America
    [[-78,9],[-72,11],[-62,10],[-50,2],[-35,-6],[-38,-14],[-41,-22],[-49,-28],[-54,-34],[-62,-39],[-66,-46],[-69,-54],[-74,-52],[-74,-42],[-72,-30],[-71,-18],[-81,-5],[-79,2],[-78,9]],
    // UK & Ireland
    [[-6,50],[-2,51],[2,52],[0,55],[-3,58],[-6,57],[-5,53],[-6,50]],
    [[-10,52],[-6,52],[-6,55],[-9,55],[-10,52]],
    // Iceland
    [[-24,64],[-14,64],[-15,66],[-23,66],[-24,64]],
    // Continental Europe + Scandinavia
    [[-9,37],[-9,43],[-2,43],[-5,48],[2,51],[8,54],[10,57],[5,60],[12,66],[20,70],[30,70],[40,67],[50,68],[60,68],[60,50],[42,46],[30,46],[28,41],[24,38],[20,40],[14,45],[12,42],[16,38],[10,44],[5,43],[0,39],[-5,36],[-9,37]],
    // Africa
    [[-17,15],[-13,28],[-6,36],[10,37],[12,33],[25,32],[33,31],[39,20],[43,12],[51,12],[49,5],[41,-2],[40,-15],[35,-24],[28,-33],[18,-34],[15,-26],[12,-16],[12,-6],[9,4],[2,6],[-8,5],[-16,11],[-17,15]],
    // Madagascar
    [[44,-25],[47,-25],[50,-15],[48,-12],[44,-18],[44,-25]],
    // Asia + Middle East + India + SE Asia
    [[35,36],[42,42],[50,46],[60,50],[60,68],[80,73],[105,76],[135,72],[165,68],[175,66],[162,60],[158,51],[142,54],[136,44],[129,40],[129,35],[126,35],[122,40],[121,31],[118,24],[110,20],[108,16],[109,11],[104,10],[101,13],[103,2],[100,6],[98,15],[92,22],[87,22],[80,10],[77,8],[72,21],[67,25],[60,25],[56,26],[50,30],[48,29],[56,22],[59,22],[52,16],[44,13],[39,21],[35,28],[35,36]],
    // Japan
    [[130,31],[136,34],[141,36],[141,41],[145,44],[141,45],[139,40],[135,36],[130,33],[130,31]],
    // Taiwan & Philippines
    [[120,22],[122,25],[121,25],[120,22]],
    [[120,18],[123,14],[126,7],[122,7],[120,14],[120,18]],
    // Indonesia + New Guinea
    [[95,5],[105,-6],[106,-7],[96,2],[95,5]],
    [[106,-6],[115,-8],[114,-9],[106,-7],[106,-6]],
    [[109,1],[117,5],[118,-3],[111,-3],[109,1]],
    [[131,-2],[141,-3],[150,-10],[146,-9],[136,-5],[131,-2]],
    // Australia + Tasmania + New Zealand
    [[114,-22],[122,-17],[131,-12],[136,-12],[142,-11],[146,-19],[153,-26],[151,-34],[147,-38],[139,-36],[130,-32],[115,-34],[113,-26],[114,-22]],
    [[145,-41],[148,-41],[147,-43],[145,-43],[145,-41]],
    [[173,-35],[178,-38],[174,-41],[171,-43],[167,-46],[170,-46],[175,-42],[173,-35]],
  ];

  function decodeTopoJsonCountries(topo) {
    if (!topo || topo.type !== "Topology" || !Array.isArray(topo.arcs)) return null;
    const obj = (topo.objects && (topo.objects.countries || topo.objects.land)) || null;
    if (!obj) return null;

    const scale = (topo.transform && topo.transform.scale) || [1, 1];
    const translate = (topo.transform && topo.transform.translate) || [0, 0];

    const decodedArcs = topo.arcs.map(arc => {
      let x = 0;
      let y = 0;
      return arc.map(pt => {
        x += pt[0];
        y += pt[1];
        return [x * scale[0] + translate[0], y * scale[1] + translate[1]];
      });
    });

    function ringCoords(arcIndices) {
      const pts = [];
      for (const idx of arcIndices) {
        const raw = idx >= 0 ? decodedArcs[idx] : decodedArcs[~idx].slice().reverse();
        if (!raw) continue;
        for (let i = 0; i < raw.length; i++) {
          if (i === 0 && pts.length > 0) continue;
          pts.push(raw[i]);
        }
      }
      return pts;
    }

    const features = [];
    const geoms = obj.type === "GeometryCollection" ? obj.geometries : [obj];
    for (const g of geoms) {
      const name = (g.properties && g.properties.name) || "";
      if (g.type === "Polygon" && Array.isArray(g.arcs)) {
        features.push({ name, rings: g.arcs.map(ringCoords) });
      } else if (g.type === "MultiPolygon" && Array.isArray(g.arcs)) {
        const rings = [];
        for (const poly of g.arcs) {
          for (const ring of poly) rings.push(ringCoords(ring));
        }
        features.push({ name, rings });
      }
    }
    return features;
  }

  function attackStyle(kind) {
    if (kind === "threat_out" || kind === "ip_block_out") {
      return {
        arc: "rgba(244, 114, 182, 0.30)",
        arcHot: "rgba(244, 114, 182, 0.92)",
        head: "#f472b6",
        tail: "#f59e0b",
        node: "#f472b6",
        label: "Outbound Threat Block",
        pill: "danger",
      };
    }
    if (kind === "wan_drop") {
      return {
        arc: "rgba(168, 85, 247, 0.24)",
        arcHot: "rgba(192, 132, 252, 0.88)",
        head: "#38bdf8",
        tail: "#a855f7",
        node: "#a855f7",
        label: "Blocked WAN Probe",
        pill: "watchlist",
      };
    }
    return {
      arc: "rgba(239, 68, 68, 0.30)",
      arcHot: "rgba(248, 113, 113, 0.95)",
      head: "#fb923c",
      tail: "#ef4444",
      node: "#ef4444",
      label: "Inbound Threat IPS",
      pill: "danger",
    };
  }

  class AttackMapRenderer {
    constructor(canvas, tooltipEl) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.tooltip = tooltipEl;

      this.baseCanvas = document.createElement("canvas");
      this.baseCtx = this.baseCanvas.getContext("2d");
      this.baseDirty = true;

      this.width = 900;
      this.height = 420;
      this.dpr = Math.min(window.devicePixelRatio || 1, 2);

      this.worldFeatures = FALLBACK_LAND_POLYGONS.map(ring => ({ name: "", rings: [ring] }));
      this.hasDetailedGeo = false;

      this.home = null;
      this.attacks = [];
      this.particles = [];
      this.ripples = [];
      this.hoveredAttack = null;
      this.hoveredHome = false;
      this.externalHighlightIp = null;

      this.paused = false;
      this.rafId = null;
      this.lastFrameTs = 0;

      // Interactive zoom & pan viewport state
      this.minZoom = 1;
      this.maxZoom = 8;
      this.zoom = 1;
      this.panX = 0;
      this.panY = 0;
      this.isDragging = false;
      this._dragMoved = false;
      this._dragStartX = 0;
      this._dragStartY = 0;
      this._dragOrigPanX = 0;
      this._dragOrigPanY = 0;
      this.onZoomChange = null;

      this._bindEvents();
      this._resize();
    }

    _bindEvents() {
      if (typeof ResizeObserver !== "undefined") {
        this._ro = new ResizeObserver(() => this._resize());
        this._ro.observe(this.canvas.parentElement);
      } else {
        window.addEventListener("resize", () => this._resize());
      }

      this.canvas.addEventListener("mousemove", e => this._onMouseMove(e));
      this.canvas.addEventListener("mouseleave", () => {
        if (!this.isDragging) {
          this.hoveredAttack = null;
          this.hoveredHome = false;
          this._hideTooltip();
        }
      });

      this.canvas.addEventListener("wheel", e => this._onWheel(e), { passive: false });
      this.canvas.addEventListener("mousedown", e => this._onMouseDown(e));
      this.canvas.addEventListener("dblclick", e => this._onDoubleClick(e));
      window.addEventListener("mousemove", e => this._onWindowMouseMove(e));
      window.addEventListener("mouseup", () => this._onWindowMouseUp());
    }

    _clampPan() {
      if (this.zoom <= 1.0001) {
        this.zoom = 1;
        this.panX = 0;
        this.panY = 0;
        return;
      }
      const minX = this.width * (1 - this.zoom);
      const minY = this.height * (1 - this.zoom);
      this.panX = Math.max(minX, Math.min(0, this.panX));
      this.panY = Math.max(minY, Math.min(0, this.panY));
    }

    _notifyZoom() {
      if (typeof this.onZoomChange === "function") {
        this.onZoomChange(this.zoom);
      }
    }

    worldToScreen(pt) {
      return {
        x: pt.x * this.zoom + this.panX,
        y: pt.y * this.zoom + this.panY,
      };
    }

    setZoomAt(nextZoom, anchorX, anchorY) {
      const clamped = Math.max(this.minZoom, Math.min(this.maxZoom, nextZoom));
      const ax = typeof anchorX === "number" ? anchorX : this.width / 2;
      const ay = typeof anchorY === "number" ? anchorY : this.height / 2;
      const worldX = (ax - this.panX) / this.zoom;
      const worldY = (ay - this.panY) / this.zoom;
      this.zoom = clamped;
      this.panX = ax - worldX * this.zoom;
      this.panY = ay - worldY * this.zoom;
      this._clampPan();
      this.baseDirty = true;
      this._notifyZoom();
      this._renderFrame(performance.now(), 0);
    }

    zoomIn() {
      this.setZoomAt(this.zoom * 1.45, this.width / 2, this.height / 2);
    }

    zoomOut() {
      this.setZoomAt(this.zoom / 1.45, this.width / 2, this.height / 2);
    }

    resetView() {
      this.zoom = 1;
      this.panX = 0;
      this.panY = 0;
      this.baseDirty = true;
      this._notifyZoom();
      this._renderFrame(performance.now(), 0);
    }

    focusHome(targetZoom = 3.2) {
      if (!this._homePt) {
        this.resetView();
        return;
      }
      this.zoom = Math.max(this.minZoom, Math.min(this.maxZoom, targetZoom));
      this.panX = this.width / 2 - this._homePt.x * this.zoom;
      this.panY = this.height / 2 - this._homePt.y * this.zoom;
      this._clampPan();
      this.baseDirty = true;
      this._notifyZoom();
      this._renderFrame(performance.now(), 0);
    }

    _onWheel(e) {
      e.preventDefault();
      const rect = this.canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      const factor = e.deltaY < 0 ? 1.18 : 1 / 1.18;
      this.setZoomAt(this.zoom * factor, mx, my);
    }

    _onDoubleClick(e) {
      const rect = this.canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      if (this.zoom >= this.maxZoom * 0.85) {
        this.resetView();
      } else {
        this.setZoomAt(this.zoom * 1.8, mx, my);
      }
    }

    _onMouseDown(e) {
      if (e.button !== 0 || this.zoom <= 1.0001) return;
      this.isDragging = true;
      this._dragMoved = false;
      this._dragStartX = e.clientX;
      this._dragStartY = e.clientY;
      this._dragOrigPanX = this.panX;
      this._dragOrigPanY = this.panY;
      this.canvas.style.cursor = "grabbing";
      this._hideTooltip();
    }

    _onWindowMouseMove(e) {
      if (!this.isDragging) return;
      const dx = e.clientX - this._dragStartX;
      const dy = e.clientY - this._dragStartY;
      if (Math.hypot(dx, dy) > 2) this._dragMoved = true;
      this.panX = this._dragOrigPanX + dx;
      this.panY = this._dragOrigPanY + dy;
      this._clampPan();
      this.baseDirty = true;
      if (this.paused) this._renderFrame(performance.now(), 0);
    }

    _onWindowMouseUp() {
      if (!this.isDragging) return;
      this.isDragging = false;
      this.canvas.style.cursor = this.zoom > 1 ? "grab" : "default";
    }

    _resize() {
      const parent = this.canvas.parentElement;
      if (!parent) return;
      const rect = parent.getBoundingClientRect();
      if (rect.width < 40) return;
      const prevW = this.width || rect.width;
      const prevH = this.height || rect.height;
      this.width = Math.round(rect.width);
      this.height = Math.round(Math.max(320, Math.min(520, rect.width * 0.45)));
      this.dpr = Math.min(window.devicePixelRatio || 1, 2);

      this.canvas.width = Math.round(this.width * this.dpr);
      this.canvas.height = Math.round(this.height * this.dpr);
      this.canvas.style.width = `${this.width}px`;
      this.canvas.style.height = `${this.height}px`;

      this.baseCanvas.width = this.canvas.width;
      this.baseCanvas.height = this.canvas.height;
      if (this.zoom > 1 && prevW > 0 && prevH > 0) {
        this.panX = (this.panX / prevW) * this.width;
        this.panY = (this.panY / prevH) * this.height;
        this._clampPan();
      }
      this.baseDirty = true;
      this._recomputeProjected();
      if (this.paused) this._renderFrame(performance.now(), 0);
    }

    project(lon, lat) {
      const clampedLat = Math.max(MIN_LAT, Math.min(MAX_LAT, Number(lat) || 0));
      const clampedLon = Math.max(-180, Math.min(180, Number(lon) || 0));
      const x = ((clampedLon + 180) / 360) * this.width;
      const y = ((MAX_LAT - clampedLat) / LAT_SPAN) * this.height;
      return { x, y };
    }

    setWorldTopoJson(topo) {
      const features = decodeTopoJsonCountries(topo);
      if (features && features.length) {
        this.worldFeatures = features;
        this.hasDetailedGeo = true;
        this.baseDirty = true;
        if (this.paused) this._renderFrame(performance.now(), 0);
      }
    }

    setData(home, attacks) {
      this.home = home || null;
      this.attacks = Array.isArray(attacks) ? attacks : [];
      this._recomputeProjected();
      this._rebuildParticles();
      this.baseDirty = true;
      if (this.paused) this._renderFrame(performance.now(), 0);
    }

    setHighlightIp(ip) {
      this.externalHighlightIp = ip || null;
      if (this.paused) this._renderFrame(performance.now(), 0);
    }

    setPaused(paused) {
      this.paused = Boolean(paused);
      if (!this.paused) this.start();
    }

    start() {
      if (this.rafId !== null) return;
      this.lastFrameTs = performance.now();
      const tick = now => {
        if (!this._isVisible()) {
          this.rafId = null;
          return;
        }
        const dt = Math.min(0.06, Math.max(0, (now - this.lastFrameTs) / 1000));
        this.lastFrameTs = now;
        this._renderFrame(now, this.paused ? 0 : dt);
        this.rafId = requestAnimationFrame(tick);
      };
      this.rafId = requestAnimationFrame(tick);
    }

    stop() {
      if (this.rafId !== null) {
        cancelAnimationFrame(this.rafId);
        this.rafId = null;
      }
    }

    _isVisible() {
      if (document.hidden) return false;
      const tab = document.getElementById("tab-threatintel");
      return Boolean(tab && tab.classList.contains("active"));
    }

    _recomputeProjected() {
      this._homePt = this.home ? this.project(this.home.lon, this.home.lat) : this.project(0, 20);
      this._projectedAttacks = this.attacks.map(a => {
        const originPt = this.project(a.lon, a.lat);
        const start = a.direction === "outbound" ? this._homePt : originPt;
        const end = a.direction === "outbound" ? originPt : this._homePt;
        const dx = end.x - start.x;
        const dy = end.y - start.y;
        const dist = Math.hypot(dx, dy);
        const lift = dist < 14 ? 26 : Math.min(dist * 0.28, this.height * 0.34);
        const ctrl = {
          x: (start.x + end.x) / 2,
          y: Math.max(14, (start.y + end.y) / 2 - lift),
        };
        const radius = Math.min(7.5, 2.8 + Math.log10((a.hits || 1) + 1) * 2.1);
        return {
          ...a,
          originPt,
          start,
          end,
          ctrl,
          dist,
          radius,
          style: attackStyle(a.kind),
        };
      });
    }

    _rebuildParticles() {
      // Preserve smooth staggered particles across top 65 active arcs so the map looks alive without clutter
      const list = this._projectedAttacks || [];
      const activeSlice = list.slice(0, 65);
      const next = [];
      activeSlice.forEach((a, idx) => {
        const count = a.hits >= 25 ? 2 : 1;
        for (let c = 0; c < count; c++) {
          const speed = 0.24 + ((idx * 37 + c * 19) % 18) * 0.011;
          const phase = ((idx * 0.173 + c * 0.5) % 1);
          next.push({
            attackIdx: idx,
            t: phase,
            speed,
            trail: 0.16 + Math.min(0.10, (a.dist / Math.max(1, this.width)) * 0.12),
          });
        }
      });
      this.particles = next;
    }

    _drawBaseMap() {
      const ctx = this.baseCtx;
      const w = this.width;
      const h = this.height;
      ctx.save();
      ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);

      // Deep ocean backdrop + subtle radial highlight (fills screen before world transform)
      const bgGrad = ctx.createRadialGradient(w * 0.5, h * 0.44, 20, w * 0.5, h * 0.5, w * 0.65);
      bgGrad.addColorStop(0, "#0c1527");
      bgGrad.addColorStop(1, "#060a13");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, w, h);

      // Apply viewport pan & zoom for razor-sharp vector coastlines and graticule
      ctx.translate(this.panX, this.panY);
      ctx.scale(this.zoom, this.zoom);
      const invZ = 1 / this.zoom;

      // Graticule grid
      ctx.lineWidth = 0.75 * invZ;
      for (let lon = -150; lon <= 150; lon += 30) {
        const { x } = this.project(lon, 0);
        ctx.strokeStyle = lon === 0 ? "rgba(56, 189, 248, 0.12)" : "rgba(56, 189, 248, 0.055)";
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, h);
        ctx.stroke();
      }
      for (let lat = -30; lat <= 60; lat += 30) {
        const { y } = this.project(0, lat);
        ctx.strokeStyle = lat === 0 ? "rgba(56, 189, 248, 0.13)" : "rgba(56, 189, 248, 0.055)";
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(w, y);
        ctx.stroke();
      }

      // Build lowercase set of attacking country names for subtle land tinting
      const hotCountries = new Set(
        (this.attacks || []).map(a => (a.country || "").toLowerCase()).filter(Boolean)
      );

      // World countries / landmasses
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      for (const feat of this.worldFeatures) {
        const fname = (feat.name || "").toLowerCase();
        const isHot =
          fname &&
          (hotCountries.has(fname) ||
            (fname === "united states of america" && hotCountries.has("united states")) ||
            (fname === "russian federation" && hotCountries.has("russia")));

        ctx.fillStyle = isHot ? "rgba(239, 68, 68, 0.14)" : "#132036";
        ctx.strokeStyle = isHot ? "rgba(248, 113, 113, 0.42)" : "#283e61";
        ctx.lineWidth = (isHot ? 0.95 : 0.75) * invZ;

        ctx.beginPath();
        for (const ring of feat.rings) {
          if (!ring || ring.length < 3) continue;
          let prevLon = null;
          let started = false;
          for (let i = 0; i < ring.length; i++) {
            const [lon, lat] = ring[i];
            if (lat < MIN_LAT - 15) continue;
            const p = this.project(lon, lat);
            if (!started || (prevLon !== null && Math.abs(lon - prevLon) > 180)) {
              ctx.moveTo(p.x, p.y);
              started = true;
            } else {
              ctx.lineTo(p.x, p.y);
            }
            prevLon = lon;
          }
        }
        ctx.fill();
        ctx.stroke();
      }

      ctx.restore();
      this.baseDirty = false;
    }

    _bezierPoint(start, ctrl, end, t) {
      const mt = 1 - t;
      return {
        x: mt * mt * start.x + 2 * mt * t * ctrl.x + t * t * end.x,
        y: mt * mt * start.y + 2 * mt * t * ctrl.y + t * t * end.y,
      };
    }

    _renderFrame(now, dt) {
      if (this.baseDirty) this._drawBaseMap();

      const ctx = this.ctx;
      const w = this.width;
      const h = this.height;
      ctx.save();
      ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);

      // 1. Blit cached base map
      ctx.drawImage(this.baseCanvas, 0, 0, w, h);

      const list = this._projectedAttacks || [];
      const activeIp = (this.hoveredAttack && this.hoveredAttack.ip) || this.externalHighlightIp;
      const z = this.zoom;
      const strokeScale = 1 / Math.sqrt(z);

      // 2-4. Draw arcs, comet pulses, and impact ripples in zoomed world coordinates
      ctx.save();
      ctx.translate(this.panX, this.panY);
      ctx.scale(z, z);

      // 2. Draw static curved attack arcs
      for (const a of list) {
        const isHot = activeIp && a.ip === activeIp;
        ctx.beginPath();
        ctx.moveTo(a.start.x, a.start.y);
        ctx.quadraticCurveTo(a.ctrl.x, a.ctrl.y, a.end.x, a.end.y);
        ctx.strokeStyle = isHot ? a.style.arcHot : a.style.arc;
        ctx.lineWidth = (isHot ? 2.1 : Math.min(1.8, 0.75 + Math.log10((a.hits || 1) + 1) * 0.42)) * strokeScale;
        if (a.direction === "outbound" && !isHot) {
          ctx.setLineDash([4 / z, 4 / z]);
        } else {
          ctx.setLineDash([]);
        }
        ctx.stroke();
      }
      ctx.setLineDash([]);

      // 3. Advance & draw animated attack comet pulses along arcs
      for (const p of this.particles) {
        const a = list[p.attackIdx];
        if (!a) continue;
        if (dt > 0) {
          p.t += p.speed * dt;
          if (p.t >= 1) {
            p.t -= 1;
            if (this.ripples.length < 24) {
              this.ripples.push({
                x: a.end.x,
                y: a.end.y,
                color: a.style.head,
                age: 0,
                maxAge: 0.9,
              });
            }
          }
        }

        const tStart = Math.max(0, p.t - p.trail);
        const steps = 10;
        for (let s = 0; s < steps; s++) {
          const f0 = tStart + ((p.t - tStart) * s) / steps;
          const f1 = tStart + ((p.t - tStart) * (s + 1)) / steps;
          const p0 = this._bezierPoint(a.start, a.ctrl, a.end, f0);
          const p1 = this._bezierPoint(a.start, a.ctrl, a.end, f1);
          const alpha = ((s + 1) / steps) * 0.85;
          ctx.beginPath();
          ctx.moveTo(p0.x, p0.y);
          ctx.lineTo(p1.x, p1.y);
          ctx.strokeStyle = a.style.head;
          ctx.globalAlpha = alpha;
          ctx.lineWidth = (1.2 + ((s + 1) / steps) * 1.6) * strokeScale;
          ctx.stroke();
        }
        ctx.globalAlpha = 1;

        // Bright glowing comet head
        const head = this._bezierPoint(a.start, a.ctrl, a.end, p.t);
        ctx.beginPath();
        ctx.arc(head.x, head.y, 4.6 / z, 0, Math.PI * 2);
        ctx.fillStyle = a.style.head;
        ctx.globalAlpha = 0.28;
        ctx.fill();

        ctx.beginPath();
        ctx.arc(head.x, head.y, 2.1 / z, 0, Math.PI * 2);
        ctx.fillStyle = "#ffffff";
        ctx.globalAlpha = 0.95;
        ctx.fill();
        ctx.globalAlpha = 1;
      }

      // 4. Expanding impact ripples
      for (let i = this.ripples.length - 1; i >= 0; i--) {
        const rp = this.ripples[i];
        if (dt > 0) rp.age += dt;
        if (rp.age >= rp.maxAge) {
          this.ripples.splice(i, 1);
          continue;
        }
        const prog = rp.age / rp.maxAge;
        ctx.beginPath();
        ctx.arc(rp.x, rp.y, (4 + prog * 18) / z, 0, Math.PI * 2);
        ctx.strokeStyle = rp.color;
        ctx.globalAlpha = (1 - prog) * 0.55;
        ctx.lineWidth = 1.4 / z;
        ctx.stroke();
        ctx.globalAlpha = 1;
      }
      ctx.restore();

      // 5. Attack origin dots (drawn in crisp unscaled screen space)
      const pulse = 0.5 + 0.5 * Math.sin(now / 420);
      for (const a of list) {
        const isHot = activeIp && a.ip === activeIp;
        const pt = this.worldToScreen(a.originPt);
        if (pt.x < -20 || pt.x > w + 20 || pt.y < -20 || pt.y > h + 20) continue;
        const r = isHot ? a.radius + 2.2 : a.radius;

        // Soft outer halo
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, r + 3.2 + (isHot ? 2.5 : pulse * 1.4), 0, Math.PI * 2);
        ctx.fillStyle = a.style.node;
        ctx.globalAlpha = isHot ? 0.35 : 0.16;
        ctx.fill();

        // Core dot
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, r, 0, Math.PI * 2);
        ctx.fillStyle = isHot ? "#ffffff" : a.style.node;
        ctx.globalAlpha = 0.95;
        ctx.fill();

        if (isHot) {
          ctx.lineWidth = 1.8;
          ctx.strokeStyle = a.style.head;
          ctx.stroke();
        }
        ctx.globalAlpha = 1;
      }

      // 6. Your Home / Flint 3 Beacon (screen space so label stays razor sharp)
      if (this._homePt) {
        const hp = this.worldToScreen(this._homePt);
        if (hp.x >= -40 && hp.x <= w + 40 && hp.y >= -40 && hp.y <= h + 40) {
          const sonar = (now % 2400) / 2400;

          // Radar ring
          ctx.beginPath();
          ctx.arc(hp.x, hp.y, 6 + sonar * 24, 0, Math.PI * 2);
          ctx.strokeStyle = "#22c55e";
          ctx.globalAlpha = (1 - sonar) * 0.55;
          ctx.lineWidth = 1.5;
          ctx.stroke();

          // Halo
          ctx.beginPath();
          ctx.arc(hp.x, hp.y, this.hoveredHome ? 12 : 9.5, 0, Math.PI * 2);
          ctx.fillStyle = "rgba(34, 197, 94, 0.24)";
          ctx.globalAlpha = 1;
          ctx.fill();

          // Center dot
          ctx.beginPath();
          ctx.arc(hp.x, hp.y, 4.6, 0, Math.PI * 2);
          ctx.fillStyle = "#22c55e";
          ctx.fill();
          ctx.lineWidth = 1.8;
          ctx.strokeStyle = "#ecfdf5";
          ctx.stroke();

          // Label badge next to home marker
          const homeLabel = (this.home && this.home.label) ? `Flint 3 · ${this.home.label}` : "Flint 3 (Home)";
          ctx.font = '600 11px -apple-system, BlinkMacSystemFont, "Inter", sans-serif';
          const tw = ctx.measureText(homeLabel).width;
          const bx = hp.x + 12 + tw + 12 > w ? hp.x - tw - 22 : hp.x + 11;
          const by = Math.max(10, Math.min(h - 24, hp.y - 10));

          ctx.fillStyle = "rgba(11, 16, 27, 0.86)";
          ctx.strokeStyle = "rgba(34, 197, 94, 0.55)";
          ctx.lineWidth = 1;
          this._roundRect(ctx, bx, by, tw + 12, 20, 6);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = "#86efac";
          ctx.fillText(homeLabel, bx + 6, by + 13.5);
        }
      }

      ctx.restore();
    }

    _roundRect(ctx, x, y, w, h, r) {
      ctx.beginPath();
      ctx.moveTo(x + r, y);
      ctx.arcTo(x + w, y, x + w, y + h, r);
      ctx.arcTo(x + w, y + h, x, y + h, r);
      ctx.arcTo(x, y + h, x, y, r);
      ctx.arcTo(x, y, x + w, y, r);
      ctx.closePath();
    }

    _onMouseMove(e) {
      if (this.isDragging) return;
      const rect = this.canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;

      // Check home marker first (in screen space)
      if (this._homePt) {
        const hp = this.worldToScreen(this._homePt);
        if (Math.hypot(mx - hp.x, my - hp.y) <= 13) {
          this.hoveredHome = true;
          this.hoveredAttack = null;
          this.canvas.style.cursor = "pointer";
          this._showHomeTooltip(mx, my);
          return;
        }
      }
      this.hoveredHome = false;

      // Find nearest attack origin node within 14px in screen space
      let nearest = null;
      let bestDist = 14;
      for (const a of this._projectedAttacks || []) {
        const pt = this.worldToScreen(a.originPt);
        const d = Math.hypot(mx - pt.x, my - pt.y);
        if (d < bestDist) {
          bestDist = d;
          nearest = a;
        }
      }

      this.hoveredAttack = nearest;
      this.canvas.style.cursor = nearest ? "pointer" : (this.zoom > 1 ? "grab" : "default");
      if (nearest) {
        this._showAttackTooltip(nearest, mx, my);
      } else {
        this._hideTooltip();
      }
    }

    _positionTooltip(mx, my) {
      const tip = this.tooltip;
      if (!tip) return;
      tip.classList.remove("hidden");
      const tw = tip.offsetWidth || 240;
      const th = tip.offsetHeight || 100;
      const left = mx + 14 + tw > this.width ? Math.max(8, mx - tw - 14) : mx + 14;
      const top = my + 14 + th > this.height ? Math.max(8, my - th - 14) : my + 14;
      tip.style.left = `${left}px`;
      tip.style.top = `${top}px`;
    }

    _showHomeTooltip(mx, my) {
      if (!this.tooltip) return;
      const h = this.home || {};
      const escFn = window.esc || (s => String(s ?? ""));
      this.tooltip.innerHTML = `
        <div class="map-tip-title"><span class="pill ok">Your Location</span> ${escFn(h.label || "Home Router")}</div>
        <div class="map-tip-row"><span>WAN IP</span><code>${escFn(h.ip || "Not detected")}</code></div>
        ${h.isp ? `<div class="map-tip-row"><span>ISP</span><span>${escFn(h.isp)}</span></div>` : ""}
        <div class="map-tip-row"><span>Coords</span><code>${Number(h.lat || 0).toFixed(2)}, ${Number(h.lon || 0).toFixed(2)}</code></div>
      `;
      this._positionTooltip(mx, my);
    }

    _showAttackTooltip(a, mx, my) {
      if (!this.tooltip) return;
      const escFn = window.esc || (s => String(s ?? ""));
      const loc = [a.city, a.country].filter(Boolean).join(", ") || "Unknown";
      const ports = (a.ports || []).length ? a.ports.slice(0, 6).join(", ") : "—";
      const feeds = (a.feeds || []).length ? a.feeds.join(", ") : "";
      const lan = (a.lan_devices || []).length ? a.lan_devices.join(", ") : "";
      const fmtDt = window.fmtDateTime || (s => String(s || "—"));
      const lastSeen = a.last_ts ? fmtDt(a.last_ts) : "";
      const firstSeen = (a.first_ts && a.first_ts !== a.last_ts) ? fmtDt(a.first_ts) : "";
      this.tooltip.innerHTML = `
        <div class="map-tip-title">
          <code>${escFn(a.ip)}</code>
          <span class="pill ${a.style.pill}">${escFn(a.style.label)}</span>
        </div>
        <div class="map-tip-row"><span>Origin</span><strong>${escFn(loc)}</strong></div>
        ${a.isp ? `<div class="map-tip-row"><span>ISP / Org</span><span>${escFn(a.isp)}</span></div>` : ""}
        <div class="map-tip-row"><span>Blocked Hits</span><strong>${(a.hits || 0).toLocaleString()}</strong></div>
        ${lastSeen ? `<div class="map-tip-row"><span>Last Seen</span><code>${escFn(lastSeen)}</code></div>` : ""}
        ${firstSeen ? `<div class="map-tip-row"><span>First Seen</span><code>${escFn(firstSeen)}</code></div>` : ""}
        <div class="map-tip-row"><span>Target Ports</span><code>${escFn(ports)}</code></div>
        ${lan ? `<div class="map-tip-row"><span>LAN Device</span><span>${escFn(lan)}</span></div>` : ""}
        ${feeds ? `<div class="map-tip-row"><span>Threat Feed</span><span>${escFn(feeds)}</span></div>` : ""}
      `;
      this._positionTooltip(mx, my);
    }

    _hideTooltip() {
      if (this.tooltip) this.tooltip.classList.add("hidden");
    }
  }

  window.AttackMapRenderer = AttackMapRenderer;
})();
