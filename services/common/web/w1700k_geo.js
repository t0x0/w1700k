// SPDX-License-Identifier: MIT
/*
 * W1700K Offline Self-Contained Geospatial Map & GIS Export Module (T2-14).
 * Shared by droneid, sigwatch, and gps SPAs (inlined at build time; 0 B NAND tiles).
 * Supports interactive Web-Mercator / Equirectangular canvas rendering, client-side
 * GeoJSON & image basemap loading (cached in IndexedDB), and GeoJSON / KML / WigleCSV export.
 */
(function (root) {
  'use strict';

  const MAX_LAT = 85.05112878;
  const EARTH_R = 6378137.0;
  const RAD = Math.PI / 180.0;
  const DEG = 180.0 / Math.PI;
  const IDB_NAME = 'w1700k_offline_maps_v1';
  const IDB_STORE = 'layers';
  const IDB_KEY = 'active_basemap';
  const MAX_BASEMAP_BYTES = 8 * 1024 * 1024;

  function clampLat(lat) {
    return Math.max(-MAX_LAT, Math.min(MAX_LAT, lat));
  }

  function validCoord(lat, lon, allowZero) {
    if (typeof lat !== 'number' || typeof lon !== 'number') return false;
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) return false;
    if (Math.abs(lat) > 90 || Math.abs(lon) > 180) return false;
    if (!allowZero && lat === 0 && lon === 0) return false;
    return true;
  }

  function latLonToWorld(lat, lon, proj) {
    const x = (lon + 180.0) / 360.0;
    if (proj === 'equirect') {
      return [x, (90.0 - Math.max(-90, Math.min(90, lat))) / 180.0];
    }
    const r = clampLat(lat) * RAD;
    const y = (1.0 - Math.log(Math.tan(r) + 1.0 / Math.cos(r)) / Math.PI) * 0.5;
    return [x, y];
  }

  function worldToLatLon(wx, wy, proj) {
    const lon = Math.max(-180, Math.min(180, wx * 360.0 - 180.0));
    if (proj === 'equirect') {
      return { lat: Math.max(-90, Math.min(90, 90.0 - wy * 180.0)), lon };
    }
    const n = Math.PI - 2.0 * Math.PI * Math.max(0, Math.min(1, wy));
    const lat = DEG * Math.atan(0.5 * (Math.exp(n) - Math.exp(-n)));
    return { lat: clampLat(lat), lon };
  }

  function haversineMeters(lat1, lon1, lat2, lon2) {
    const dLat = (lat2 - lat1) * RAD;
    const dLon = (lon2 - lon1) * RAD;
    const a = Math.sin(dLat * 0.5) ** 2 +
      Math.cos(lat1 * RAD) * Math.cos(lat2 * RAD) * (Math.sin(dLon * 0.5) ** 2);
    return 2.0 * EARTH_R * Math.atan2(Math.sqrt(a), Math.sqrt(Math.max(0, 1 - a)));
  }

  function metersPerPixel(lat, zoom) {
    const c = Math.max(0.05, Math.cos(clampLat(lat) * RAD));
    return (156543.03392 * c) / Math.pow(2, zoom);
  }

  function niceStep(v) {
    if (!Number.isFinite(v) || v <= 0) return 1;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    const f = v / p;
    if (f <= 1.5) return p;
    if (f <= 3.5) return 2 * p;
    if (f <= 7.5) return 5 * p;
    return 10 * p;
  }

  function fmtDist(m) {
    return m >= 1000 ? ((m / 1000).toFixed(m >= 10000 ? 0 : 1) + ' km') : (Math.round(m) + ' m');
  }

  /* ---- Escaping & Standards-Compliant GIS Exporters ---- */

  function escapeXml(val) {
    return String(val == null ? '' : val)
      .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&apos;');
  }

  function csvCell(val) {
    const s = String(val == null ? '' : val);
    if (/[",\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function fmtIsoTime(ts) {
    const d = ts ? new Date(ts) : new Date();
    if (Number.isNaN(d.getTime())) return '1970-01-01 00:00:00';
    return d.toISOString().replace('T', ' ').slice(0, 19);
  }

  function formatWigleAuth(sec, isBle) {
    if (isBle) return '[BLE]';
    const u = String(sec || '').toUpperCase();
    if (!u || u === 'OPEN') return '[ESS]';
    if (u.includes('WPA3') && u.includes('TRANSITION')) return '[WPA2-PSK-CCMP][WPA3-SAE-CCMP][ESS]';
    if (u.includes('WPA3')) return '[WPA3-SAE-CCMP][ESS]';
    if (u.includes('OWE')) return '[OWE][ESS]';
    if (u.includes('WPA2')) return '[WPA2-PSK-CCMP][ESS]';
    if (u.includes('WPA1') || u.includes('TKIP')) return '[WPA-PSK-TKIP][ESS]';
    if (u.includes('WEP')) return '[WEP][ESS]';
    return '[' + u.replace(/[\[\],\r\n]/g, '') + '][ESS]';
  }

  function toGeoJSON(features, meta) {
    const out = [];
    (features || []).forEach((f) => {
      if (!f) return;
      const props = Object.assign({}, f.properties || {});
      if (f.name != null && props.name == null) props.name = String(f.name);
      if (f.kind != null && props.kind == null) props.kind = String(f.kind);
      if (f.type === 'track') {
        const coords = [];
        (f.points || []).forEach((pt) => {
          const lat = Number(pt[0]), lon = Number(pt[1]);
          if (!validCoord(lat, lon, true)) return;
          const c = [Number(lon.toFixed(7)), Number(lat.toFixed(7))];
          if (pt.length >= 3 && Number.isFinite(Number(pt[2]))) c.push(Number(Number(pt[2]).toFixed(2)));
          coords.push(c);
        });
        if (coords.length >= 2) {
          out.push({ type: 'Feature', geometry: { type: 'LineString', coordinates: coords }, properties: props });
        }
      } else {
        const lat = Number(f.lat), lon = Number(f.lon);
        if (!validCoord(lat, lon, true)) return;
        const c = [Number(lon.toFixed(7)), Number(lat.toFixed(7))];
        if (f.alt != null && Number.isFinite(Number(f.alt))) c.push(Number(Number(f.alt).toFixed(2)));
        out.push({ type: 'Feature', geometry: { type: 'Point', coordinates: c }, properties: props });
      }
    });
    const doc = { type: 'FeatureCollection', features: out };
    if (meta && typeof meta === 'object') doc.metadata = meta;
    return JSON.stringify(doc, null, 2) + '\n';
  }

  function toKML(features, docName) {
    const styles = [
      ['drone', 'ffffa658'], ['pilot', 'ff2299d2'], ['home', 'ff50b93f'],
      ['rx', 'ff50b93f'], ['wifi', 'ffffa658'], ['ble', 'ffff8cbc'],
      ['alert', 'ff4951f8'], ['track', 'ff70c8ff']
    ];
    const kmlNs = 'http' + '://www.opengis.net/kml/2.2';
    const parts = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<kml xmlns="' + kmlNs + '">',
      '<Document>',
      '  <name>' + escapeXml(docName || 'W1700K Export') + '</name>'
    ];
    styles.forEach(([id, col]) => {
      parts.push(
        '  <Style id="st-' + id + '"><LineStyle><color>' + col +
        '</color><width>2.5</width></LineStyle><LabelStyle><color>' + col +
        '</color></LabelStyle></Style>'
      );
    });
    (features || []).forEach((f) => {
      if (!f) return;
      const nm = escapeXml(f.name || f.kind || 'Target');
      const props = f.properties || {};
      const desc = escapeXml(f.description || Object.entries(props).map(([k, v]) => k + ': ' + v).join('; '));
      const styleId = styles.some(([id]) => id === f.kind) ? ('#st-' + f.kind) : '#st-track';
      let ext = '';
      const keys = Object.keys(props);
      if (keys.length) {
        ext = '<ExtendedData>' + keys.map((k) =>
          '<Data name="' + escapeXml(k) + '"><value>' + escapeXml(props[k]) + '</value></Data>'
        ).join('') + '</ExtendedData>';
      }
      if (f.type === 'track') {
        const coords = [];
        (f.points || []).forEach((pt) => {
          const lat = Number(pt[0]), lon = Number(pt[1]);
          if (!validCoord(lat, lon, true)) return;
          const alt = (pt.length >= 3 && Number.isFinite(Number(pt[2]))) ? Number(pt[2]).toFixed(1) : '0';
          coords.push(lon.toFixed(7) + ',' + lat.toFixed(7) + ',' + alt);
        });
        if (coords.length >= 2) {
          parts.push(
            '  <Placemark><name>' + nm + '</name><description>' + desc + '</description>' +
            '<styleUrl>' + styleId + '</styleUrl>' + ext +
            '<LineString><tessellate>1</tessellate><coordinates>' + coords.join(' ') +
            '</coordinates></LineString></Placemark>'
          );
        }
      } else {
        const lat = Number(f.lat), lon = Number(f.lon);
        if (!validCoord(lat, lon, true)) return;
        const hasAlt = f.alt != null && Number.isFinite(Number(f.alt));
        const alt = hasAlt ? Number(f.alt).toFixed(1) : '0';
        const mode = hasAlt ? 'absolute' : 'clampToGround';
        parts.push(
          '  <Placemark><name>' + nm + '</name><description>' + desc + '</description>' +
          '<styleUrl>' + styleId + '</styleUrl>' + ext +
          '<Point><altitudeMode>' + mode + '</altitudeMode><coordinates>' +
          lon.toFixed(7) + ',' + lat.toFixed(7) + ',' + alt + '</coordinates></Point></Placemark>'
        );
      }
    });
    parts.push('</Document>', '</kml>', '');
    return parts.join('\n');
  }

  function toWigleCSV(rows, opts) {
    const o = opts || {};
    const pre = [
      'WigleWifi-1.4',
      'appRelease=' + String(o.appRelease || 'w1700k').replace(/[,\r\n]/g, ''),
      'model=W1700K', 'release=1.0', 'device=w1700k-sdr',
      'display=web', 'board=AN7581', 'brand=W1700K'
    ].join(',');
    const hdr = 'MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,Type';
    const lines = [pre, hdr];
    (rows || []).forEach((r) => {
      if (!r) return;
      const isBle = String(r.type || '').toUpperCase() === 'BLE';
      const latOk = validCoord(Number(r.lat), Number(r.lon), false);
      const lat = latOk ? Number(r.lat).toFixed(6) : '0';
      const lon = latOk ? Number(r.lon).toFixed(6) : '0';
      const alt = (latOk && Number.isFinite(Number(r.alt))) ? Number(r.alt).toFixed(1) : '0';
      const acc = (latOk && Number.isFinite(Number(r.accuracy))) ? Number(r.accuracy).toFixed(1) : '0';
      const ch = Number.isFinite(Number(r.channel)) ? Math.round(Number(r.channel)) : 0;
      const rssi = Number.isFinite(Number(r.rssi)) ? Math.round(Number(r.rssi)) : -100;
      const cols = [
        r.mac || '00:00:00:00:00:00',
        r.ssid == null ? '' : String(r.ssid),
        r.authMode || formatWigleAuth(r.security, isBle),
        r.firstSeen || fmtIsoTime(r.ts),
        String(ch),
        String(rssi),
        lat, lon, alt, acc,
        isBle ? 'BLE' : 'WIFI'
      ];
      lines.push(cols.map(csvCell).join(','));
    });
    return lines.join('\r\n') + '\r\n';
  }

  function downloadText(filename, mime, text) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  /* ---- Basemap GeoJSON Parser & IndexedDB Cache (0 B NAND) ---- */

  function geojsonBounds(gj) {
    let minLon = Infinity, minLat = Infinity, maxLon = -Infinity, maxLat = -Infinity;
    function walk(c) {
      if (!Array.isArray(c) || !c.length) return;
      if (typeof c[0] === 'number' && typeof c[1] === 'number') {
        if (validCoord(c[1], c[0], true)) {
          if (c[0] < minLon) minLon = c[0];
          if (c[0] > maxLon) maxLon = c[0];
          if (c[1] < minLat) minLat = c[1];
          if (c[1] > maxLat) maxLat = c[1];
        }
        return;
      }
      for (let i = 0; i < c.length; i++) walk(c[i]);
    }
    function visit(g) {
      if (!g || typeof g !== 'object') return;
      if (g.type === 'FeatureCollection' && Array.isArray(g.features)) g.features.forEach(visit);
      else if (g.type === 'Feature') visit(g.geometry);
      else if (g.type === 'GeometryCollection' && Array.isArray(g.geometries)) g.geometries.forEach(visit);
      else if (g.coordinates) walk(g.coordinates);
    }
    visit(gj);
    if (!Number.isFinite(minLon)) return null;
    return [minLon, minLat, maxLon, maxLat];
  }

  function openIdb() {
    return new Promise((resolve, reject) => {
      if (typeof indexedDB === 'undefined') return reject(new Error('IndexedDB unavailable'));
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(IDB_STORE)) req.result.createObjectStore(IDB_STORE);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  const BasemapStore = {
    async load() {
      try {
        const db = await openIdb();
        return await new Promise((resolve) => {
          const tx = db.transaction(IDB_STORE, 'readonly');
          const req = tx.objectStore(IDB_STORE).get(IDB_KEY);
          req.onsuccess = () => resolve(req.result || null);
          req.onerror = () => resolve(null);
        });
      } catch (_) { return null; }
    },
    async save(layer) {
      try {
        const db = await openIdb();
        await new Promise((resolve, reject) => {
          const tx = db.transaction(IDB_STORE, 'readwrite');
          tx.objectStore(IDB_STORE).put(layer, IDB_KEY);
          tx.oncomplete = resolve;
          tx.onerror = () => reject(tx.error);
        });
      } catch (_) {}
    },
    async clear() {
      try {
        const db = await openIdb();
        await new Promise((resolve) => {
          const tx = db.transaction(IDB_STORE, 'readwrite');
          tx.objectStore(IDB_STORE).delete(IDB_KEY);
          tx.oncomplete = resolve;
          tx.onerror = resolve;
        });
      } catch (_) {}
    }
  };

  /* ---- Interactive Offline Canvas Geospatial Map Renderer ---- */

  class OfflineMap {
    constructor(canvas, opts) {
      this.canvas = canvas;
      this.opts = opts || {};
      this.proj = (opts && opts.projection) || 'mercator';
      this.centerLat = (opts && Number.isFinite(opts.lat)) ? opts.lat : 0.0;
      this.centerLon = (opts && Number.isFinite(opts.lon)) ? opts.lon : 0.0;
      this.zoom = (opts && Number.isFinite(opts.zoom)) ? opts.zoom : 15;
      this.userMoved = false;
      this.hasFix = false;
      this.rx = null;
      this.markers = [];
      this.tracks = [];
      this.basemap = null;
      this.basemapImg = null;
      this.hoverInfo = null;
      this.dragging = false;
      this.dragX = 0;
      this.dragY = 0;
      if (canvas) this._bindEvents();
      this._restoreBasemap();
    }

    _bindEvents() {
      const cv = this.canvas;
      cv.style.cursor = 'grab';
      cv.addEventListener('mousedown', (ev) => {
        this.dragging = true;
        this.dragX = ev.clientX;
        this.dragY = ev.clientY;
        cv.style.cursor = 'grabbing';
      });
      window.addEventListener('mouseup', () => {
        if (this.dragging) { this.dragging = false; cv.style.cursor = 'grab'; }
      });
      cv.addEventListener('mousemove', (ev) => {
        const rect = cv.getBoundingClientRect();
        if (this.dragging) {
          const dx = ev.clientX - this.dragX;
          const dy = ev.clientY - this.dragY;
          this.dragX = ev.clientX;
          this.dragY = ev.clientY;
          const scale = 256 * Math.pow(2, this.zoom);
          const [wx, wy] = latLonToWorld(this.centerLat, this.centerLon, this.proj);
          const ll = worldToLatLon(wx - dx / scale, wy - dy / scale, this.proj);
          this.centerLat = ll.lat;
          this.centerLon = ll.lon;
          this.userMoved = true;
          this.render();
          return;
        }
        const mx = ev.clientX - rect.left;
        const my = ev.clientY - rect.top;
        const ll = this.xyToLatLon(mx, my, rect.width || 600, rect.height || 260);
        this.hoverInfo = ll;
        if (typeof this.opts.onHover === 'function') this.opts.onHover(ll);
      });
      cv.addEventListener('mouseleave', () => {
        this.hoverInfo = null;
        if (typeof this.opts.onHover === 'function') this.opts.onHover(null);
      });
      cv.addEventListener('wheel', (ev) => {
        ev.preventDefault();
        this.setZoom(this.zoom + (ev.deltaY < 0 ? 0.6 : -0.6));
      }, { passive: false });
      window.addEventListener('resize', () => { this.render(); });
    }

    async _restoreBasemap() {
      const saved = await BasemapStore.load();
      if (saved) this._applyBasemap(saved);
    }

    _applyBasemap(layer) {
      this.basemap = layer;
      this.basemapImg = null;
      if (layer && layer.kind === 'image' && layer.dataUrl && typeof Image !== 'undefined') {
        const img = new Image();
        img.onload = () => { this.basemapImg = img; this.render(); };
        img.src = layer.dataUrl;
      }
      if (typeof this.opts.onBasemap === 'function') this.opts.onBasemap(layer);
      this.render();
    }

    async loadFile(file) {
      if (!file) return 'No file selected';
      if (file.size > MAX_BASEMAP_BYTES) return 'Basemap exceeds 8 MiB client limit';
      const name = String(file.name || 'basemap');
      if (file.type && file.type.startsWith('image/')) {
        const dataUrl = await new Promise((resolve, reject) => {
          const fr = new FileReader();
          fr.onload = () => resolve(fr.result);
          fr.onerror = () => reject(fr.error);
          fr.readAsDataURL(file);
        });
        const lat = this.hasFix ? this.centerLat : 0;
        const lon = this.hasFix ? this.centerLon : 0;
        const dLat = 0.018, dLon = 0.018 / Math.max(0.2, Math.cos(lat * RAD));
        const layer = {
          kind: 'image', name, dataUrl,
          bounds: [lon - dLon, lat - dLat, lon + dLon, lat + dLat]
        };
        await BasemapStore.save(layer);
        this._applyBasemap(layer);
        return 'Loaded image basemap: ' + name;
      }
      const txt = await file.text();
      let gj;
      try { gj = JSON.parse(txt); } catch (_) { return 'Invalid GeoJSON file'; }
      const bounds = geojsonBounds(gj);
      if (!bounds) return 'GeoJSON contains no valid coordinates';
      const layer = { kind: 'geojson', name, data: gj, bounds };
      await BasemapStore.save(layer);
      this._applyBasemap(layer);
      if (!this.hasFix) this.fitBounds(bounds);
      return 'Loaded GeoJSON basemap: ' + name;
    }

    async clearBasemap() {
      await BasemapStore.clear();
      this._applyBasemap(null);
    }

    setZoom(z) {
      this.zoom = Math.max(1, Math.min(20, z));
      this.userMoved = true;
      this.render();
    }

    toggleProjection() {
      this.proj = this.proj === 'mercator' ? 'equirect' : 'mercator';
      this.render();
      return this.proj;
    }

    setData(data) {
      const d = data || {};
      this.rx = (d.rx && validCoord(d.rx.lat, d.rx.lon, false)) ? d.rx : null;
      this.markers = (d.markers || []).filter((m) => m && validCoord(m.lat, m.lon, false));
      this.tracks = d.tracks || [];
      if (!this.userMoved) {
        if (this.rx) {
          this.centerLat = this.rx.lat;
          this.centerLon = this.rx.lon;
          this.hasFix = true;
        } else if (this.markers.length) {
          this.centerLat = this.markers[0].lat;
          this.centerLon = this.markers[0].lon;
          this.hasFix = true;
        }
      }
      this.render();
    }

    fitBounds(b) {
      if (!b || b.length < 4) return;
      this.centerLon = 0.5 * (b[0] + b[2]);
      this.centerLat = 0.5 * (b[1] + b[3]);
      const span = Math.max(1e-4, Math.max(b[2] - b[0], b[3] - b[1]));
      this.zoom = Math.max(2, Math.min(18, Math.log2(360 / span) - 1.0));
      this.hasFix = true;
      this.userMoved = false;
      this.render();
    }

    fitData() {
      const pts = [];
      if (this.rx) pts.push([this.rx.lat, this.rx.lon]);
      this.markers.forEach((m) => pts.push([m.lat, m.lon]));
      this.tracks.forEach((t) => (t.points || []).forEach((p) => {
        if (validCoord(p[0], p[1], false)) pts.push([p[0], p[1]]);
      }));
      if (!pts.length) {
        if (this.basemap && this.basemap.bounds) this.fitBounds(this.basemap.bounds);
        return;
      }
      if (pts.length === 1) {
        this.centerLat = pts[0][0];
        this.centerLon = pts[0][1];
        this.zoom = 15;
        this.userMoved = false;
        this.hasFix = true;
        this.render();
        return;
      }
      let minLat = 90, maxLat = -90, minLon = 180, maxLon = -180;
      pts.forEach(([la, lo]) => {
        if (la < minLat) minLat = la;
        if (la > maxLat) maxLat = la;
        if (lo < minLon) minLon = lo;
        if (lo > maxLon) maxLon = lo;
      });
      this.fitBounds([minLon, minLat, maxLon, maxLat]);
    }

    latLonToXY(lat, lon, w, h) {
      const scale = 256 * Math.pow(2, this.zoom);
      const [cx, cy] = latLonToWorld(this.centerLat, this.centerLon, this.proj);
      const [wx, wy] = latLonToWorld(lat, lon, this.proj);
      return [w * 0.5 + (wx - cx) * scale, h * 0.5 + (wy - cy) * scale];
    }

    xyToLatLon(x, y, w, h) {
      const scale = 256 * Math.pow(2, this.zoom);
      const [cx, cy] = latLonToWorld(this.centerLat, this.centerLon, this.proj);
      return worldToLatLon(cx + (x - w * 0.5) / scale, cy + (y - h * 0.5) / scale, this.proj);
    }

    _drawGeoJSON(ctx, gj, w, h) {
      const drawRing = (ring, close) => {
        if (!Array.isArray(ring) || ring.length < 2) return;
        ctx.beginPath();
        for (let i = 0; i < ring.length; i++) {
          const [x, y] = this.latLonToXY(ring[i][1], ring[i][0], w, h);
          if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }
        if (close) { ctx.closePath(); ctx.fill(); }
        ctx.stroke();
      };
      const drawGeom = (g) => {
        if (!g || typeof g !== 'object') return;
        if (g.type === 'FeatureCollection' && Array.isArray(g.features)) g.features.forEach(drawGeom);
        else if (g.type === 'Feature') drawGeom(g.geometry);
        else if (g.type === 'GeometryCollection' && Array.isArray(g.geometries)) g.geometries.forEach(drawGeom);
        else if (g.type === 'Polygon') {
          ctx.fillStyle = 'rgba(56,189,248,0.08)';
          ctx.strokeStyle = 'rgba(125,211,252,0.35)';
          ctx.lineWidth = 1;
          (g.coordinates || []).forEach((r) => drawRing(r, true));
        } else if (g.type === 'MultiPolygon') {
          ctx.fillStyle = 'rgba(56,189,248,0.08)';
          ctx.strokeStyle = 'rgba(125,211,252,0.35)';
          ctx.lineWidth = 1;
          (g.coordinates || []).forEach((poly) => (poly || []).forEach((r) => drawRing(r, true)));
        } else if (g.type === 'LineString') {
          ctx.strokeStyle = 'rgba(139,148,158,0.45)';
          ctx.lineWidth = 1.2;
          drawRing(g.coordinates, false);
        } else if (g.type === 'MultiLineString') {
          ctx.strokeStyle = 'rgba(139,148,158,0.45)';
          ctx.lineWidth = 1.2;
          (g.coordinates || []).forEach((l) => drawRing(l, false));
        } else if (g.type === 'Point' && Array.isArray(g.coordinates)) {
          const [x, y] = this.latLonToXY(g.coordinates[1], g.coordinates[0], w, h);
          ctx.fillStyle = 'rgba(139,148,158,0.65)';
          ctx.beginPath(); ctx.arc(x, y, 2.5, 0, Math.PI * 2); ctx.fill();
        }
      };
      drawGeom(gj);
    }

    render() {
      const cv = this.canvas;
      if (!cv) return;
      const rect = cv.getBoundingClientRect();
      const w = Math.max(280, Math.floor(rect.width || cv.width || 600));
      const h = Math.max(180, Math.floor(rect.height || cv.height || 260));
      const dpr = Math.min(typeof window !== 'undefined' ? (window.devicePixelRatio || 1) : 1, 2);
      if (cv.width !== Math.floor(w * dpr) || cv.height !== Math.floor(h * dpr)) {
        cv.width = Math.floor(w * dpr);
        cv.height = Math.floor(h * dpr);
      }
      const ctx = cv.getContext('2d');
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.fillStyle = '#090c10';
      ctx.fillRect(0, 0, w, h);

      /* 1. Optional local basemap (IndexedDB image or GeoJSON vector) */
      if (this.basemap) {
        if (this.basemap.kind === 'image' && this.basemapImg && this.basemap.bounds) {
          const b = this.basemap.bounds;
          const [x0, y0] = this.latLonToXY(b[3], b[0], w, h);
          const [x1, y1] = this.latLonToXY(b[1], b[2], w, h);
          ctx.save();
          ctx.globalAlpha = 0.72;
          ctx.drawImage(this.basemapImg, x0, y0, x1 - x0, y1 - y0);
          ctx.restore();
        } else if (this.basemap.kind === 'geojson' && this.basemap.data) {
          this._drawGeoJSON(ctx, this.basemap.data, w, h);
        }
      }

      /* 2. Graticule (lat/lon lines) */
      const tl = this.xyToLatLon(0, 0, w, h);
      const br = this.xyToLatLon(w, h, w, h);
      const lonSpan = Math.max(1e-5, Math.abs(br.lon - tl.lon));
      const latSpan = Math.max(1e-5, Math.abs(tl.lat - br.lat));
      const stepDeg = niceStep(Math.max(lonSpan, latSpan) / 5);
      const dec = stepDeg < 0.01 ? 4 : (stepDeg < 0.1 ? 3 : (stepDeg < 1 ? 2 : 1));

      ctx.strokeStyle = 'rgba(48,54,61,0.55)';
      ctx.fillStyle = '#6e7681';
      ctx.lineWidth = 1;
      ctx.font = '10px ui-monospace,monospace';
      const lonStart = Math.floor(Math.min(tl.lon, br.lon) / stepDeg) * stepDeg;
      const lonEnd = Math.max(tl.lon, br.lon);
      for (let lo = lonStart, guard = 0; lo <= lonEnd && guard < 40; lo += stepDeg, guard++) {
        const [x] = this.latLonToXY(this.centerLat, lo, w, h);
        if (x < 0 || x > w) continue;
        ctx.beginPath(); ctx.moveTo(x + 0.5, 0); ctx.lineTo(x + 0.5, h); ctx.stroke();
        ctx.fillText(lo.toFixed(dec) + '°', x + 3, h - 5);
      }
      const latStart = Math.floor(Math.min(tl.lat, br.lat) / stepDeg) * stepDeg;
      const latEnd = Math.max(tl.lat, br.lat);
      for (let la = latStart, guard = 0; la <= latEnd && guard < 40; la += stepDeg, guard++) {
        const [, y] = this.latLonToXY(la, this.centerLon, w, h);
        if (y < 0 || y > h) continue;
        ctx.beginPath(); ctx.moveTo(0, y + 0.5); ctx.lineTo(w, y + 0.5); ctx.stroke();
        ctx.fillText(la.toFixed(dec) + '°', 4, Math.max(12, y - 3));
      }

      /* 3. Concentric Range Rings (graceful radar fallback when no basemap loaded) */
      const mpp = metersPerPixel(this.centerLat, this.zoom);
      const anchor = this.rx || (this.markers.length ? this.markers[0] : null);
      const [ax, ay] = anchor ? this.latLonToXY(anchor.lat, anchor.lon, w, h) : [w * 0.5, h * 0.5];
      const ringM = niceStep(mpp * Math.min(w, h) * 0.16);
      ctx.strokeStyle = this.basemap ? 'rgba(56,189,248,0.22)' : 'rgba(88,166,255,0.28)';
      for (let k = 1; k <= 3; k++) {
        const rPx = (ringM * k) / mpp;
        if (rPx < 12 || rPx > Math.max(w, h) * 1.5) continue;
        ctx.beginPath(); ctx.arc(ax, ay, rPx, 0, Math.PI * 2); ctx.stroke();
        ctx.fillStyle = '#6e7681';
        ctx.fillText(fmtDist(ringM * k), ax + 4, ay - rPx + 11);
      }

      /* 4. Tracks */
      this.tracks.forEach((t) => {
        const pts = (t.points || []).filter((p) => validCoord(p[0], p[1], false));
        if (pts.length < 2) return;
        ctx.save();
        ctx.strokeStyle = t.color || '#58a6ff';
        ctx.lineWidth = t.width || 2;
        if (t.dashed) ctx.setLineDash([5, 4]);
        ctx.beginPath();
        pts.forEach((p, idx) => {
          const [x, y] = this.latLonToXY(p[0], p[1], w, h);
          if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.stroke();
        ctx.restore();
      });

      /* 5. Receiver GPS pin */
      if (this.rx) {
        const [rxX, rxY] = this.latLonToXY(this.rx.lat, this.rx.lon, w, h);
        ctx.strokeStyle = '#3fb950';
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(rxX, rxY, 7, 0, Math.PI * 2);
        ctx.moveTo(rxX - 11, rxY); ctx.lineTo(rxX + 11, rxY);
        ctx.moveTo(rxX, rxY - 11); ctx.lineTo(rxX, rxY + 11);
        ctx.stroke();
        ctx.fillStyle = '#3fb950';
        ctx.fillText(this.rx.label || 'RX', rxX + 10, rxY - 4);
      }

      /* 6. Target markers */
      this.markers.forEach((m) => {
        const [x, y] = this.latLonToXY(m.lat, m.lon, w, h);
        const r = m.radius || 5;
        ctx.fillStyle = m.color || '#58a6ff';
        ctx.strokeStyle = '#0d1117';
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        if (m.shape === 'square') {
          ctx.rect(x - r, y - r, r * 2, r * 2);
        } else if (m.shape === 'triangle') {
          ctx.moveTo(x, y - r - 1); ctx.lineTo(x + r + 1, y + r); ctx.lineTo(x - r - 1, y + r); ctx.closePath();
        } else if (m.shape === 'diamond') {
          ctx.moveTo(x, y - r - 1); ctx.lineTo(x + r + 1, y); ctx.lineTo(x, y + r + 1); ctx.lineTo(x - r - 1, y); ctx.closePath();
        } else {
          ctx.arc(x, y, r, 0, Math.PI * 2);
        }
        ctx.fill();
        ctx.stroke();
        if (m.label) {
          ctx.fillStyle = '#e6edf3';
          ctx.fillText(String(m.label).slice(0, 26), x + r + 4, y + 3);
        }
      });

      /* 7. Empty-state prompt + Scale bar + North indicator + Basemap badge */
      if (!this.hasFix && !this.markers.length && !this.rx) {
        ctx.fillStyle = '#8b949e';
        ctx.font = '12px ui-monospace,monospace';
        ctx.fillText(this.opts.emptyText || 'Waiting for GPS coordinates (load local .geojson/image basemap anytime)...', 12, 22);
      }
      const scaleM = niceStep(mpp * 95);
      const scalePx = Math.max(24, Math.min(140, scaleM / mpp));
      ctx.fillStyle = 'rgba(13,17,23,0.82)';
      ctx.fillRect(10, h - 34, scalePx + 14, 22);
      ctx.strokeStyle = '#e6edf3';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(16, h - 18); ctx.lineTo(16, h - 15); ctx.lineTo(16 + scalePx, h - 15); ctx.lineTo(16 + scalePx, h - 18);
      ctx.stroke();
      ctx.fillStyle = '#e6edf3';
      ctx.font = '10px ui-monospace,monospace';
      ctx.fillText(fmtDist(scaleM), 18, h - 22);

      const badge = (this.basemap ? ('Map: ' + this.basemap.name) : 'Grid') + ' · ' +
        (this.proj === 'mercator' ? 'Merc' : 'Eq') + ' · z' + this.zoom.toFixed(1);
      const bw = ctx.measureText(badge).width + 14;
      ctx.fillStyle = 'rgba(13,17,23,0.82)';
      ctx.fillRect(w - bw - 8, 8, bw, 18);
      ctx.fillStyle = '#8b949e';
      ctx.fillText(badge, w - bw - 1, 20);
      ctx.fillStyle = '#58a6ff';
      ctx.fillText('N▲', w - 24, 40);
    }
  }

  const api = {
    proj: { latLonToWorld, worldToLatLon, haversineMeters, metersPerPixel, validCoord, niceStep, fmtDist },
    escapeXml, csvCell, formatWigleAuth, fmtIsoTime,
    toGeoJSON, toKML, toWigleCSV, downloadText,
    geojsonBounds, BasemapStore, OfflineMap
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.W1700KGeo = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
