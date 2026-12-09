# SPDX-License-Identifier: MIT
"""Automated tests for T2-14 Offline Self-Contained Geospatial Map & GIS Export (GeoJSON/KML/WigleCSV)."""
import csv
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
GEO_JS = ROOT / 'services/common/web/w1700k_geo.js'
SPA_SERVICES = (
    ('droneid', ROOT / 'services/droneid/build.py', ROOT / 'services/droneid/web/index.html',
     ROOT / 'services/droneid/build/host/web_assets.c'),
    ('sigwatch', ROOT / 'services/sigwatch/build.py', ROOT / 'services/sigwatch/web/index.html',
     ROOT / 'services/sigwatch/build/host/web_assets.c'),
    ('gps', ROOT / 'services/gps/build.py', ROOT / 'services/gps/web/index.html',
     ROOT / 'services/gps/build/host/web_assets.c'),
)


def run_node_json(script_body):
    if not shutil.which('node'):
        raise unittest.SkipTest('node not installed')
    out = subprocess.check_output(['node', '-e', script_body], text=True, cwd=str(ROOT))
    return json.loads(out)


def extract_c_asset_html(web_assets_c_path):
    """Decode the byte array from generated web_assets.c back into UTF-8 HTML."""
    txt = Path(web_assets_c_path).read_text(encoding='utf-8')
    m = re.search(r'\{([^}]*)\};', txt, re.S)
    if not m:
        raise AssertionError(f'byte array not found in {web_assets_c_path}')
    raw = bytes(int(h, 16) for h in re.findall(r'0x[0-9a-fA-F]{2}', m.group(1)))
    return raw.decode('utf-8')


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class OfflineGeoExportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for _, build_py, _, _ in SPA_SERVICES:
            subprocess.check_call([sys.executable, str(build_py), 'host'])

    def test_geo_module_hygiene_and_syntax(self):
        """w1700k_geo.js must be syntax-valid, zero-innerHTML, zero-CDN, and compact."""
        src = GEO_JS.read_text(encoding='utf-8')
        self.assertNotIn('innerHTML', src)
        for forbidden in ('https://', 'cdn.', 'unpkg', 'jsdelivr', 'googleapis',
                          'openstreetmap', 'tile.', 'maps.google.com', '<script'):
            self.assertNotIn(forbidden, src, f'forbidden external ref {forbidden!r} in w1700k_geo.js')
        if shutil.which('node'):
            subprocess.check_call(['node', '--check', str(GEO_JS)])

    def test_projection_haversine_and_bounds_math(self):
        """Verify Mercator & Equirectangular projection round-trips, Haversine distance, and GeoJSON bounds."""
        res = run_node_json(f"""
const G = require({json.dumps(str(GEO_JS))});
const pts = [
  [0.0, 0.0],
  [37.0, -122.0],
  [-33.8688, 151.2093],
  [64.1466, -21.9426],
  [85.0, 179.5]
];
const errs = [];
for (const proj of ['mercator', 'equirect']) {{
  for (const [lat, lon] of pts) {{
    const [wx, wy] = G.proj.latLonToWorld(lat, lon, proj);
    const back = G.proj.worldToLatLon(wx, wy, proj);
    errs.push({{ proj, lat, lon, dlat: Math.abs(back.lat - lat), dlon: Math.abs(back.lon - lon) }});
  }}
}}
const d1deg = G.proj.haversineMeters(0.0, 0.0, 1.0, 0.0);
const bounds = G.geojsonBounds({{
  type: 'FeatureCollection',
  features: [
    {{ type: 'Feature', geometry: {{ type: 'Point', coordinates: [-122.5, 37.0] }}, properties: {{}} }},
    {{ type: 'Feature', geometry: {{ type: 'Polygon', coordinates: [[[-122.0, 37.1], [-121.8, 37.1], [-121.8, 37.5], [-122.0, 37.5], [-122.0, 37.1]]] }}, properties: {{}} }}
  ]
}});
const validChecks = {{
  ok: G.proj.validCoord(37.0, -122.0, false),
  nullIslandNo: G.proj.validCoord(0.0, 0.0, false),
  nullIslandAllow: G.proj.validCoord(0.0, 0.0, true),
  nanNo: G.proj.validCoord(NaN, -122.0, true),
  oobLat: G.proj.validCoord(91.0, 0.0, true),
  oobLon: G.proj.validCoord(0.0, 181.0, true),
}};
console.log(JSON.stringify({{ errs, d1deg, bounds, validChecks }}));
""")
        for e in res['errs']:
            self.assertLess(e['dlat'], 1e-6, f'lat error too large: {e}')
            self.assertLess(e['dlon'], 1e-6, f'lon error too large: {e}')
        # 1 degree of latitude on WGS-84 sphere ~111,319.5 m
        self.assertAlmostEqual(res['d1deg'], 111319.5, delta=500.0)
        self.assertEqual(res['bounds'], [-122.5, 37.0, -121.8, 37.5])
        self.assertTrue(res['validChecks']['ok'])
        self.assertFalse(res['validChecks']['nullIslandNo'])
        self.assertTrue(res['validChecks']['nullIslandAllow'])
        self.assertFalse(res['validChecks']['nanNo'])
        self.assertFalse(res['validChecks']['oobLat'])
        self.assertFalse(res['validChecks']['oobLon'])

    def test_geojson_kml_xml_escaping_and_wigle_csv_rfc4180(self):
        """Exercise GeoJSON, XML-injection-hardened KML, and RFC 4180 WigleCSV with hostile synthetic payloads."""
        res = run_node_json(f"""
const G = require({json.dumps(str(GEO_JS))});
const hostile = 'Evil<script>alert(1)</script>]]> & "Q" \\'A\\'\\u0000\\u0007';
const features = [
  {{
    type: 'point', kind: 'drone', name: hostile,
    lat: 37.0, lon: -122.0, alt: 120.5,
    properties: {{ serial: 'SYNTH001', note: hostile }}
  }},
  {{
    type: 'point', kind: 'pilot', name: 'Pilot-1',
    lat: 37.001, lon: -122.002,
    properties: {{ role: 'pilot' }}
  }},
  {{
    type: 'track', kind: 'drone', name: 'Flight-1',
    points: [[37.0, -122.0, 100], [37.001, -122.001, 115], [37.002, -122.002, 120]],
    properties: {{ count: 3 }}
  }},
  // Invalid items that must be safely skipped
  {{ type: 'point', kind: 'drone', name: 'Bad', lat: 95.0, lon: 0.0 }},
  {{ type: 'track', kind: 'drone', name: 'TooShort', points: [[37.0, -122.0]] }}
];
const gj = G.toGeoJSON(features, {{ source: 'unit-test' }});
const kml = G.toKML(features, 'Doc ' + hostile);
const wigle = G.toWigleCSV([
  {{
    mac: '02:00:00:00:00:01',
    ssid: 'Lab, "Quoted"\\nSSID',
    security: 'WPA3-Transition',
    firstSeen: '2026-01-01 00:00:00',
    channel: 6,
    rssi: -52,
    lat: 37.0,
    lon: -122.0,
    alt: 45.2,
    accuracy: 2.5,
    type: 'WIFI'
  }},
  {{
    mac: '02:00:00:00:00:02',
    ssid: 'BLE_Sensor_1',
    security: 'BLE',
    firstSeen: '2026-01-01 00:00:01',
    channel: 0,
    rssi: -71,
    lat: 0,
    lon: 0,
    alt: 0,
    accuracy: 0,
    type: 'BLE'
  }}
], {{ appRelease: 'w1700k-test' }});
console.log(JSON.stringify({{ gj, kml, wigle }}));
""")

        # 1) GeoJSON RFC 7946 validation
        gj = json.loads(res['gj'])
        self.assertEqual(gj['type'], 'FeatureCollection')
        self.assertEqual(len(gj['features']), 3)
        p0 = gj['features'][0]
        self.assertEqual(p0['geometry']['type'], 'Point')
        # Strict [lon, lat, alt] order
        self.assertEqual(p0['geometry']['coordinates'], [-122.0, 37.0, 120.5])
        tr = gj['features'][2]
        self.assertEqual(tr['geometry']['type'], 'LineString')
        self.assertEqual(len(tr['geometry']['coordinates']), 3)
        self.assertEqual(tr['geometry']['coordinates'][0], [-122.0, 37.0, 100])

        # 2) KML well-formed XML & XSS/injection safety
        kml_txt = res['kml']
        self.assertNotIn('<script>', kml_txt)
        self.assertNotIn(']]>', kml_txt)
        self.assertNotIn('\x00', kml_txt)
        self.assertNotIn('\x07', kml_txt)
        root = ET.fromstring(kml_txt)
        ns = {'k': 'http://www.opengis.net/kml/2.2'}
        pms = root.findall('.//k:Placemark', ns)
        self.assertEqual(len(pms), 3)
        # Round-trip unescaped text in XML DOM preserves payload safely (control chars stripped)
        self.assertIn('<script>alert(1)</script>', pms[0].find('k:name', ns).text)
        self.assertIn(']]>', pms[0].find('k:name', ns).text)
        self.assertEqual(pms[0].find('.//k:Point/k:coordinates', ns).text, '-122.0000000,37.0000000,120.5')
        self.assertIsNotNone(pms[2].find('.//k:LineString/k:coordinates', ns))

        # 3) WigleCSV WigleWifi-1.4 header + RFC 4180 quoting round-trip
        rows = list(csv.reader(io.StringIO(res['wigle'])))
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0][0], 'WigleWifi-1.4')
        self.assertEqual(rows[1], [
            'MAC', 'SSID', 'AuthMode', 'FirstSeen', 'Channel', 'RSSI',
            'CurrentLatitude', 'CurrentLongitude', 'AltitudeMeters', 'AccuracyMeters', 'Type',
        ])
        r_wifi = rows[2]
        self.assertEqual(len(r_wifi), 11)
        self.assertEqual(r_wifi[0], '02:00:00:00:00:01')
        self.assertEqual(r_wifi[1], 'Lab, "Quoted"\nSSID')
        self.assertEqual(r_wifi[2], '[WPA2-PSK-CCMP][WPA3-SAE-CCMP][ESS]')
        self.assertEqual(r_wifi[4], '6')
        self.assertEqual(r_wifi[5], '-52')
        self.assertEqual(r_wifi[6], '37.000000')
        self.assertEqual(r_wifi[7], '-122.000000')
        self.assertEqual(r_wifi[10], 'WIFI')

        r_ble = rows[3]
        self.assertEqual(len(r_ble), 11)
        self.assertEqual(r_ble[2], '[BLE]')
        self.assertEqual(r_ble[6], '0')
        self.assertEqual(r_ble[7], '0')
        self.assertEqual(r_ble[10], 'BLE')

    def test_all_three_built_spas_embed_geo_valid_js_and_zero_cdn(self):
        """Verify droneid, sigwatch, and gps compiled SPAs inline w1700k_geo.js cleanly with valid JS."""
        for name, _, src_html, web_assets_c in SPA_SERVICES:
            with self.subTest(service=name):
                built_html = extract_c_asset_html(web_assets_c)
                self.assertIn('W1700KGeo', built_html)
                self.assertIn('OfflineMap', built_html)
                self.assertNotIn('/*__W1700K_GEO_JS__*/', built_html)
                # Zero CDN / external resource fetches
                self.assertNotRegex(built_html, r'<script[^>]+src=["\']https?://')
                self.assertNotRegex(built_html, r'<link[^>]+href=["\']https?://')
                for cdn in ('cdnjs.', 'unpkg.com', 'jsdelivr.net', 'googleapis.com', 'tile.openstreetmap.org'):
                    self.assertNotIn(cdn, built_html)
                # Relative API paths
                self.assertIn('./api/', built_html)

                # Validate every inline <script> block with node --check
                scripts = re.findall(r'<script>(.*?)</script>', built_html, re.S)
                self.assertGreaterEqual(len(scripts), 1)
                if shutil.which('node'):
                    for idx, sc in enumerate(scripts):
                        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as tf:
                            tf.write(sc)
                            tf_path = Path(tf.name)
                        try:
                            subprocess.check_call(['node', '--check', str(tf_path)])
                        finally:
                            tf_path.unlink(missing_ok=True)

                # Zero innerHTML in droneid completely and in new map/export sections of sigwatch & gps
                if name == 'droneid':
                    self.assertNotIn('innerHTML', src_html.read_text(encoding='utf-8'))
                elif name == 'sigwatch':
                    stxt = src_html.read_text(encoding='utf-8')
                    map_sec = stxt[stxt.index('const swGpsTrail'):stxt.index('if (swGeoMap)')]
                    self.assertNotIn('innerHTML', map_sec)
                    self.assertIn('sw-exp-wigle', built_html)
                elif name == 'gps':
                    gtxt = src_html.read_text(encoding='utf-8')
                    map_sec = gtxt[gtxt.index('const gpsTrail'):gtxt.index('startStream()')]
                    self.assertNotIn('innerHTML', map_sec)
                    self.assertIn('btn-exp-kml', built_html)


if __name__ == '__main__':
    unittest.main()
