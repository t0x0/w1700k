#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "paramiko>=3.4",
# ]
# ///
"""Host-side read-only hardware report generator for a live W1700K / W1700K2 / XR1710G.

Runs purely from the host over SSH (no reflashing, no radio disruption, no rootfs writes;
note `system-update status` briefly opens `/durable` via `durable-run` to read slot state)
and produces a sanitized Markdown or JSON hardware report suitable for diagnostics or
upstream hardware-support issues.

Usage:
    uv run tools/hardware_report.py                           # defaults to root@10.77.0.1
    uv run tools/hardware_report.py --host 192.168.1.1        # query over lan3
    uv run tools/hardware_report.py --key ~/.ssh/id_ed25519   # explicit SSH private key
    uv run tools/hardware_report.py --out hw-report.md        # save Markdown report to file
    uv run tools/hardware_report.py --json                    # output structured JSON
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import threading
try:
    import paramiko
except ImportError:
    paramiko = None

ROOT = Path(__file__).resolve().parents[1]

# Patterns redacted by default so reports are safe to paste into public GitHub issues.
SERIAL_RE = re.compile(r'\b(W1700K|W1701K|XR1710G)[A-Z0-9]{6,}\b', re.I)
MAC_RE = re.compile(r'\b([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b')
SECRET_ARG_RE = re.compile(
    r'(--(?:code|key|ctl-token|token|psk|password|secret)(?:=|\s+))(\S+)',
    re.I,
)
CMDLINE_SECRET_RE = re.compile(r'(\bw1700k\.key=)(\S+)', re.I)

REMOTE_PROBE = r"""
emit() { printf '<<<SECTION:%s>>>\n' "$1"; }

emit dt_model
tr '\0' '\n' < /proc/device-tree/model 2>/dev/null | head -n 1 || true

emit dt_compat
tr '\0' '\n' < /proc/device-tree/compatible 2>/dev/null || true

emit uname
uname -a 2>/dev/null || true

emit cmdline
cat /proc/cmdline 2>/dev/null || true

emit uptime
uptime 2>/dev/null || true

emit cpuinfo
grep -E '^(processor|model name|Hardware|CPU part|CPU architecture|BogoMIPS)' /proc/cpuinfo 2>/dev/null || true

emit meminfo
grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached):' /proc/meminfo 2>/dev/null || true

emit mtd
for d in /sys/class/mtd/mtd[0-9]*; do
  [ -f "$d/name" ] || continue
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$(basename "$d")" \
    "$(cat "$d/name" 2>/dev/null || echo -)" \
    "$(cat "$d/size" 2>/dev/null || echo 0)" \
    "$(cat "$d/erasesize" 2>/dev/null || echo 0)" \
    "$(cat "$d/writesize" 2>/dev/null || echo 0)" \
    "$(cat "$d/oobsize" 2>/dev/null || echo 0)" \
    "$(cat "$d/subpagesize" 2>/dev/null || echo 0)"
done

emit ubi
for d in /sys/class/ubi/ubi[0-9]*_[0-9]*; do
  [ -f "$d/name" ] || continue
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$(basename "$d")" \
    "$(cat "$d/name" 2>/dev/null || echo -)" \
    "$(cat "$d/reserved_ebs" 2>/dev/null || echo 0)" \
    "$(cat "$d/usable_eb_size" 2>/dev/null || echo 0)" \
    "$(cat "$d/data_bytes" 2>/dev/null || echo 0)"
done

emit pci
for d in /sys/bus/pci/devices/*; do
  [ -f "$d/vendor" ] || continue
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$(basename "$d")" \
    "$(cat "$d/vendor" 2>/dev/null || echo -)" \
    "$(cat "$d/device" 2>/dev/null || echo -)" \
    "$(cat "$d/subsystem_vendor" 2>/dev/null || echo -)" \
    "$(cat "$d/subsystem_device" 2>/dev/null || echo -)" \
    "$(cat "$d/current_link_speed" 2>/dev/null || echo -)" \
    "$(cat "$d/current_link_width" 2>/dev/null || echo -)" \
    "$(basename "$(readlink "$d/driver" 2>/dev/null || echo unbound)")"
done

emit mdio
for d in /sys/bus/mdio_bus/devices/*; do
  [ -e "$d/phy_id" ] || continue
  printf '%s\t%s\t%s\t%s\n' \
    "$(basename "$d")" \
    "$(cat "$d/phy_id" 2>/dev/null || echo -)" \
    "$(cat "$d/phy_interface" 2>/dev/null || echo -)" \
    "$(basename "$(readlink "$d/driver" 2>/dev/null || echo unbound)")"
done

emit net
for d in /sys/class/net/*; do
  [ -d "$d" ] || continue
  n=$(basename "$d")
  [ "$n" = "lo" ] && continue
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$n" \
    "$(cat "$d/operstate" 2>/dev/null || echo -)" \
    "$(cat "$d/speed" 2>/dev/null || echo -)" \
    "$(cat "$d/duplex" 2>/dev/null || echo -)" \
    "$(cat "$d/mtu" 2>/dev/null || echo -)"
done

emit hwmon
for d in /sys/class/hwmon/hwmon*; do
  [ -f "$d/name" ] || continue
  hname=$(cat "$d/name" 2>/dev/null || echo unknown)
  for f in "$d"/temp*_input "$d"/fan*_input "$d"/pwm[0-9] "$d"/in*_input; do
    [ -r "$f" ] || continue
    printf '%s\t%s\t%s\n' "$hname" "$(basename "$f")" "$(cat "$f" 2>/dev/null || echo -)"
  done
done

emit gps_hw
if command -v w1700k-gps >/dev/null 2>&1; then
  w1700k-gps status 2>/dev/null || true
else
  echo "unavailable"
fi

emit efr32_hw
if command -v w1700k-efr32 >/dev/null 2>&1; then
  w1700k-efr32 status 2>/dev/null || true
else
  echo "unavailable"
fi

emit system_update
if command -v system-update >/dev/null 2>&1; then
  system-update status 2>/dev/null || true
else
  echo "unavailable"
fi

emit firmware_json
cat /usr/share/w1700k/firmware/firmware.json 2>/dev/null || true

emit sdr_dev
ls -l /dev/w1700k-sdr 2>/dev/null || echo "missing"

emit installed_bins
for b in /usr/sbin/w1700k-* /usr/sbin/mt7996-*; do
  [ -f "$b" ] || continue
  sz=$(wc -c < "$b" 2>/dev/null || echo 0)
  printf '%s\t%s\n' "$(basename "$b")" "$sz"
done

emit running_daemons
ps w 2>/dev/null | grep -E 'w1700k-|mt7996-|udhcpd' | grep -v grep || true

emit dmesg_hw
dmesg 2>/dev/null | grep -iE 'spi-nand|winbond|gigadevice|macronix|esmt|micron|toshiba|kioxia|bmt|rtl8261|mt7530|w1700k_sdr|an7581|nct78|mt7996' | head -n 60 || true
"""


def default_key_path():
    candidates = [
        ROOT / '.ssh/id_ed25519',
        ROOT.parent / '.ssh/id_ed25519',
        Path.home() / '.ssh/id_ed25519',
        Path.home() / '.ssh/id_ecdsa',
        Path.home() / '.ssh/id_rsa',
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def ssh_connect(host, user, port, key_path, timeout):
    if paramiko is None:
        raise SystemExit('paramiko is required for SSH operations (run via `uv run tools/hardware_report.py`)')
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    if key_path:
        with tempfile.TemporaryDirectory(prefix='w1700k-hwrep-') as td:
            os.chmod(td, 0o700)
            tmp_key = Path(td) / 'id'
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
            fd = os.open(tmp_key, flags, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(Path(key_path).read_bytes())
            client.connect(host, port=port, username=user, key_filename=str(tmp_key), timeout=timeout)
    else:
        client.connect(host, port=port, username=user, timeout=timeout)
    return client


def sanitize(text):
    text = SERIAL_RE.sub(lambda m: f'{m.group(1).upper()}<REDACTED>', text)
    text = MAC_RE.sub('XX:XX:XX:XX:XX:XX', text)
    text = SECRET_ARG_RE.sub(r'\1<REDACTED>', text)
    text = CMDLINE_SECRET_RE.sub(r'\1<REDACTED>', text)
    return text


def _safe_int(val, default=0):
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return default


def parse_sections(raw):
    sections = {}
    cur = None
    buf = []
    for line in raw.splitlines():
        if line.startswith('<<<SECTION:') and line.endswith('>>>'):
            if cur is not None:
                sections[cur] = '\n'.join(buf).strip()
            cur = line[len('<<<SECTION:'):-3]
            buf = []
        elif cur is not None:
            buf.append(line)
    if cur is not None:
        sections[cur] = '\n'.join(buf).strip()
    return sections


def parse_kv(text):
    out = {}
    for line in text.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip()
    return out


def human_bytes(n):
    n = int(n)
    if n >= 1024 * 1024:
        return f'{n / (1024 * 1024):.2f} MiB ({n:,} B)'
    if n >= 1024:
        return f'{n / 1024:.0f} KiB ({n:,} B)'
    return f'{n} B'


def build_report_data(sections, host, redact=True):
    def clean(s):
        return sanitize(s) if redact else s

    cmdline = clean(sections.get('cmdline', ''))
    board_m = re.search(r'\bw1700k\.board=([^\s]+)', cmdline)
    board = board_m.group(1) if board_m else 'unknown'

    cpu_cores = sum(1 for ln in sections.get('cpuinfo', '').splitlines() if ln.startswith('processor'))
    mem = {}
    for ln in sections.get('meminfo', '').splitlines():
        if ':' in ln:
            k, v = ln.split(':', 1)
            mem[k.strip()] = v.strip()

    mtd_parts = []
    for ln in sections.get('mtd', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 7:
            mtd_parts.append({
                'dev': cols[0], 'name': cols[1],
                'size': _safe_int(cols[2]), 'erasesize': _safe_int(cols[3]),
                'writesize': _safe_int(cols[4]), 'oobsize': _safe_int(cols[5]),
                'subpagesize': _safe_int(cols[6]),
            })

    ubi_vols = []
    for ln in sections.get('ubi', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 5:
            rsvd, eb, data_b = _safe_int(cols[2]), _safe_int(cols[3]), _safe_int(cols[4])
            cap = rsvd * eb
            ubi_vols.append({
                'dev': cols[0], 'name': cols[1],
                'reserved_ebs': rsvd, 'usable_eb_size': eb,
                'capacity_bytes': cap, 'data_bytes': data_b,
                'free_bytes': max(0, cap - data_b),
            })

    pci_devs = []
    for ln in sections.get('pci', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 8:
            pci_devs.append({
                'slot': cols[0], 'vendor': cols[1], 'device': cols[2],
                'subsys_vendor': cols[3], 'subsys_device': cols[4],
                'speed': cols[5], 'width': cols[6], 'driver': cols[7],
            })

    mdio_phys = []
    for ln in sections.get('mdio', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 4:
            mdio_phys.append({
                'bus_addr': cols[0], 'phy_id': cols[1],
                'interface': cols[2], 'driver': cols[3],
            })

    net_ifaces = []
    for ln in sections.get('net', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 5:
            net_ifaces.append({
                'name': cols[0], 'state': cols[1],
                'speed_mbps': cols[2], 'duplex': cols[3], 'mtu': cols[4],
            })

    sensors = []
    for ln in sections.get('hwmon', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 3:
            chip, key, val = cols[0], cols[1], cols[2]
            entry = {'chip': chip, 'sensor': key, 'raw': val}
            try:
                num = int(val)
                if key.startswith('temp'):
                    c = num / 1000.0
                    entry['formatted'] = f'{c:.1f} °C' + (' (open/unused diode)' if c >= 125.0 else '')
                elif key.startswith('fan'):
                    entry['formatted'] = f'{num} RPM'
                elif key.startswith('pwm'):
                    entry['formatted'] = f'{num}/255 ({100.0 * num / 255.0:.0f}%)'
                elif key.startswith('in'):
                    entry['formatted'] = f'{num / 1000.0:.3f} V'
                else:
                    entry['formatted'] = val
            except ValueError:
                entry['formatted'] = val
            sensors.append(entry)

    fw_info = None
    fw_raw = sections.get('firmware_json', '')
    if fw_raw:
        try:
            fw_info = json.loads(fw_raw)
        except json.JSONDecodeError:
            fw_info = None

    installed_bins = {}
    for ln in sections.get('installed_bins', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 2:
            installed_bins[cols[0]] = _safe_int(cols[1])

    dmesg_lines = [clean(ln) for ln in sections.get('dmesg_hw', '').splitlines() if ln.strip()]
    nand_line = next((ln for ln in dmesg_lines if 'spi-nand' in ln.lower() and 'block size' in ln.lower()), '')
    nand_vendor = next((ln for ln in dmesg_lines if 'spi-nand' in ln.lower() and 'was found' in ln.lower()), '')
    bmt_line = next((ln for ln in dmesg_lines if 'sdr-bmt:' in ln.lower()), '')

    return {
        'host': host,
        'board': board,
        'dt_model': clean(sections.get('dt_model', '')),
        'dt_compatible': [clean(x) for x in sections.get('dt_compat', '').splitlines() if x.strip()],
        'kernel': clean(sections.get('uname', '')),
        'uptime': clean(sections.get('uptime', '')),
        'cpu_cores': cpu_cores,
        'memory': mem,
        'nand_summary': {
            'vendor_probe': nand_vendor,
            'geometry_probe': nand_line,
            'bmt': bmt_line,
            'erasesize_bytes': mtd_parts[0]['erasesize'] if mtd_parts else None,
            'writesize_bytes': mtd_parts[0]['writesize'] if mtd_parts else None,
            'oobsize_bytes': mtd_parts[0]['oobsize'] if mtd_parts else None,
        },
        'mtd_partitions': mtd_parts,
        'ubi_volumes': ubi_vols,
        'pci_devices': pci_devs,
        'mdio_phys': mdio_phys,
        'net_interfaces': net_ifaces,
        'hwmon_sensors': sensors,
        'peripherals': {
            'gps': parse_kv(sections.get('gps_hw', '')),
            'efr32': parse_kv(sections.get('efr32_hw', '')),
        },
        'sdr_device': clean(sections.get('sdr_dev', '')),
        'firmware': fw_info,
        'system_update': parse_kv(sections.get('system_update', '')),
        'installed_binaries': installed_bins,
        'tx_installed': 'w1700k-txd' in installed_bins,
        'running_daemons': [clean(ln) for ln in sections.get('running_daemons', '').splitlines() if ln.strip()],
        'dmesg_hardware': dmesg_lines,
    }


def render_markdown(r):
    lines = []
    lines.append(f'# W1700K Hardware Report (`{r["host"]}`)')
    lines.append('')
    lines.append('## System & Board')
    lines.append(f'- **Board ID:** `{r["board"]}`')
    lines.append(f'- **Device Tree Model:** `{r["dt_model"]}`')
    if r['dt_compatible']:
        lines.append(f'- **Compatible:** `{", ".join(r["dt_compatible"])}`')
    lines.append(f'- **Kernel:** `{r["kernel"]}`')
    lines.append(f'- **CPU / Memory:** {r["cpu_cores"]} cores, MemTotal `{r["memory"].get("MemTotal", "?")}`, MemAvailable `{r["memory"].get("MemAvailable", "?")}`')
    lines.append(f'- **Uptime:** `{r["uptime"]}`')
    su = r['system_update']
    if su:
        lines.append(f'- **Running RootFS SHA-256:** `{su.get("running", "?")}` (boot=`{su.get("boot", "?")}`, staged=`{su.get("staged", "") or "none"}`, loader=`{su.get("loader", "?")}`)')
    lines.append(f'- **TX Build Mode:** `{"--with-tx (w1700k-txd present)" if r["tx_installed"] else "--without-tx (receive-only)"}`')
    lines.append('')

    lines.append('## NAND Flash, BMT & UBI Volumes')
    ns = r['nand_summary']
    if ns['vendor_probe']:
        lines.append(f'- **Probe:** `{ns["vendor_probe"]}`')
    if ns['geometry_probe']:
        lines.append(f'- **Geometry:** `{ns["geometry_probe"]}`')
    if ns['bmt']:
        lines.append(f'- **Vendor BMT:** `{ns["bmt"]}`')
    if r['ubi_volumes']:
        lines.append('')
        lines.append('| Volume | Name | LEBs | LEB Size | Used | Capacity | Free |')
        lines.append('| --- | --- | ---: | ---: | ---: | ---: | ---: |')
        for v in r['ubi_volumes']:
            lines.append(
                f'| `{v["dev"]}` | `{v["name"]}` | {v["reserved_ebs"]} | {v["usable_eb_size"]:,} B | '
                f'{v["data_bytes"]:,} B | {v["capacity_bytes"]:,} B | {v["free_bytes"]:,} B |'
            )
    if r['mtd_partitions']:
        lines.append('')
        lines.append('| MTD | Name | Size | Erase Block | Page | OOB |')
        lines.append('| --- | --- | ---: | ---: | ---: | ---: |')
        for m in r['mtd_partitions']:
            lines.append(
                f'| `{m["dev"]}` | `{m["name"]}` | {human_bytes(m["size"])} | '
                f'{m["erasesize"] // 1024} KiB | {m["writesize"]} B | {m["oobsize"]} B |'
            )
    lines.append('')

    lines.append('## PCIe & MT7996 SDR')
    lines.append(f'- **Device Node:** `{r["sdr_device"]}`')
    if r['pci_devices']:
        lines.append('')
        lines.append('| Slot | VID:DID | Subsys | Link | Driver |')
        lines.append('| --- | --- | --- | --- | --- |')
        for d in r['pci_devices']:
            lines.append(
                f'| `{d["slot"]}` | `{d["vendor"]}:{d["device"]}` | '
                f'`{d["subsys_vendor"]}:{d["subsys_device"]}` | {d["speed"]} x{d["width"]} | `{d["driver"]}` |'
            )
    fw = r.get('firmware')
    if isinstance(fw, dict):
        imgs = fw.get('containers') or fw.get('images')
        if imgs:
            lines.append('')
            lines.append(f'**Staged Firmware Bundle** (schema `{fw.get("schema", "?")}`):')
            if isinstance(imgs, list):
                for img in imgs:
                    if isinstance(img, dict):
                        lines.append(f'- `{img.get("role")}` (`{img.get("file")}`): `{str(img.get("sha256", ""))[:16]}…`')
            elif isinstance(imgs, dict):
                for fname, entry in sorted(imgs.items()):
                    if isinstance(entry, dict):
                        lines.append(f'- `{entry.get("role", "?")}` (`{fname}`): `{str(entry.get("sha256", ""))[:16]}…`')
    lines.append('')

    lines.append('## Ethernet, Switch & 10 GbE PHYs')
    if r['mdio_phys']:
        lines.append('| MDIO Address | PHY ID | Interface | Driver |')
        lines.append('| --- | --- | --- | --- |')
        for p in r['mdio_phys']:
            lines.append(f'| `{p["bus_addr"]}` | `{p["phy_id"]}` | `{p["interface"]}` | `{p["driver"]}` |')
    if r['net_interfaces']:
        lines.append('')
        lines.append('| Interface | State | Speed | Duplex | MTU |')
        lines.append('| --- | --- | ---: | --- | ---: |')
        for n in r['net_interfaces']:
            spd = f'{n["speed_mbps"]} Mb/s' if n['speed_mbps'].isdigit() else n['speed_mbps']
            lines.append(f'| `{n["name"]}` | `{n["state"]}` | {spd} | `{n["duplex"]}` | {n["mtu"]} |')
    lines.append('')

    lines.append('## Onboard Peripherals (GNSS & EFR32 BLE)')
    gps = r['peripherals']['gps']
    efr = r['peripherals']['efr32']
    lines.append(f'- **AG3352Q GNSS (`/dev/ttyS2`):** power=`{gps.get("gps", "?")}`, boot=`{gps.get("start", "?")}`, port=`{gps.get("port", "?")}`')
    lines.append(f'- **EFR32MG21 BLE (`/dev/ttyS1`):** reset=`{efr.get("efr32", "?")}`, boot=`{efr.get("start", "?")}`, port=`{efr.get("port", "?")}`')
    lines.append('')

    if r['hwmon_sensors']:
        lines.append('## Thermal, Fan & Voltage Sensors')
        lines.append('| Chip | Sensor | Reading |')
        lines.append('| --- | --- | --- |')
        for s in r['hwmon_sensors']:
            lines.append(f'| `{s["chip"]}` | `{s["sensor"]}` | {s["formatted"]} |')
        lines.append('')

    lines.append('## Installed Unit Daemons')
    daemons = {k: v for k, v in sorted(r['installed_binaries'].items()) if v >= 16384 and (k.endswith('d') or k.startswith('mt7996-'))}
    if daemons:
        lines.append(', '.join(f'`{k}` ({v // 1024} KiB)' for k, v in daemons.items()))
    lines.append('')

    if r['dmesg_hardware']:
        lines.append('## Kernel Hardware Probe Excerpt (`dmesg`)')
        lines.append('```text')
        lines.extend(r['dmesg_hardware'])
        lines.append('```')
        lines.append('')

    return '\n'.join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--host', default='10.77.0.1', help='Unit IP or hostname (default: 10.77.0.1)')
    p.add_argument('--user', default='root', help='SSH username (default: root)')
    p.add_argument('--port', type=int, default=22, help='SSH port (default: 22)')
    p.add_argument('--key', type=Path, default=default_key_path(),
                   help='SSH private key path (auto-detected if omitted)')
    p.add_argument('--timeout', type=int, default=10, help='SSH connect timeout in seconds')
    p.add_argument('--json', action='store_true', help='Output JSON instead of Markdown')
    p.add_argument('--include-private', action='store_true',
                   help='Do not redact serial numbers or MAC addresses (local use only)')
    p.add_argument('--out', type=Path, help='Write report to FILE instead of stdout')
    args = p.parse_args(argv)

    client = ssh_connect(args.host, args.user, args.port, args.key, args.timeout)
    try:
        _, stdout, stderr = client.exec_command(REMOTE_PROBE)
        err_holder = []

        def _read_err():
            try:
                err_holder.append(stderr.read().decode(errors='replace').strip())
            except Exception as exc:
                err_holder.append(str(exc))

        err_thr = threading.Thread(target=_read_err, daemon=True)
        err_thr.start()
        raw = stdout.read().decode(errors='replace')
        err_thr.join(timeout=max(5, args.timeout))
        err = err_holder[0] if err_holder else ''
        rc = stdout.channel.recv_exit_status()
        if rc != 0 and not raw:
            sys.exit(f'hardware_report: remote probe failed ({rc}): {err}')
    finally:
        client.close()

    sections = parse_sections(raw)
    data = build_report_data(sections, args.host, redact=not args.include_private)
    output = json.dumps(data, indent=2) + '\n' if args.json else render_markdown(data)

    if args.out:
        args.out.write_text(output, encoding='utf-8', newline='\n')
        print(f'Wrote hardware report to {args.out}')
    else:
        print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
