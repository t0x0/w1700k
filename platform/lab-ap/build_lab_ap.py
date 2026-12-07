#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Host-side recipe validator & rootfs overlay generator for the separate
authorized dual-boot mt76/hostapd Lab AP image (T3-10).

    python3 platform/lab-ap/build_lab_ap.py --check
    python3 platform/lab-ap/build_lab_ap.py --output build/lab-ap-overlay

This script is strictly host-side and NEVER modifies platform/rootfs/,
platform/linux/receiver.config, or any live unit NAND partition.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
FRAGMENT_PATH = HERE / 'kernel-lab-ap.fragment'
RECEIVER_CONFIG_PATH = REPO_ROOT / 'platform/linux/receiver.config'

ROOTFS_HARD_CAP_BYTES = 7_618_560

# Projected standalone Lab-AP SquashFS budget (separate from default SDR rootfs).
PROJECTED_BUDGET_BYTES = {
    'base_minimal_os': 2_200_000,
    'mt7996e_modules_and_blobs_external': 4_200_000,
    'hostapd_and_crypto': 480_000,
    'dnsmasq_and_bridge_tools': 140_000,
    'lab_ap_overlay': 8_192,
}

REQUIRED_KCONFIG_SYMBOLS = (
    'CONFIG_WLAN',
    'CONFIG_CFG80211',
    'CONFIG_MAC80211',
    'CONFIG_MT7996E',
    'CONFIG_BRIDGE',
    'CONFIG_CRYPTO_AES',
    'CONFIG_CRYPTO_CCM',
    'CONFIG_CRYPTO_GCM',
    'CONFIG_CRYPTO_CMAC',
    'CONFIG_CRYPTO_CTR',
    'CONFIG_CRYPTO_GHASH',
    'CONFIG_CRYPTO_SHA256',
    'CONFIG_CRYPTO_LIB_ARC4',
)

FORBIDDEN_NAND_TOKENS = re.compile(
    r'(?:^|[^A-Za-z0-9_-])'
    r'(?:durable-run|durable-open|ubiattach|ubiformat|nandwrite|flash_erase|fw_setenv|system-update|/durable)'
    r'(?:$|[^A-Za-z0-9_-])'
)

# RFC 7042 locally-administered documentation/lab MAC prefix (02:00:00:*).
MAC_RE = re.compile(r'\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b')
SAFE_LAB_MAC_PREFIX = '02:00:00:'


def render_hostapd_wpa2_wpa3_pmf() -> str:
    return (
        '# SPDX-License-Identifier: MIT\n'
        '# Authorized Shielded-Lab WPA2/WPA3-SAE + 802.11w PMF profile (T3-10).\n'
        '# Strictly synthetic lab SSID & RFC 7042 documentation BSSID.\n'
        'interface=wlan0\n'
        'bridge=br-lab\n'
        'driver=nl80211\n'
        'ctrl_interface=/run/lab-ap/hostapd\n'
        'ctrl_interface_group=0\n'
        'country_code=00\n'
        'ieee80211d=1\n'
        'hw_mode=a\n'
        'channel=36\n'
        'ieee80211n=1\n'
        'ieee80211ac=1\n'
        'wmm_enabled=1\n'
        'bssid=02:00:00:17:00:01\n'
        'ssid=W1700K-LAB-TEST\n'
        'ignore_broadcast_ssid=0\n'
        'auth_algs=1\n'
        'wpa=2\n'
        'wpa_key_mgmt=WPA-PSK SAE\n'
        'ieee80211w=1\n'
        'rsn_pairwise=CCMP\n'
        'sae_require_mfp=1\n'
        'wpa_passphrase=W1700K-LAB-ONLY-CHANGE-ME\n'
        'logger_syslog=-1\n'
        'logger_syslog_level=2\n'
        'logger_stdout=-1\n'
        'logger_stdout_level=2\n'
    )


def render_hostapd_eap_lab() -> str:
    return (
        '# SPDX-License-Identifier: MIT\n'
        '# Authorized Shielded-Lab WPA2/WPA3-Enterprise (802.1X / local RADIUS) profile (T3-10).\n'
        '# Strictly synthetic lab SSID, RFC 7042 BSSID, and loopback RADIUS.\n'
        'interface=wlan0\n'
        'bridge=br-lab\n'
        'driver=nl80211\n'
        'ctrl_interface=/run/lab-ap/hostapd\n'
        'ctrl_interface_group=0\n'
        'country_code=00\n'
        'ieee80211d=1\n'
        'hw_mode=a\n'
        'channel=44\n'
        'ieee80211n=1\n'
        'ieee80211ac=1\n'
        'wmm_enabled=1\n'
        'bssid=02:00:00:17:00:02\n'
        'ssid=W1700K-LAB-EAP\n'
        'ignore_broadcast_ssid=0\n'
        'auth_algs=1\n'
        'ieee8021x=1\n'
        'wpa=2\n'
        'wpa_key_mgmt=WPA-EAP WPA-EAP-SHA256\n'
        'ieee80211w=2\n'
        'rsn_pairwise=CCMP\n'
        'nas_identifier=w1700k-lab-ap\n'
        'own_ip_addr=127.0.0.1\n'
        'auth_server_addr=127.0.0.1\n'
        'auth_server_port=1812\n'
        'auth_server_shared_secret=LAB-RADIUS-LOCAL-ONLY\n'
        'logger_syslog=-1\n'
        'logger_syslog_level=2\n'
    )


def render_dnsmasq_lab() -> str:
    return (
        '# SPDX-License-Identifier: MIT\n'
        '# Isolated authorized lab bridge DHCP/DNS config (zero NAND writes).\n'
        'interface=br-lab\n'
        'bind-interfaces\n'
        'except-interface=lo\n'
        'domain-needed\n'
        'bogus-priv\n'
        'no-resolv\n'
        'local=/lab.internal/\n'
        'domain=lab.internal\n'
        'dhcp-range=10.77.99.50,10.77.99.150,255.255.255.0,1h\n'
        'dhcp-option=option:router,10.77.99.1\n'
        'dhcp-option=option:dns-server,10.77.99.1\n'
        'dhcp-leasefile=/work/lab-ap/dnsmasq.leases\n'
        'log-facility=/work/lab-ap/dnsmasq.log\n'
        'pid-file=/run/lab-ap/dnsmasq.pid\n'
    )


def render_lab_ap_ctl() -> str:
    return (
        '#!/bin/sh\n'
        '# SPDX-License-Identifier: MIT\n'
        '# Isolated Authorized Lab-AP Supervisor (T3-10).\n'
        '# All runtime logs, leases, and PIDs stay strictly in RAM tmpfs (/work/lab-ap, /run/lab-ap).\n'
        'set -eu\n'
        '\n'
        'LAB_CONF_DIR="${LAB_CONF_DIR:-/etc/lab-ap}"\n'
        'LAB_WORK_DIR="${LAB_WORK_DIR:-/work/lab-ap}"\n'
        'LAB_RUN_DIR="${LAB_RUN_DIR:-/run/lab-ap}"\n'
        'LAB_BRIDGE="${LAB_BRIDGE:-br-lab}"\n'
        'LAB_SUBNET_IP="${LAB_SUBNET_IP:-10.77.99.1/24}"\n'
        'LAB_VLAN_ID="${LAB_VLAN_ID:-0}"\n'
        'LAB_PROFILE="${LAB_PROFILE:-wpa2-wpa3-pmf}"\n'
        '\n'
        'die() { printf "lab-ap-ctl: %s\\n" "$*" >&2; exit 1; }\n'
        '\n'
        'profile_conf() {\n'
        '    case "$LAB_PROFILE" in\n'
        '        wpa2-wpa3-pmf) printf "%s/hostapd-wpa2-wpa3-pmf.conf" "$LAB_CONF_DIR" ;;\n'
        '        eap-lab)       printf "%s/hostapd-eap-lab.conf" "$LAB_CONF_DIR" ;;\n'
        '        *)             die "unknown LAB_PROFILE: $LAB_PROFILE" ;;\n'
        '    esac\n'
        '}\n'
        '\n'
        'require_authorized() {\n'
        '    if [ "${LAB_AP_AUTHORIZED:-0}" != "1" ] && [ ! -f "$LAB_RUN_DIR/authorized" ]; then\n'
        '        die "REFUSED: set LAB_AP_AUTHORIZED=1 or create $LAB_RUN_DIR/authorized for shielded-lab operation"\n'
        '    fi\n'
        '    if [ -d /sys/module/w1700k_sdr ]; then\n'
        '        die "REFUSED: w1700k_sdr kernel module is loaded; boot the separate Lab-AP kernel image instead"\n'
        '    fi\n'
        '}\n'
        '\n'
        'setup_bridge() {\n'
        '    case "$LAB_VLAN_ID" in\n'
        '        ""|*[!0-9]*) die "invalid LAB_VLAN_ID: $LAB_VLAN_ID" ;;\n'
        '    esac\n'
        '    [ "$LAB_VLAN_ID" -le 4094 ] || die "LAB_VLAN_ID out of range (0..4094): $LAB_VLAN_ID"\n'
        '    mkdir -p "$LAB_WORK_DIR" "$LAB_RUN_DIR" "$LAB_RUN_DIR/hostapd"\n'
        '    if ! ip link show "$LAB_BRIDGE" >/dev/null 2>&1; then\n'
        '        ip link add name "$LAB_BRIDGE" type bridge\n'
        '    fi\n'
        '    if [ "$LAB_VLAN_ID" -gt 0 ]; then\n'
        '        ip link set "$LAB_BRIDGE" type bridge vlan_filtering 1 >/dev/null 2>&1 || true\n'
        '    fi\n'
        '    ip addr replace "$LAB_SUBNET_IP" dev "$LAB_BRIDGE"\n'
        '    ip link set "$LAB_BRIDGE" up\n'
        '}\n'
        '\n'
        'cmd_start() {\n'
        '    require_authorized\n'
        '    conf="$(profile_conf)"\n'
        '    [ -f "$conf" ] || die "missing hostapd config: $conf"\n'
        '    [ -f "$LAB_CONF_DIR/dnsmasq-lab.conf" ] || die "missing dnsmasq config: $LAB_CONF_DIR/dnsmasq-lab.conf"\n'
        '    setup_bridge\n'
        '    dnsmasq -C "$LAB_CONF_DIR/dnsmasq-lab.conf"\n'
        '    if ! hostapd -B -P "$LAB_RUN_DIR/hostapd.pid" -f "$LAB_WORK_DIR/hostapd.log" "$conf"; then\n'
        '        cmd_stop\n'
        '        die "hostapd failed to start (cleaned up dnsmasq and $LAB_BRIDGE)"\n'
        '    fi\n'
        '    printf "lab-ap-ctl: started profile=%s bridge=%s ip=%s\\n" "$LAB_PROFILE" "$LAB_BRIDGE" "$LAB_SUBNET_IP"\n'
        '}\n'
        '\n'
        'cmd_stop() {\n'
        '    for pf in "$LAB_RUN_DIR/hostapd.pid" "$LAB_RUN_DIR/dnsmasq.pid"; do\n'
        '        if [ -f "$pf" ]; then\n'
        '            pid="$(cat "$pf" 2>/dev/null || true)"\n'
        '            [ -n "$pid" ] && kill "$pid" 2>/dev/null || true\n'
        '            rm -f "$pf"\n'
        '        fi\n'
        '    done\n'
        '    if ip link show "$LAB_BRIDGE" >/dev/null 2>&1; then\n'
        '        ip link set "$LAB_BRIDGE" down 2>/dev/null || true\n'
        '        ip link del "$LAB_BRIDGE" 2>/dev/null || true\n'
        '    fi\n'
        '}\n'
        '\n'
        'cmd_status() {\n'
        '    printf "profile=%s bridge=%s work=%s\\n" "$LAB_PROFILE" "$LAB_BRIDGE" "$LAB_WORK_DIR"\n'
        '    [ -f "$LAB_RUN_DIR/hostapd.pid" ] && printf "hostapd_pid=%s\\n" "$(cat "$LAB_RUN_DIR/hostapd.pid")" || printf "hostapd=stopped\\n"\n'
        '    [ -f "$LAB_RUN_DIR/dnsmasq.pid" ] && printf "dnsmasq_pid=%s\\n" "$(cat "$LAB_RUN_DIR/dnsmasq.pid")" || printf "dnsmasq=stopped\\n"\n'
        '}\n'
        '\n'
        'cmd_verify() {\n'
        '    conf="$(profile_conf)"\n'
        '    [ -f "$conf" ] || die "missing hostapd config: $conf"\n'
        '    [ -f "$LAB_CONF_DIR/dnsmasq-lab.conf" ] || die "missing dnsmasq config"\n'
        '    printf "lab-ap-ctl: configs present (profile=%s)\\n" "$LAB_PROFILE"\n'
        '}\n'
        '\n'
        'case "${1:-status}" in\n'
        '    start)  cmd_start ;;\n'
        '    stop)   cmd_stop ;;\n'
        '    status) cmd_status ;;\n'
        '    verify) cmd_verify ;;\n'
        '    *)      die "usage: $0 {start|stop|status|verify}" ;;\n'
        'esac\n'
    )


def build_overlay_map() -> dict[str, tuple[str, int]]:
    """Return {relative_path: (content, mode)} for the standalone Lab-AP overlay."""
    return {
        'etc/lab-ap/hostapd-wpa2-wpa3-pmf.conf': (render_hostapd_wpa2_wpa3_pmf(), 0o640),
        'etc/lab-ap/hostapd-eap-lab.conf': (render_hostapd_eap_lab(), 0o640),
        'etc/lab-ap/dnsmasq-lab.conf': (render_dnsmasq_lab(), 0o644),
        'usr/sbin/lab-ap-ctl': (render_lab_ap_ctl(), 0o755),
    }


def validate_kconfig_fragment(fragment_path: Path, receiver_config_path: Path) -> list[str]:
    errors = []
    if not fragment_path.is_file():
        return [f'missing Kconfig fragment: {fragment_path}']

    seen = {}
    for lineno, raw in enumerate(fragment_path.read_text(encoding='utf-8').splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        m_unset = re.match(r'^#\s*(CONFIG_[A-Z0-9_]+)\s+is not set$', line)
        if m_unset:
            seen[m_unset.group(1)] = 'n'
            continue
        if line.startswith('#'):
            continue
        m_set = re.match(r'^(CONFIG_[A-Z0-9_]+)=([ym])$', line)
        if not m_set:
            errors.append(f'{fragment_path.name}:{lineno}: invalid Kconfig line: {line}')
            continue
        seen[m_set.group(1)] = m_set.group(2)

    for sym in REQUIRED_KCONFIG_SYMBOLS:
        if seen.get(sym) not in ('y', 'm'):
            errors.append(f'{fragment_path.name}: missing required enabled symbol {sym}')
    if seen.get('CONFIG_NET_AIROHA_NPU') != 'n':
        errors.append(f'{fragment_path.name}: CONFIG_NET_AIROHA_NPU must stay explicitly disabled')

    # Verify default SDR receiver.config remains untouched (zero WLAN / zero BRIDGE).
    if receiver_config_path.is_file():
        rcv = receiver_config_path.read_text(encoding='utf-8')
        if '# CONFIG_WLAN is not set' not in rcv:
            errors.append('platform/linux/receiver.config must keep # CONFIG_WLAN is not set')
        if 'CONFIG_MT7996E=' in rcv:
            errors.append('platform/linux/receiver.config must never enable CONFIG_MT7996E')
    return errors


def validate_hostapd_conf(name: str, text: str) -> list[str]:
    errors = []
    kv = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if '=' not in line:
            errors.append(f'{name}:{lineno}: malformed hostapd line (missing =): {line}')
            continue
        k, v = line.split('=', 1)
        k, v = k.strip(), v.strip()
        if not re.match(r'^[a-z0-9_]+$', k):
            errors.append(f'{name}:{lineno}: invalid hostapd key {k!r}')
        kv[k] = v

    for req in ('interface', 'bridge', 'driver', 'ssid', 'bssid', 'hw_mode', 'channel', 'wpa', 'wpa_key_mgmt', 'ieee80211w'):
        if req not in kv or not kv[req]:
            errors.append(f'{name}: missing required hostapd key {req}')

    bssid = kv.get('bssid', '').lower()
    if not bssid.startswith(SAFE_LAB_MAC_PREFIX):
        errors.append(f'{name}: bssid {bssid!r} must use RFC 7042 documentation prefix {SAFE_LAB_MAC_PREFIX}*')
    ssid = kv.get('ssid', '')
    if not ssid.startswith('W1700K-LAB-'):
        errors.append(f'{name}: ssid {ssid!r} must use synthetic W1700K-LAB-* prefix')
    if FORBIDDEN_NAND_TOKENS.search(text):
        errors.append(f'{name}: must not reference /durable or NAND tools')
    return errors


def validate_all(overlay_map: dict[str, tuple[str, int]]) -> dict:
    errors = []
    errors.extend(validate_kconfig_fragment(FRAGMENT_PATH, RECEIVER_CONFIG_PATH))

    for rel, (content, _) in overlay_map.items():
        if rel.endswith('.conf') and 'hostapd-' in rel:
            errors.extend(validate_hostapd_conf(rel, content))
        if FORBIDDEN_NAND_TOKENS.search(content):
            errors.append(f'{rel}: references forbidden NAND/durable token')
        for mac in MAC_RE.findall(content):
            if not mac.lower().startswith(SAFE_LAB_MAC_PREFIX):
                errors.append(f'{rel}: non-documentation MAC address detected: {mac}')

    # Verify lab-ap-ctl passes POSIX sh -n syntax check.
    sh_bin = shutil.which('sh')
    if sh_bin:
        with tempfile.TemporaryDirectory(prefix='w1700k-lab-ap-') as tmp:
            ctl_path = Path(tmp) / 'lab-ap-ctl'
            ctl_path.write_text(overlay_map['usr/sbin/lab-ap-ctl'][0], encoding='utf-8', newline='\n')
            r = subprocess.run([sh_bin, '-n', str(ctl_path)], capture_output=True, text=True)
            if r.returncode != 0:
                errors.append(f'lab-ap-ctl sh -n failed: {r.stderr.strip()}')

    projected_total = sum(PROJECTED_BUDGET_BYTES.values())
    if projected_total > ROOTFS_HARD_CAP_BYTES:
        errors.append(
            f'projected Lab-AP image {projected_total} B exceeds UBI hard cap {ROOTFS_HARD_CAP_BYTES} B'
        )

    return {
        'ok': len(errors) == 0,
        'errors': errors,
        'projected_bytes': projected_total,
        'rootfs_hard_cap_bytes': ROOTFS_HARD_CAP_BYTES,
        'headroom_bytes': ROOTFS_HARD_CAP_BYTES - projected_total,
        'default_sdr_rootfs_delta_bytes': 0,
        'overlay_files': sorted(overlay_map),
    }


def write_overlay(out_dir: Path, overlay_map: dict[str, tuple[str, int]]) -> dict:
    resolved = out_dir.resolve()
    for forbidden in ((REPO_ROOT / 'platform/rootfs').resolve(), (REPO_ROOT / 'platform/linux').resolve()):
        if resolved == forbidden or forbidden in resolved.parents:
            raise ValueError(
                f'REFUSED: --output {resolved} must never target default SDR tree {forbidden}'
            )
    resolved.mkdir(parents=True, exist_ok=True)
    written = {}
    for rel, (content, mode) in overlay_map.items():
        dst = resolved / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode('utf-8')
        dst.write_bytes(raw)
        dst.chmod(mode)
        written[rel] = {
            'bytes': len(raw),
            'mode': oct(mode),
            'sha256': hashlib.sha256(raw).hexdigest(),
        }
    shutil.copyfile(FRAGMENT_PATH, resolved / 'kernel-lab-ap.fragment')
    manifest = {
        'target': 'w1700k-lab-ap-standalone',
        'host_side_only': True,
        'default_sdr_rootfs_delta_bytes': 0,
        'projected_bytes': sum(PROJECTED_BUDGET_BYTES.values()),
        'rootfs_hard_cap_bytes': ROOTFS_HARD_CAP_BYTES,
        'files': written,
    }
    (resolved / 'lab-ap-manifest.json').write_text(
        json.dumps(manifest, indent=2) + '\n', encoding='utf-8', newline='\n'
    )
    return manifest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument('--check', action='store_true', help='Validate recipe, Kconfig, hostapd syntax, sh -n, and NAND cap')
    ap.add_argument('--dry-run', action='store_true', help='Validate and print planned outputs without writing files')
    ap.add_argument('--output', type=Path, default=None, help='Write standalone Lab-AP overlay tree to this directory')
    ap.add_argument('--json', action='store_true', help='Emit machine-readable JSON output')
    args = ap.parse_args(argv)

    overlay_map = build_overlay_map()
    report = validate_all(overlay_map)
    if not report['ok']:
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            for e in report['errors']:
                print(f'ERROR: {e}', file=sys.stderr)
        return 1

    if args.output is not None and not args.dry_run:
        try:
            manifest = write_overlay(args.output.resolve(), overlay_map)
        except ValueError as exc:
            print(f'ERROR: {exc}', file=sys.stderr)
            return 2
        report['written'] = manifest

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        action = 'dry-run OK' if args.dry_run else ('wrote overlay' if args.output else 'check OK')
        print(
            f"lab-ap {action}: {len(overlay_map)} overlay files, "
            f"projected {report['projected_bytes']:,} / {ROOTFS_HARD_CAP_BYTES:,} B "
            f"(default SDR delta: 0 B)"
        )
    return 0


if __name__ == '__main__':
    sys.exit(main())
