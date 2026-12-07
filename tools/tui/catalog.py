# SPDX-License-Identifier: MIT
"""Package catalog and SquashFS budget adapter for the W1700K TUI.

Consumes `tools/pkg_manager.py` and `services/manifest.json` when available, with a
graceful built-in fallback loader aligned 1:1 with the PKG-01 contract when running
on branches where `pkg_manager.py` is not yet merged.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[2]
ROOTFS_HARD_CAP = 7_618_560
ROLLBACK_SAFE_THRESHOLD = 5_500_000
DEFAULT_BASE_SQUASHFS_BYTES = 3_550_000
# Typical zstd compression ratio for stripped static AArch64 ELF binaries in SquashFS.
FALLBACK_ZSTD_RATIO = 0.48


@dataclass(frozen=True)
class PackageInfo:
    """Normalized metadata for one W1700K service/package."""

    id: str
    name: str
    description: str
    category: str = 'service'
    required: bool = False
    default_selected: bool = False
    radio_owner: bool = False
    ports: tuple[str, ...] = ()
    binaries: tuple[str, ...] = ()
    overlay_files: tuple[str, ...] = ()
    built_artifacts: tuple[str, ...] = ()
    build_target: str | None = None
    depends_on: tuple[str, ...] = ()
    recommends: tuple[str, ...] = ()
    conflicts_with: tuple[str, ...] = ()
    est_squashfs_bytes: int = 0
    opt_in: bool = False
    status: str = 'implemented'
    roadmap_id: str | None = None

    @property
    def is_tx(self) -> bool:
        return self.id == 'tx' or self.category == 'tx'

    @property
    def is_implemented(self) -> bool:
        return self.status == 'implemented'

    @property
    def ports_display(self) -> str:
        return ', '.join(self.ports) if self.ports else '—'

    @property
    def depends_display(self) -> str:
        return ', '.join(self.depends_on) if self.depends_on else '—'


@dataclass(frozen=True)
class ProfileInfo:
    """Named package preset profile."""

    id: str
    name: str
    description: str
    packages: tuple[str, ...]


@dataclass(frozen=True)
class SelectionResult:
    """Result of resolving a user package selection against dependencies and conflicts."""

    resolved_ids: tuple[str, ...]
    requested_ids: tuple[str, ...] = ()
    auto_added: tuple[str, ...] = ()
    required_kept: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    radio_owners: tuple[str, ...] = ()
    requires_tx: bool = False

    @property
    def ok(self) -> bool:
        return not self.conflicts


@dataclass(frozen=True)
class BudgetReport:
    """Projected SquashFS rootfs size versus NAND UBI hard cap and OTA rollback threshold."""

    base_bytes: int
    packages_bytes: int
    projected_bytes: int
    hard_limit: int = ROOTFS_HARD_CAP
    rollback_threshold: int = ROLLBACK_SAFE_THRESHOLD
    remaining_bytes: int = 0
    rollback_margin_bytes: int = 0
    status: str = 'ok'  # 'ok' | 'rollback_warn' | 'exceeds_cap'
    per_package_bytes: dict[str, int] = field(default_factory=dict)
    measured_count: int = 0

    @property
    def exceeds_cap(self) -> bool:
        return self.status == 'exceeds_cap' or self.projected_bytes > self.hard_limit

    @property
    def rollback_warn(self) -> bool:
        return (
            not self.exceeds_cap
            and (self.status == 'rollback_warn' or self.projected_bytes > self.rollback_threshold)
        )

    @property
    def pct_of_cap(self) -> float:
        if self.hard_limit <= 0:
            return 0.0
        return (100.0 * self.projected_bytes) / self.hard_limit


# Fallback manifest aligned 1:1 with PKG-01 services/manifest.json & tools/pkg_manager.py.
FALLBACK_MANIFEST: dict[str, Any] = {
    'schema_version': 1,
    'rootfs_hard_cap_bytes': ROOTFS_HARD_CAP,
    'rollback_safe_bytes': ROLLBACK_SAFE_THRESHOLD,
    'base_squashfs_bytes': DEFAULT_BASE_SQUASHFS_BYTES,
    'packages': [
        {
            'id': 'base',
            'name': 'Base OS & Radio Driver',
            'description': 'BusyBox, musl, Dropbear SSH, system-update, w1700k_sdr.ko, MT7996 firmware',
            'category': 'core',
            'required': True,
            'default_selected': True,
            'radio_owner': False,
            'ports': [22],
            'binaries': [],
            'built_artifacts': [],
            'overlay_files': ['etc/inittab', 'usr/sbin/w1700k-network', 'usr/sbin/w1700k-dhcp'],
            'build_target': 'firmware',
            'depends_on': [],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 0,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'hub',
            'name': 'Control Hub',
            'description': 'Always-on HTTP service launcher, CPU meter, and radio handoff coordinator',
            'category': 'core',
            'required': True,
            'default_selected': True,
            'radio_owner': False,
            'ports': [80],
            'binaries': ['usr/sbin/w1700k-hubd'],
            'built_artifacts': ['services/hub/build/unit/w1700k-hubd'],
            'overlay_files': ['usr/sbin/w1700k-hub', 'etc/w1700k/hub.conf'],
            'build_target': 'hub',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 95_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'sdr',
            'name': 'Wideband SDR Stream',
            'description': '40-320 Msps tri-band UDP IQ streaming launcher for host tools & SoapySDR',
            'category': 'sdr',
            'required': False,
            'default_selected': True,
            'radio_owner': True,
            'ports': [7700],
            'binaries': ['usr/sbin/w1700k-sdrd'],
            'built_artifacts': ['services/hub/build/unit/w1700k-sdrd'],
            'overlay_files': ['usr/sbin/w1700k-sdr', 'etc/w1700k/sdr.conf'],
            'build_target': 'hub',
            'depends_on': ['base'],
            'recommends': ['hub'],
            'conflicts_with': [],
            'est_squashfs_bytes': 48_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'sniffer',
            'name': '802.11 Wi-Fi Sniffer',
            'description': 'Tri-band 2.4/5/6 GHz wideband + HW-MAC PCAPng sniffer stream',
            'category': 'wifi',
            'required': False,
            'default_selected': True,
            'radio_owner': True,
            'ports': [57012],
            'binaries': ['usr/sbin/w1700k-sniffd'],
            'built_artifacts': ['services/sniffer/build/unit/w1700k-sniffd'],
            'overlay_files': ['usr/sbin/w1700k-sniffer'],
            'build_target': 'sniffer',
            'depends_on': ['base'],
            'recommends': ['gps'],
            'conflicts_with': [],
            'est_squashfs_bytes': 220_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'sigwatch',
            'name': 'SigWatch Counter-Surveillance',
            'description': 'Tri-band Wi-Fi + passive EFR32 BLE counter-surveillance & RemoteID alerts',
            'category': 'security',
            'required': False,
            'default_selected': True,
            'radio_owner': False,
            'ports': [57018],
            'binaries': ['usr/sbin/w1700k-sigwatchd'],
            'built_artifacts': ['services/sigwatch/build/unit/w1700k-sigwatchd'],
            'overlay_files': ['usr/sbin/w1700k-sigwatch', 'etc/w1700k/sigwatch.conf'],
            'build_target': 'sigwatch',
            'depends_on': ['sniffer'],
            'recommends': ['gps'],
            'conflicts_with': [],
            'est_squashfs_bytes': 140_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'gps',
            'name': 'GNSS / GPS Viewer',
            'description': 'AG3352Q skyplot, WAAS/SBAS, RTK RTCM3 stream, NMEA mirror & L1 jamming scanner',
            'category': 'gnss',
            'required': False,
            'default_selected': True,
            'radio_owner': False,
            'ports': [57019, 57020, 57021],
            'binaries': ['usr/sbin/w1700k-gpsd'],
            'built_artifacts': ['services/gps/build/unit/w1700k-gpsd'],
            'overlay_files': ['usr/sbin/w1700k-gps', 'usr/sbin/w1700k-gpsview', 'etc/w1700k/gpsview.conf'],
            'build_target': 'gps',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 125_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'elrs',
            'name': 'ExpressLRS 2.4 GHz',
            'description': '80-channel passive LoRa & FLRC FHSS tracker with CRSF/MAVLink telemetry',
            'category': 'uas',
            'required': False,
            'default_selected': True,
            'radio_owner': True,
            'ports': [57013],
            'binaries': ['usr/sbin/w1700k-elrsd'],
            'built_artifacts': ['services/elrs/build/unit/w1700k-elrsd'],
            'overlay_files': ['usr/sbin/w1700k-elrs', 'etc/w1700k/elrs.conf'],
            'build_target': 'elrs',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 115_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'esb',
            'name': 'nRF24 / ESB / XN297',
            'description': '126-channel 2.4 GHz GFSK ESB, Legacy & XN297 sniffer + Wireshark PCAP',
            'category': 'ism',
            'required': False,
            'default_selected': True,
            'radio_owner': True,
            'ports': [57014, 57015],
            'binaries': ['usr/sbin/w1700k-esbd'],
            'built_artifacts': ['services/esb/build/unit/w1700k-esbd'],
            'overlay_files': ['usr/sbin/w1700k-esb', 'etc/w1700k/esb.conf'],
            'build_target': 'esb',
            'depends_on': ['base'],
            'recommends': ['esb-video'],
            'conflicts_with': [],
            'est_squashfs_bytes': 130_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'esb-video',
            'name': 'ESB Video Monitor',
            'description': 'Live 4:2:0 JPEG video wall & FHSS telemetry companion over /tmp/esb.sock',
            'category': 'ism',
            'required': False,
            'default_selected': True,
            'radio_owner': False,
            'ports': [57017],
            'binaries': ['usr/sbin/w1700k-esb-videod'],
            'built_artifacts': ['services/esb-video/build/unit/w1700k-esb-videod'],
            'overlay_files': ['usr/sbin/w1700k-esb-video', 'etc/w1700k/esb-video.conf'],
            'build_target': 'esb-video',
            'depends_on': ['esb'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 135_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'droneid',
            'name': 'DJI OcuSync DroneID',
            'description': 'Passive 2.4/5.8 GHz OFDM + LTE Turbo RemoteID decoder & radar map',
            'category': 'uas',
            'required': False,
            'default_selected': True,
            'radio_owner': True,
            'ports': [57016],
            'binaries': ['usr/sbin/w1700k-droneidd'],
            'built_artifacts': ['services/droneid/build/unit/w1700k-droneidd'],
            'overlay_files': ['usr/sbin/w1700k-droneid', 'etc/w1700k/droneid.conf'],
            'build_target': 'droneid',
            'depends_on': ['base'],
            'recommends': ['gps'],
            'conflicts_with': [],
            'est_squashfs_bytes': 145_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'spectrum',
            'name': 'On-Unit RF Spectrum',
            'description': 'Viewer-gated 2.4/5/6 GHz ICAP0 spectrum & waterfall analyzer SPA',
            'category': 'rf',
            'required': False,
            'default_selected': True,
            'radio_owner': True,
            'ports': [57022],
            'binaries': ['usr/sbin/w1700k-specd'],
            'built_artifacts': ['services/spectrum/build/unit/w1700k-specd'],
            'overlay_files': ['usr/sbin/w1700k-spectrum', 'etc/w1700k/spectrum.conf'],
            'build_target': 'spectrum',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 110_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'radar',
            'name': 'Wi-Fi Micro-Doppler Radar',
            'description': 'Coherent dual-RX OFDM CSI micro-Doppler, Detail vitals & Range spatial SPA',
            'category': 'rf',
            'required': False,
            'default_selected': True,
            'radio_owner': True,
            'ports': [57023],
            'binaries': ['usr/sbin/w1700k-radard'],
            'built_artifacts': ['services/radar/build/unit/w1700k-radard'],
            'overlay_files': ['usr/sbin/w1700k-radar', 'etc/w1700k/radar.conf'],
            'build_target': 'radar',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 135_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'netd',
            'name': 'Plug-and-Play Network & .local Supervisor',
            'description': 'Required DHCP-client-first + static/udhcpd fallback network supervisor with mDNS/LLMNR responder',
            'category': 'core',
            'required': True,
            'default_selected': True,
            'radio_owner': False,
            'ports': [5353, 5355],
            'binaries': ['usr/sbin/w1700k-netd'],
            'built_artifacts': ['services/netd/build/unit/w1700k-netd'],
            'overlay_files': [],
            'build_target': 'netd',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 53_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'mesh',
            'name': 'Multi-Unit Mesh Coordinator',
            'description': 'Zero-config multi-unit LAN discovery, HMAC-SHA256 pairing, leader election, and RF partitioning',
            'category': 'networking',
            'required': False,
            'default_selected': True,
            'radio_owner': False,
            'ports': [57030, 57024],
            'binaries': ['usr/sbin/w1700k-meshd'],
            'built_artifacts': ['services/mesh/build/unit/w1700k-meshd'],
            'overlay_files': ['usr/sbin/w1700k-mesh', 'usr/sbin/w1700k-mesh-slice', 'etc/w1700k/mesh.conf'],
            'build_target': 'mesh',
            'depends_on': ['base', 'hub', 'netd'],
            'recommends': ['gps'],
            'conflicts_with': [],
            'est_squashfs_bytes': 55_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'ddcd',
            'name': '1 GbE Narrowband DDC Exporter',
            'description': 'Multi-VFO wideband-to-narrowband digital downconverter exporting 1.25-20 Msps & rtl_tcp over 1 GbE',
            'category': 'sdr',
            'required': False,
            'default_selected': True,
            'radio_owner': True,
            'ports': [57025, 57026, 57027, 57028, 57029, 1234],
            'binaries': ['usr/sbin/w1700k-ddcd'],
            'built_artifacts': ['services/ddc/build/unit/w1700k-ddcd'],
            'overlay_files': ['usr/sbin/w1700k-ddc', 'etc/w1700k/ddc.conf'],
            'build_target': 'ddc',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 65_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'fpvd',
            'name': 'Analog 5.8/2.4 GHz FPV Video Decoder',
            'description': 'Live 5.8 GHz (48 ch) & 2.4 GHz analog NTSC/PAL FM video receiver, 4-ch mosaic & MJPEG SPA',
            'category': 'video',
            'required': False,
            'default_selected': True,
            'radio_owner': True,
            'ports': [57030],
            'binaries': ['usr/sbin/w1700k-fpvd'],
            'built_artifacts': ['services/fpv/build/unit/w1700k-fpvd'],
            'overlay_files': ['usr/sbin/w1700k-fpv', 'etc/w1700k/fpv.conf'],
            'build_target': 'fpv',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 75_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'wfb',
            'name': 'OpenIPC / WFB-ng 5.8 GHz HD FPV',
            'description': 'Zero-contention companion to w1700k-sniffd decoding OpenIPC / WFB-ng H.264/H.265 video on :57031',
            'category': 'video',
            'required': False,
            'default_selected': False,
            'radio_owner': False,
            'ports': [57031],
            'binaries': ['usr/sbin/w1700k-wfbd'],
            'built_artifacts': ['services/wfb/build/unit/w1700k-wfbd'],
            'overlay_files': ['usr/sbin/w1700k-wfb', 'etc/w1700k/wfb.conf'],
            'build_target': 'wfb',
            'depends_on': ['base', 'sniffer'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 88_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'auracast',
            'name': 'BLE Audio / Auracast BIS + LC3 Receiver',
            'description': 'Live 2.4 GHz BLE Audio / Auracast BIS + AES-128-CCM + pure-C LC3 audio SPA on :57032',
            'category': 'audio',
            'required': False,
            'default_selected': False,
            'radio_owner': True,
            'ports': [57032],
            'binaries': ['usr/sbin/w1700k-auracastd'],
            'built_artifacts': ['services/auracast/build/unit/w1700k-auracastd'],
            'overlay_files': ['usr/sbin/w1700k-auracast', 'etc/w1700k/auracast.conf'],
            'build_target': 'auracast',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 95_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'tap',
            'name': 'Inline 1G/10G L2 Network Tap & LAN Recon',
            'description': 'Strictly passive AF_PACKET L2/L3/L4/TLS JA4 tap with /work/captures/tap PCAPng ring on :57033',
            'category': 'networking',
            'required': False,
            'default_selected': False,
            'radio_owner': False,
            'ports': [57033],
            'binaries': ['usr/sbin/w1700k-tapd'],
            'built_artifacts': ['services/tap/build/unit/w1700k-tapd'],
            'overlay_files': ['usr/sbin/w1700k-tap', 'etc/w1700k/tap.conf'],
            'build_target': 'tap',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 75_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'ism',
            'name': '2.4 GHz Multi-Protocol ISM Sniffer (BLE + 802.15.4)',
            'description': 'Wideband 160 Msps 40-ch BLE 1M/2M + 16-ch IEEE 802.15.4 Zigbee/Thread sniffer on :57034/:57035',
            'category': 'ism',
            'required': False,
            'default_selected': False,
            'radio_owner': True,
            'ports': [57034, 57035],
            'binaries': ['usr/sbin/w1700k-ismd'],
            'built_artifacts': ['services/ism/build/unit/w1700k-ismd'],
            'overlay_files': ['usr/sbin/w1700k-ism', 'etc/w1700k/ism.conf'],
            'build_target': 'ism',
            'depends_on': ['base'],
            'recommends': [],
            'conflicts_with': [],
            'est_squashfs_bytes': 95_000,
            'opt_in': False,
            'status': 'implemented',
        },
        {
            'id': 'tx',
            'name': '3-Band Full-Duplex TX SDR',
            'description': 'Opt-in --with-tx arbitrary-IQ transmit service (boot-disabled, loopback default)',
            'category': 'tx',
            'required': False,
            'default_selected': False,
            'radio_owner': True,
            'ports': [7701, 7702],
            'binaries': ['usr/sbin/w1700k-txd'],
            'built_artifacts': ['services/tx/build/unit/w1700k-txd'],
            'overlay_files': ['usr/sbin/w1700k-tx', 'etc/w1700k/tx.conf'],
            'build_target': 'tx',
            'depends_on': ['base'],
            'recommends': ['hub'],
            'conflicts_with': [],
            'est_squashfs_bytes': 150_000,
            'opt_in': True,
            'status': 'implemented',
        },
    ],
    'profiles': {
        'minimal': {
            'name': 'Minimal (Hub + Wideband SDR)',
            'description': 'Smallest footprint with Control Hub, Network Supervisor, and host IQ streaming only',
            'packages': ['base', 'hub', 'netd', 'sdr'],
        },
        'default': {
            'name': 'Default (All RX Services)',
            'description': 'Standard receive-only suite (all standard RX services, no TX)',
            'packages': [
                'base', 'hub', 'netd', 'mesh', 'sdr', 'sniffer', 'sigwatch', 'gps',
                'elrs', 'esb', 'esb-video', 'droneid', 'spectrum', 'radar', 'ddcd', 'fpvd',
            ],
        },
        'counter-uas': {
            'name': 'Counter-UAS',
            'description': 'DroneID, ExpressLRS, SigWatch, Wi-Fi Sniffer, GPS & RF Spectrum',
            'packages': ['base', 'hub', 'netd', 'sdr', 'sniffer', 'sigwatch', 'gps', 'elrs', 'droneid', 'spectrum'],
        },
        'ism-esb': {
            'name': 'ISM / ESB + Video',
            'description': '2.4 GHz BLE + 802.15.4 ISM sniffer, nRF24/ESB/XN297, ESB video monitor, RF Spectrum & GPS',
            'packages': ['base', 'hub', 'netd', 'sdr', 'ism', 'esb', 'esb-video', 'spectrum', 'gps'],
        },
        'rf-survey': {
            'name': 'RF Survey & Radar',
            'description': 'Wideband SDR, RF Spectrum, Micro-Doppler Radar, DDC, Wi-Fi Sniffer, SigWatch & GPS',
            'packages': ['base', 'hub', 'netd', 'sdr', 'sniffer', 'sigwatch', 'gps', 'spectrum', 'radar', 'ddcd'],
        },
        'fpv': {
            'name': 'FPV Analog & Digital HD Suite',
            'description': 'Analog 5.8/2.4 GHz FPV (fpvd), OpenIPC / WFB-ng 5.8 GHz HD FPV (wfb), ELRS, DroneID & Spectrum',
            'packages': ['base', 'hub', 'netd', 'sdr', 'sniffer', 'fpvd', 'wfb', 'elrs', 'droneid', 'spectrum', 'gps'],
        },
        'audio': {
            'name': 'BLE Audio / Auracast & Wireless Audio Suite',
            'description': 'Live BLE Audio / Auracast BIS + LC3, Spectrum Analyzer (audio demod), ESB & GPS',
            'packages': ['base', 'hub', 'netd', 'sdr', 'auracast', 'spectrum', 'esb', 'gps'],
        },
        'netops': {
            'name': 'Network Tap & Passive Recon Suite',
            'description': 'Inline 1G/10G L2 Network Tap (tap), Mesh, Wi-Fi Sniffer, SigWatch, Wideband SDR & GPS',
            'packages': ['base', 'hub', 'netd', 'mesh', 'tap', 'sdr', 'sniffer', 'sigwatch', 'gps'],
        },
        'full': {
            'name': 'Full (All RX + Opt-In TX)',
            'description': 'Every implemented receive service plus opt-in --with-tx 3-band TX SDR',
            'packages': [
                'base', 'hub', 'netd', 'mesh', 'sdr', 'sniffer', 'sigwatch', 'gps',
                'elrs', 'esb', 'esb-video', 'droneid', 'spectrum', 'radar', 'ddcd',
                'fpvd', 'wfb', 'auracast', 'tap', 'ism', 'tx',
            ],
        },
    },
}


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _as_str_tuple(val: Any) -> tuple[str, ...]:
    if not val:
        return ()
    if isinstance(val, (str, int)):
        return (str(val),)
    return tuple(str(x) for x in val)


def _normalize_package(raw: Any) -> PackageInfo:
    pkg_id = str(_get_field(raw, 'id', ''))
    return PackageInfo(
        id=pkg_id,
        name=str(_get_field(raw, 'name', pkg_id)),
        description=str(_get_field(raw, 'description', '')),
        category=str(_get_field(raw, 'category', 'service')),
        required=bool(_get_field(raw, 'required', False)),
        default_selected=bool(_get_field(raw, 'default_selected', False)),
        radio_owner=bool(_get_field(raw, 'radio_owner', False)),
        ports=_as_str_tuple(_get_field(raw, 'ports', ())),
        binaries=_as_str_tuple(_get_field(raw, 'binaries', ())),
        overlay_files=_as_str_tuple(_get_field(raw, 'overlay_files', ())),
        built_artifacts=_as_str_tuple(_get_field(raw, 'built_artifacts', ())),
        build_target=_get_field(raw, 'build_target', None),
        depends_on=_as_str_tuple(_get_field(raw, 'depends_on', ())),
        recommends=_as_str_tuple(_get_field(raw, 'recommends', ())),
        conflicts_with=_as_str_tuple(_get_field(raw, 'conflicts_with', ())),
        est_squashfs_bytes=int(_get_field(raw, 'est_squashfs_bytes', 0) or 0),
        opt_in=bool(_get_field(raw, 'opt_in', pkg_id == 'tx')),
        status=str(_get_field(raw, 'status', 'implemented')),
        roadmap_id=_get_field(raw, 'roadmap_id', None),
    )


def _normalize_profiles(raw_profiles: Any) -> list[ProfileInfo]:
    out: list[ProfileInfo] = []
    if isinstance(raw_profiles, dict):
        for pid, entry in raw_profiles.items():
            if isinstance(entry, dict):
                out.append(ProfileInfo(
                    id=str(pid),
                    name=str(entry.get('name', pid)),
                    description=str(entry.get('description', '')),
                    packages=_as_str_tuple(entry.get('packages', ())),
                ))
            elif isinstance(entry, (list, tuple)):
                out.append(ProfileInfo(
                    id=str(pid),
                    name=str(pid),
                    description='',
                    packages=_as_str_tuple(entry),
                ))
            else:
                out.append(ProfileInfo(
                    id=str(_get_field(entry, 'id', pid)),
                    name=str(_get_field(entry, 'name', pid)),
                    description=str(_get_field(entry, 'description', '')),
                    packages=_as_str_tuple(_get_field(entry, 'packages', ())),
                ))
    elif isinstance(raw_profiles, (list, tuple)):
        for entry in raw_profiles:
            pid = str(_get_field(entry, 'id', _get_field(entry, 'name', '')))
            out.append(ProfileInfo(
                id=pid,
                name=str(_get_field(entry, 'name', pid)),
                description=str(_get_field(entry, 'description', '')),
                packages=_as_str_tuple(_get_field(entry, 'packages', ())),
            ))
    return out


def _load_pkg_manager_module(root: Path) -> Any | None:
    path = root / 'tools/pkg_manager.py'
    if not path.is_file():
        return None
    mod_name = 'w1700k_pkg_manager'
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(mod_name)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        if prev is None:
            sys.modules.pop(mod_name, None)
        else:
            sys.modules[mod_name] = prev
        return None
    return mod


class CatalogAdapter:
    """Unified package catalog + dependency resolver + SquashFS budget calculator."""

    def __init__(
        self,
        root: Path = ROOT,
        pkg_manager_module: Any | None = None,
        manifest_override: dict[str, Any] | None = None,
        include_planned: bool = False,
    ) -> None:
        self.root = Path(root)
        self.include_planned = include_planned
        self._pkg_mgr = pkg_manager_module if pkg_manager_module is not None else (
            None if manifest_override is not None else _load_pkg_manager_module(self.root)
        )
        self._manifest: Any = None
        self.source: str = 'fallback'
        self.hard_limit: int = ROOTFS_HARD_CAP
        self.rollback_threshold: int = ROLLBACK_SAFE_THRESHOLD
        self.base_bytes: int = DEFAULT_BASE_SQUASHFS_BYTES
        self._packages: list[PackageInfo] = []
        self._packages_by_id: dict[str, PackageInfo] = {}
        self._profiles: list[ProfileInfo] = []
        self._profiles_by_id: dict[str, ProfileInfo] = {}
        self._load(manifest_override)

    @property
    def has_pkg_manager(self) -> bool:
        return self._pkg_mgr is not None

    def _load(self, manifest_override: dict[str, Any] | None) -> None:
        if manifest_override is not None:
            self._manifest = manifest_override
            self.source = 'override'
            self._ingest_manifest_dict(manifest_override)
            return

        if self._pkg_mgr is not None and hasattr(self._pkg_mgr, 'load_manifest'):
            try:
                self._manifest = self._pkg_mgr.load_manifest()
                self.source = 'pkg_manager'
                self._ingest_from_pkg_manager()
                return
            except Exception:
                self._pkg_mgr = None

        manifest_path = self.root / 'services/manifest.json'
        if manifest_path.is_file():
            try:
                data = json.loads(manifest_path.read_text(encoding='utf-8'))
                self._manifest = data
                self.source = 'manifest.json'
                self._ingest_manifest_dict(data)
                return
            except Exception:
                pass

        self._manifest = FALLBACK_MANIFEST
        self.source = 'fallback'
        self._ingest_manifest_dict(FALLBACK_MANIFEST)

    def _ingest_from_pkg_manager(self) -> None:
        pm = self._pkg_mgr
        if hasattr(pm, 'list_packages'):
            try:
                raw_pkgs = pm.list_packages(self._manifest, include_planned=self.include_planned)
            except TypeError:
                raw_pkgs = pm.list_packages(self._manifest)
        else:
            raw_pkgs = _get_field(self._manifest, 'packages', [])
        if isinstance(raw_pkgs, dict):
            raw_pkgs = list(raw_pkgs.values())
        self._packages = [_normalize_package(p) for p in raw_pkgs]
        self._packages_by_id = {p.id: p for p in self._packages}

        raw_profiles = pm.list_profiles(self._manifest) if hasattr(pm, 'list_profiles') else _get_field(self._manifest, 'profiles', {})
        self._profiles = _normalize_profiles(raw_profiles)
        self._profiles_by_id = {p.id: p for p in self._profiles}

        self.hard_limit = int(
            _get_field(self._manifest, 'rootfs_hard_cap_bytes')
            or _get_field(self._manifest, 'rootfs_limit_bytes')
            or getattr(pm, 'ROOTFS_HARD_CAP_BYTES', None)
            or ROOTFS_HARD_CAP
        )
        self.rollback_threshold = int(
            _get_field(self._manifest, 'rollback_safe_bytes')
            or getattr(pm, 'ROLLBACK_SAFE_BYTES', None)
            or ROLLBACK_SAFE_THRESHOLD
        )
        self.base_bytes = int(
            _get_field(self._manifest, 'base_squashfs_bytes')
            or getattr(pm, 'DEFAULT_BASE_BYTES', None)
            or DEFAULT_BASE_SQUASHFS_BYTES
        )

    def _ingest_manifest_dict(self, data: dict[str, Any]) -> None:
        raw_pkgs = data.get('packages', [])
        if isinstance(raw_pkgs, dict):
            raw_pkgs = [{'id': k, **v} if isinstance(v, dict) else v for k, v in raw_pkgs.items()]
        pkgs = [_normalize_package(p) for p in raw_pkgs]
        if not self.include_planned:
            pkgs = [p for p in pkgs if p.is_implemented]
        self._packages = pkgs
        self._packages_by_id = {p.id: p for p in self._packages}
        self._profiles = _normalize_profiles(data.get('profiles', {}))
        self._profiles_by_id = {p.id: p for p in self._profiles}
        self.hard_limit = int(
            data.get('rootfs_hard_cap_bytes', data.get('rootfs_limit_bytes', ROOTFS_HARD_CAP))
        )
        self.rollback_threshold = int(data.get('rollback_safe_bytes', ROLLBACK_SAFE_THRESHOLD))
        base_pkg = self._packages_by_id.get('base')
        if data.get('base_squashfs_bytes') is not None:
            self.base_bytes = int(data['base_squashfs_bytes'])
        elif base_pkg is not None and base_pkg.est_squashfs_bytes > 0:
            self.base_bytes = int(base_pkg.est_squashfs_bytes)
        else:
            self.base_bytes = DEFAULT_BASE_SQUASHFS_BYTES

    def list_packages(self) -> list[PackageInfo]:
        return list(self._packages)

    def get_package(self, pkg_id: str) -> PackageInfo | None:
        return self._packages_by_id.get(pkg_id)

    def list_profiles(self) -> list[ProfileInfo]:
        return list(self._profiles)

    def get_profile(self, profile_id: str) -> ProfileInfo | None:
        return self._profiles_by_id.get(profile_id)

    def default_selection(self) -> list[str]:
        if 'default' in self._profiles_by_id:
            return list(self._profiles_by_id['default'].packages)
        return [p.id for p in self._packages if p.required or p.default_selected]

    def resolve_selection(
        self,
        selected_ids: Iterable[str] | None = None,
        profile: str | None = None,
        exclude_ids: Iterable[str] | None = None,
        with_tx: bool | None = None,
    ) -> SelectionResult:
        sel: list[str] | None = None if selected_ids is None else list(selected_ids)
        exc: list[str] | None = None if exclude_ids is None else list(exclude_ids)

        if self._pkg_mgr is not None and hasattr(self._pkg_mgr, 'resolve_selection'):
            try:
                res = self._call_pkg_mgr_resolve(sel, profile=profile, exclude_ids=exc, with_tx=with_tx)
                if res is not None:
                    return res
            except Exception:
                pass

        return self._fallback_resolve(sel, profile=profile, exclude_ids=exc, with_tx=with_tx)

    def _call_pkg_mgr_resolve(
        self,
        selected_ids: list[str] | None,
        profile: str | None,
        exclude_ids: list[str] | None,
        with_tx: bool | None,
    ) -> SelectionResult | None:
        pm = self._pkg_mgr
        fn = pm.resolve_selection
        try:
            raw = fn(
                selected_ids,
                profile=profile,
                exclude_ids=exclude_ids,
                manifest=self._manifest,
                with_tx=with_tx,
            )
        except TypeError:
            raw = fn(selected_ids, profile=profile, exclude_ids=exclude_ids)

        resolved = _as_str_tuple(
            _get_field(raw, 'resolved')
            or _get_field(raw, 'resolved_ids')
            or _get_field(raw, 'packages')
            or ()
        )
        requested = _as_str_tuple(_get_field(raw, 'requested', selected_ids or ()))
        auto_added = _as_str_tuple(_get_field(raw, 'auto_added', ()))
        required_kept = tuple(
            pid for pid in resolved
            if (pkg := self._packages_by_id.get(pid)) is not None and pkg.required and pid not in requested
        )
        conflicts = _as_str_tuple(_get_field(raw, 'conflicts', ()))
        warnings = _as_str_tuple(_get_field(raw, 'warnings', ()))
        radio_owners = _as_str_tuple(_get_field(raw, 'radio_owners', ()))
        requires_tx = bool(_get_field(raw, 'requires_tx', 'tx' in resolved))
        return SelectionResult(
            resolved_ids=resolved,
            requested_ids=requested,
            auto_added=auto_added,
            required_kept=required_kept,
            conflicts=conflicts,
            warnings=warnings,
            radio_owners=radio_owners,
            requires_tx=requires_tx,
        )

    def _fallback_resolve(
        self,
        selected_ids: list[str] | None,
        profile: str | None,
        exclude_ids: list[str] | None,
        with_tx: bool | None,
    ) -> SelectionResult:
        requested: list[str] = []
        warnings: list[str] = []
        if profile:
            prof = self._profiles_by_id.get(profile)
            if prof is None:
                warnings.append(f'Unknown profile: {profile}')
            else:
                requested.extend(prof.packages)
        if selected_ids is None:
            if not profile:
                requested.extend(self.default_selection())
        else:
            for pid in selected_ids:
                if pid not in self._packages_by_id:
                    warnings.append(f'Unknown package ignored: {pid}')
                    continue
                if pid not in requested:
                    requested.append(pid)
        if with_tx is True and 'tx' in self._packages_by_id and 'tx' not in requested:
            requested.append('tx')

        exclude_set = set(exclude_ids or ())
        if with_tx is False:
            exclude_set.add('tx')

        required_kept: list[str] = []
        working: set[str] = set()
        for pid in requested:
            if pid in exclude_set:
                pkg = self._packages_by_id.get(pid)
                if pkg and pkg.required:
                    required_kept.append(pid)
                    working.add(pid)
                    warnings.append(f'Required package cannot be excluded: {pid}')
                continue
            working.add(pid)

        # Always include required packages
        for pkg in self._packages:
            if pkg.required and pkg.id not in working:
                working.add(pkg.id)
                if pkg.id not in required_kept:
                    required_kept.append(pkg.id)

        # Transitive dependency closure
        auto_added: list[str] = []
        changed = True
        while changed:
            changed = False
            for pid in list(working):
                pkg = self._packages_by_id.get(pid)
                if not pkg:
                    continue
                for dep in pkg.depends_on:
                    if dep in self._packages_by_id and dep not in working:
                        working.add(dep)
                        auto_added.append(dep)
                        if dep in exclude_set:
                            warnings.append(f'Re-added excluded dependency "{dep}" required by "{pid}"')
                        changed = True

        # Detect conflicts
        conflicts: list[str] = []
        for pid in sorted(working):
            pkg = self._packages_by_id.get(pid)
            if not pkg:
                continue
            for other in pkg.conflicts_with:
                if other in working and pid < other:
                    conflicts.append(f'{pid} conflicts with {other}')

        ordered = tuple(p.id for p in self._packages if p.id in working)
        radio_owners = tuple(p.id for p in self._packages if p.id in working and p.radio_owner)
        return SelectionResult(
            resolved_ids=ordered,
            requested_ids=tuple(requested),
            auto_added=tuple(auto_added),
            required_kept=tuple(required_kept),
            conflicts=tuple(conflicts),
            warnings=tuple(warnings),
            radio_owners=radio_owners,
            requires_tx='tx' in working,
        )

    def estimate_squashfs_budget(
        self,
        resolved_ids: Iterable[str],
        base_bytes: int | None = None,
        built_dir: Path | None = None,
    ) -> BudgetReport:
        ids = list(resolved_ids)
        if self._pkg_mgr is not None and hasattr(self._pkg_mgr, 'estimate_squashfs_budget'):
            try:
                res = self._call_pkg_mgr_budget(ids, base_bytes=base_bytes, built_dir=built_dir)
                if res is not None:
                    return res
            except Exception:
                pass
        return self._fallback_budget(ids, base_bytes=base_bytes, built_dir=built_dir)

    def _call_pkg_mgr_budget(
        self,
        resolved_ids: list[str],
        base_bytes: int | None,
        built_dir: Path | None,
    ) -> BudgetReport | None:
        pm = self._pkg_mgr
        kwargs: dict[str, Any] = {}
        if base_bytes is not None:
            kwargs['base_bytes'] = base_bytes
        if built_dir is not None:
            kwargs['built_dir'] = built_dir
        try:
            raw = pm.estimate_squashfs_budget(resolved_ids, manifest=self._manifest, **kwargs)
        except TypeError:
            raw = pm.estimate_squashfs_budget(resolved_ids, **kwargs)

        projected = int(_get_field(raw, 'projected_bytes', _get_field(raw, 'total_bytes', 0)))
        hard_limit = int(
            _get_field(raw, 'hard_limit_bytes', _get_field(raw, 'hard_limit', self.hard_limit))
        )
        rollback = int(
            _get_field(raw, 'rollback_safe_bytes', _get_field(raw, 'rollback_threshold', self.rollback_threshold))
        )
        b_bytes = int(_get_field(raw, 'base_bytes', base_bytes if base_bytes is not None else self.base_bytes))
        p_bytes = int(_get_field(raw, 'packages_bytes', max(0, projected - b_bytes)))
        remaining = int(_get_field(raw, 'remaining_hard_bytes', hard_limit - projected))
        rollback_margin = int(_get_field(raw, 'remaining_rollback_bytes', rollback - projected))
        status = str(_get_field(raw, 'status', ''))
        if status not in ('ok', 'rollback_warn', 'exceeds_cap'):
            status = (
                'exceeds_cap' if projected > hard_limit
                else ('rollback_warn' if projected > rollback else 'ok')
            )
        per_pkg: dict[str, int] = {}
        items = _get_field(raw, 'items', None)
        if items:
            for item in items:
                per_pkg[str(_get_field(item, 'id', ''))] = int(_get_field(item, 'bytes', 0))
        else:
            per_pkg = dict(_get_field(raw, 'per_package_bytes', {}) or {})
        measured_count = int(_get_field(raw, 'measured_count', 0))
        return BudgetReport(
            base_bytes=b_bytes,
            packages_bytes=p_bytes,
            projected_bytes=projected,
            hard_limit=hard_limit,
            rollback_threshold=rollback,
            remaining_bytes=remaining,
            rollback_margin_bytes=rollback_margin,
            status=status,
            per_package_bytes=per_pkg,
            measured_count=measured_count,
        )

    def _package_estimated_bytes(self, pkg: PackageInfo, built_dir: Path) -> tuple[int, bool]:
        artifacts = pkg.built_artifacts or pkg.binaries
        if artifacts:
            measured = 0
            all_present = True
            for rel in artifacts:
                p = built_dir / rel
                if p.is_file():
                    measured += int(p.stat().st_size * FALLBACK_ZSTD_RATIO)
                else:
                    all_present = False
                    break
            if all_present and measured > 0:
                return measured, True
        return pkg.est_squashfs_bytes, False

    def _fallback_budget(
        self,
        resolved_ids: list[str],
        base_bytes: int | None,
        built_dir: Path | None,
    ) -> BudgetReport:
        b_bytes = self.base_bytes if base_bytes is None else int(base_bytes)
        search_root = built_dir if built_dir is not None else self.root
        per_pkg: dict[str, int] = {}
        pkg_total = 0
        measured_count = 0
        seen: set[str] = set()
        for pid in resolved_ids:
            if pid in seen:
                continue
            seen.add(pid)
            pkg = self._packages_by_id.get(pid)
            if pkg is None:
                continue
            if pid == 'base':
                per_pkg['base'] = b_bytes
                continue
            est, measured = self._package_estimated_bytes(pkg, search_root)
            if measured:
                measured_count += 1
            per_pkg[pid] = est
            pkg_total += est
        projected = b_bytes + pkg_total
        if projected > self.hard_limit:
            status = 'exceeds_cap'
        elif projected > self.rollback_threshold:
            status = 'rollback_warn'
        else:
            status = 'ok'
        return BudgetReport(
            base_bytes=b_bytes,
            packages_bytes=pkg_total,
            projected_bytes=projected,
            hard_limit=self.hard_limit,
            rollback_threshold=self.rollback_threshold,
            remaining_bytes=self.hard_limit - projected,
            rollback_margin_bytes=self.rollback_threshold - projected,
            status=status,
            per_package_bytes=per_pkg,
            measured_count=measured_count,
        )

    def build_targets_for(self, resolved_ids: Iterable[str]) -> list[str]:
        """Deduplicated build targets corresponding to the selected packages."""
        ids = list(resolved_ids)
        if self._pkg_mgr is not None and hasattr(self._pkg_mgr, 'selected_build_targets'):
            try:
                return list(self._pkg_mgr.selected_build_targets(ids, manifest=self._manifest))
            except Exception:
                pass
        targets: list[str] = []
        for pid in ids:
            pkg = self._packages_by_id.get(pid)
            if not pkg or not pkg.build_target:
                continue
            if pkg.build_target not in targets:
                targets.append(pkg.build_target)
        return targets

    def selection_includes_tx(self, resolved_ids: Iterable[str]) -> bool:
        for pid in resolved_ids:
            pkg = self._packages_by_id.get(pid)
            if pkg and pkg.is_tx:
                return True
        return 'tx' in set(resolved_ids)


def format_bytes(num_bytes: int) -> str:
    """Format byte counts concisely for TUI display."""
    sign = '-' if num_bytes < 0 else ''
    n = abs(int(num_bytes))
    if n >= 1_048_576:
        return f'{sign}{n / 1_048_576:.2f} MiB'
    if n >= 1024:
        return f'{sign}{n / 1024:.1f} KiB'
    return f'{sign}{n} B'
