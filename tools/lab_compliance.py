#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Authorized Shielded-Lab RF Compliance Waveform Generator & Bench Suite (T3-10).

Generates mathematically exact baseband IQ waveforms (.sigmf-data + SigMF v1.2
.sigmf-meta + .audit.json) for opt-in `--with-tx` (`w1700k-txd` / `PLAY_RING`)
laboratory testing inside an authorized 50-ohm cabled testbench or shielded RF
chamber:

  1. FCC Part 15.407 (Types 0-5) & ETSI EN 301 893 (Types 1-6) DFS radar pulse
     waveforms (exact PRI, pulse width, burst count, and LFM chirp for FCC Type 5
     and ETSI Type 4; staggered PRI for ETSI Types 5-6).
  2. Adjacent-channel blocker & receiver desensitization waveforms (CW tone,
     band-limited AWGN, and 52-subcarrier OFDM-like blocker at configurable offset
     and bandwidth).
  3. Built-in IQ verifier measuring pulse width, PRI, pulse count, and SNR (DFS)
     or target-offset vs victim-channel rejection (blocker) directly from disk.

SAFETY INTERLOCK (FAIL-CLOSED):
  - Defaults strictly to `--mode dry-run` (offline generation only) or
    `--mode loopback` (0 mW external RF, ePA strictly OFF).
  - `--mode cabled` REFUSES to run (exit code 2, zero files written) unless BOTH
    `--i-confirm-shielded-chamber` AND `--attenuation-db >= 30` (and safe TX
    power <= 0 dBm, delivered power <= -30 dBm) are explicitly provided.
"""
import argparse
from array import array
import hashlib
import json
import math
from pathlib import Path
import random
import re
import sys

SAFE_STEM_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$')
MAX_DFS_PULSES = 10_000

# Default MT7996 MRV5 DSP TX direct-IQ DAC rate (160 MHz / 9 ~= 17.777778 Msps).
DEFAULT_DSP_TX_RATE_HZ = 17_777_778.0
MIN_CABLED_ATTEN_DB = 30.0
MAX_CABLED_ATTEN_DB = 120.0
MAX_CABLED_TX_DBM = 0.0
MAX_DELIVERED_DBM = -30.0
MAX_IQ_SAMPLES = 8_000_000

# FCC Part 15.407 (KDB 905462 D02) & ETSI EN 301 893 v2.1.1 DFS radar profiles.
# pri_us_seq supports both fixed PRI ([pri]) and staggered multi-PRI ([p1, p2, ...]).
DFS_PROFILES = {
    'fcc-type0': {
        'standard': 'FCC Part 15.407',
        'description': 'FCC Short Pulse Type 0 (1 us PW, 1428 us PRI, 18 pulses)',
        'pw_us': 1.0,
        'pw_range_us': (1.0, 1.0),
        'pri_us_seq': [1428.0],
        'pri_range_us': (1428.0, 1428.0),
        'pulses': 18,
        'chirp_bw_mhz': 0.0,
    },
    'fcc-type1': {
        'standard': 'FCC Part 15.407',
        'description': 'FCC Short Pulse Type 1 (1 us PW, 518-3066 us PRI, 18 pulses)',
        'pw_us': 1.0,
        'pw_range_us': (1.0, 1.0),
        'pri_us_seq': [1428.0],
        'pri_range_us': (518.0, 3066.0),
        'pulses': 18,
        'chirp_bw_mhz': 0.0,
    },
    'fcc-type2': {
        'standard': 'FCC Part 15.407',
        'description': 'FCC Short Pulse Type 2 (1-5 us PW, 150-230 us PRI, 23-29 pulses)',
        'pw_us': 3.0,
        'pw_range_us': (1.0, 5.0),
        'pri_us_seq': [200.0],
        'pri_range_us': (150.0, 230.0),
        'pulses': 25,
        'chirp_bw_mhz': 0.0,
    },
    'fcc-type3': {
        'standard': 'FCC Part 15.407',
        'description': 'FCC Short Pulse Type 3 (6-10 us PW, 200-500 us PRI, 16-18 pulses)',
        'pw_us': 8.0,
        'pw_range_us': (6.0, 10.0),
        'pri_us_seq': [300.0],
        'pri_range_us': (200.0, 500.0),
        'pulses': 16,
        'chirp_bw_mhz': 0.0,
    },
    'fcc-type4': {
        'standard': 'FCC Part 15.407',
        'description': 'FCC Short Pulse Type 4 (11-20 us PW, 200-500 us PRI, 12-16 pulses)',
        'pw_us': 15.0,
        'pw_range_us': (11.0, 20.0),
        'pri_us_seq': [350.0],
        'pri_range_us': (200.0, 500.0),
        'pulses': 14,
        'chirp_bw_mhz': 0.0,
    },
    'fcc-type5': {
        'standard': 'FCC Part 15.407',
        'description': 'FCC Long Pulse Chirp Type 5 (50-100 us PW, 5-20 MHz LFM chirp, 1000-2000 us PRI)',
        'pw_us': 70.0,
        'pw_range_us': (50.0, 100.0),
        'pri_us_seq': [1200.0],
        'pri_range_us': (1000.0, 2000.0),
        'pulses': 3,
        'chirp_bw_mhz': 10.0,
    },
    'etsi-type1': {
        'standard': 'ETSI EN 301 893',
        'description': 'ETSI Type 1 (0.5-5 us PW, 1000-5000 us PRI, 10 pulses)',
        'pw_us': 1.0,
        'pw_range_us': (0.5, 5.0),
        'pri_us_seq': [1428.0],
        'pri_range_us': (1000.0, 5000.0),
        'pulses': 10,
        'chirp_bw_mhz': 0.0,
    },
    'etsi-type2': {
        'standard': 'ETSI EN 301 893',
        'description': 'ETSI Type 2 (0.5-15 us PW, 625-5000 us PRI, 15 pulses)',
        'pw_us': 2.0,
        'pw_range_us': (0.5, 15.0),
        'pri_us_seq': [1000.0],
        'pri_range_us': (625.0, 5000.0),
        'pulses': 15,
        'chirp_bw_mhz': 0.0,
    },
    'etsi-type3': {
        'standard': 'ETSI EN 301 893',
        'description': 'ETSI Type 3 (0.5-15 us PW, 250-435 us PRI, 25 pulses)',
        'pw_us': 5.0,
        'pw_range_us': (0.5, 15.0),
        'pri_us_seq': [300.0],
        'pri_range_us': (250.0, 435.0),
        'pulses': 25,
        'chirp_bw_mhz': 0.0,
    },
    'etsi-type4': {
        'standard': 'ETSI EN 301 893',
        'description': 'ETSI Type 4 LFM Chirp (20-30 us PW, 250-500 us PRI, 20 pulses)',
        'pw_us': 25.0,
        'pw_range_us': (20.0, 30.0),
        'pri_us_seq': [350.0],
        'pri_range_us': (250.0, 500.0),
        'pulses': 20,
        'chirp_bw_mhz': 3.0,
    },
    'etsi-type5': {
        'standard': 'ETSI EN 301 893',
        'description': 'ETSI Type 5 Staggered PRI (0.5-2 us PW, 2500-3333 us staggered PRI, 10 pulses)',
        'pw_us': 1.0,
        'pw_range_us': (0.5, 2.0),
        'pri_us_seq': [2500.0, 3000.0],
        'pri_range_us': (2500.0, 3333.0),
        'pulses': 10,
        'chirp_bw_mhz': 0.0,
    },
    'etsi-type6': {
        'standard': 'ETSI EN 301 893',
        'description': 'ETSI Type 6 Staggered PRI (0.5-2 us PW, 833-2500 us staggered PRI, 15 pulses)',
        'pw_us': 1.0,
        'pw_range_us': (0.5, 2.0),
        'pri_us_seq': [1000.0, 1400.0, 1800.0],
        'pri_range_us': (833.0, 2500.0),
        'pulses': 15,
        'chirp_bw_mhz': 0.0,
    },
}


class SafetyInterlockError(ValueError):
    """Raised when a cabled/shielded-chamber RF safety interlock fails."""


def check_safety_interlock(
    mode: str,
    confirm_shielded: bool,
    attenuation_db: float | None,
    tx_power_dbm: float,
) -> dict:
    """Enforce fail-closed RF safety interlocks. Raises SafetyInterlockError on refusal."""
    if mode not in ('dry-run', 'loopback', 'cabled'):
        raise SafetyInterlockError(f'unsupported mode {mode!r}; expected dry-run, loopback, or cabled')
    if not math.isfinite(tx_power_dbm):
        raise SafetyInterlockError('REFUSED: tx_power_dbm must be finite')
    if attenuation_db is not None and not math.isfinite(attenuation_db):
        raise SafetyInterlockError('REFUSED: attenuation_db must be finite when provided')

    if mode in ('dry-run', 'loopback'):
        return {
            'mode': mode,
            'external_rf_enabled': False,
            'epa_off': True,
            'shielded_chamber_confirmed': bool(confirm_shielded),
            'attenuation_db': round(attenuation_db, 2) if attenuation_db is not None else None,
            'tx_power_dbm': None if mode == 'dry-run' else -99.0,
            'delivered_power_dbm': None,
        }

    # Cabled / shielded chamber mode: fail-closed unless EVERY safety check passes.
    if not confirm_shielded:
        raise SafetyInterlockError(
            'REFUSED: --mode cabled requires explicit --i-confirm-shielded-chamber confirmation'
        )
    if attenuation_db is None or not math.isfinite(attenuation_db):
        raise SafetyInterlockError(
            f'REFUSED: --mode cabled requires finite --attenuation-db >= {MIN_CABLED_ATTEN_DB:.0f} dB'
        )
    if attenuation_db < MIN_CABLED_ATTEN_DB or attenuation_db > MAX_CABLED_ATTEN_DB:
        raise SafetyInterlockError(
            f'REFUSED: --attenuation-db {attenuation_db:.1f} dB outside safe cabled range '
            f'[{MIN_CABLED_ATTEN_DB:.0f}, {MAX_CABLED_ATTEN_DB:.0f}] dB'
        )
    if tx_power_dbm > MAX_CABLED_TX_DBM or tx_power_dbm < -60.0:
        raise SafetyInterlockError(
            f'REFUSED: --tx-power-dbm {tx_power_dbm:.1f} dBm outside safe lab range [-60, {MAX_CABLED_TX_DBM:.0f}] dBm'
        )
    delivered_dbm = tx_power_dbm - attenuation_db
    if delivered_dbm > MAX_DELIVERED_DBM:
        raise SafetyInterlockError(
            f'REFUSED: effective delivered power {delivered_dbm:.1f} dBm exceeds '
            f'safe receiver ceiling {MAX_DELIVERED_DBM:.0f} dBm'
        )
    return {
        'mode': 'cabled',
        'external_rf_enabled': True,
        'epa_off': False,
        'shielded_chamber_confirmed': True,
        'attenuation_db': round(attenuation_db, 2),
        'tx_power_dbm': round(tx_power_dbm, 2),
        'delivered_power_dbm': round(delivered_dbm, 2),
    }


def _clamp_int(v: float, lo: int, hi: int) -> int:
    iv = int(round(v))
    return lo if iv < lo else (hi if iv > hi else iv)


def pack_iq_samples(samples_i: list[float], samples_q: list[float], fmt: str) -> bytes:
    """Pack normalized [-1, +1] complex samples to cs16 (ci16_le) or MT7996 raw14 (u32 LE)."""
    n = len(samples_i)
    if fmt == 'cs16':
        buf = array('h', [0]) * (2 * n)
        for k in range(n):
            buf[2 * k] = _clamp_int(samples_i[k] * 32767.0, -32768, 32767)
            buf[2 * k + 1] = _clamp_int(samples_q[k] * 32767.0, -32768, 32767)
        if sys.byteorder != 'little':
            buf.byteswap()
        return buf.tobytes()
    if fmt == 'raw14':
        # Exact MT7996_IQ_WORD(i, q): I in [29:16], Q in [13:0], 14-bit signed two's complement.
        words = array('I', [0]) * n
        for k in range(n):
            iv = _clamp_int(samples_i[k] * 8191.0, -8192, 8191) & 0x3fff
            qv = _clamp_int(samples_q[k] * 8191.0, -8192, 8191) & 0x3fff
            words[k] = (iv << 16) | qv
        if sys.byteorder != 'little':
            words.byteswap()
        return words.tobytes()
    raise ValueError(f'unsupported IQ format {fmt!r}')


def unpack_iq_samples(data: bytes, fmt: str) -> tuple[list[float], list[float]]:
    """Unpack cs16 or MT7996 raw14 IQ bytes back to normalized [-1, +1] floats."""
    if fmt == 'cs16':
        if len(data) % 4 != 0:
            raise ValueError('cs16 byte length must be a multiple of 4')
        buf = array('h')
        buf.frombytes(data)
        if sys.byteorder != 'little':
            buf.byteswap()
        n = len(buf) // 2
        inv = 1.0 / 32767.0
        return [buf[2 * k] * inv for k in range(n)], [buf[2 * k + 1] * inv for k in range(n)]
    if fmt == 'raw14':
        if len(data) % 4 != 0:
            raise ValueError('raw14 byte length must be a multiple of 4')
        words = array('I')
        words.frombytes(data)
        if sys.byteorder != 'little':
            words.byteswap()
        inv = 1.0 / 8191.0
        out_i = [0.0] * len(words)
        out_q = [0.0] * len(words)
        for k, w in enumerate(words):
            iv = (((w >> 16) & 0x3fff) ^ 0x2000) - 0x2000
            qv = ((w & 0x3fff) ^ 0x2000) - 0x2000
            out_i[k] = iv * inv
            out_q[k] = qv * inv
        return out_i, out_q
    raise ValueError(f'unsupported IQ format {fmt!r}')


def generate_dfs_waveform(
    profile_name: str,
    sample_rate_hz: float = DEFAULT_DSP_TX_RATE_HZ,
    pw_us: float | None = None,
    pri_us: float | None = None,
    pulses: int | None = None,
    chirp_bw_mhz: float | None = None,
    freq_offset_mhz: float = 0.0,
    amplitude: float = 0.75,
    lead_us: float = 50.0,
    tail_us: float = 50.0,
    noise_floor: float = 0.0,
    seed: int = 1700,
) -> tuple[list[float], list[float], dict]:
    """Synthesize an exact FCC Part 15.407 / ETSI EN 301 893 DFS radar IQ waveform."""
    if profile_name not in DFS_PROFILES:
        raise ValueError(f'unknown DFS profile {profile_name!r}')
    if not (math.isfinite(sample_rate_hz) and sample_rate_hz >= 1e6):
        raise ValueError('sample_rate_hz must be finite and >= 1 MHz')
    if not (math.isfinite(amplitude) and 0.0 < amplitude <= 1.0):
        raise ValueError('amplitude must be finite and in (0, 1]')
    if not (math.isfinite(freq_offset_mhz) and math.isfinite(lead_us) and math.isfinite(tail_us)):
        raise ValueError('freq_offset_mhz, lead_us, and tail_us must be finite')
    if not (math.isfinite(noise_floor) and noise_floor >= 0.0):
        raise ValueError('noise_floor must be finite and >= 0')
    if lead_us < 0.0 or tail_us < 0.0:
        raise ValueError('lead_us and tail_us must be >= 0')

    spec = DFS_PROFILES[profile_name]
    eff_pw_us = spec['pw_us'] if pw_us is None else float(pw_us)
    eff_pri_seq = list(spec['pri_us_seq']) if pri_us is None else [float(pri_us)]
    eff_pulses = int(spec['pulses'] if pulses is None else pulses)
    eff_chirp_mhz = spec['chirp_bw_mhz'] if chirp_bw_mhz is None else float(chirp_bw_mhz)

    if not (math.isfinite(eff_pw_us) and math.isfinite(eff_chirp_mhz) and all(math.isfinite(p) for p in eff_pri_seq)):
        raise ValueError('DFS timing and chirp parameters must be finite')
    if eff_pw_us <= 0.0 or eff_pulses < 1 or eff_pulses > MAX_DFS_PULSES or any(p <= eff_pw_us for p in eff_pri_seq):
        raise ValueError(f'invalid DFS timing: require 1 <= pulses <= {MAX_DFS_PULSES} and every PRI > PW > 0')
    max_edge_hz = abs(freq_offset_mhz) * 1e6 + 0.5 * abs(eff_chirp_mhz) * 1e6
    if max_edge_hz >= 0.49 * sample_rate_hz:
        raise ValueError(
            f'DFS waveform spectrum ({max_edge_hz / 1e6:.2f} MHz) exceeds Nyquist ({0.5e-6 * sample_rate_hz:.2f} MHz)'
        )

    # Compute exact pulse start times (in seconds) and total sample count.
    starts_us = []
    t_us = max(0.0, float(lead_us))
    for p_idx in range(eff_pulses):
        starts_us.append(t_us)
        if p_idx + 1 < eff_pulses:
            t_us += eff_pri_seq[p_idx % len(eff_pri_seq)]
    total_us = starts_us[-1] + eff_pw_us + max(0.0, float(tail_us))
    n_total = int(math.ceil(total_us * 1e-6 * sample_rate_hz))
    if n_total <= 0 or n_total > MAX_IQ_SAMPLES:
        raise ValueError(f'DFS waveform sample count {n_total} exceeds cap {MAX_IQ_SAMPLES}')

    if noise_floor > 0.0:
        rng = random.Random(seed)
        sigma = noise_floor / math.sqrt(2.0)
        si = [rng.gauss(0.0, sigma) for _ in range(n_total)]
        sq = [rng.gauss(0.0, sigma) for _ in range(n_total)]
    else:
        si = [0.0] * n_total
        sq = [0.0] * n_total

    pw_s = eff_pw_us * 1e-6
    pw_samples = max(1, int(round(pw_s * sample_rate_hz)))
    f0_hz = freq_offset_mhz * 1e6
    chirp_hz = eff_chirp_mhz * 1e6
    two_pi = 2.0 * math.pi
    annotations = []

    for idx, st_us in enumerate(starts_us):
        s0 = int(round(st_us * 1e-6 * sample_rate_hz))
        s1 = min(n_total, s0 + pw_samples)
        actual_len = s1 - s0
        if actual_len <= 0:
            continue
        annotations.append({
            'core:sample_start': s0,
            'core:sample_count': actual_len,
            'core:label': f'{profile_name}#pulse{idx}',
        })
        # Exact continuous-phase baseband pulse (with optional symmetric LFM chirp).
        for k in range(actual_len):
            t_rel = (k / sample_rate_hz) - 0.5 * pw_s
            if chirp_hz != 0.0:
                phase = two_pi * (f0_hz * (k / sample_rate_hz) + 0.5 * (chirp_hz / pw_s) * t_rel * t_rel)
            else:
                phase = two_pi * f0_hz * ((s0 + k) / sample_rate_hz)
            si[s0 + k] += amplitude * math.cos(phase)
            sq[s0 + k] += amplitude * math.sin(phase)

    meta = {
        'kind': 'dfs',
        'profile': profile_name,
        'standard': spec['standard'],
        'description': spec['description'],
        'sample_rate_hz': sample_rate_hz,
        'n_samples': n_total,
        'pw_us': eff_pw_us,
        'pri_us_seq': eff_pri_seq,
        'pulses': eff_pulses,
        'chirp_bw_mhz': eff_chirp_mhz,
        'freq_offset_mhz': freq_offset_mhz,
        'amplitude': amplitude,
        'annotations': annotations,
    }
    return si, sq, meta


def verify_dfs_iq(
    samples_i: list[float],
    samples_q: list[float],
    sample_rate_hz: float,
    expected_pw_us: float,
    expected_pri_us_seq: list[float],
    expected_pulses: int,
) -> dict:
    """Measure pulse count, mean pulse width, PRIs, and pulse SNR directly on IQ samples."""
    n = len(samples_i)
    if n == 0:
        raise ValueError('empty IQ buffer')

    mags = [math.hypot(samples_i[k], samples_q[k]) for k in range(n)]
    peak = max(mags)
    if peak <= 1e-6:
        raise ValueError('IQ buffer has zero signal energy')
    thresh = 0.5 * peak

    # Extract contiguous pulse segments above 50% peak amplitude.
    pulses_found = []
    in_pulse = False
    start = 0
    for k, m in enumerate(mags):
        if m >= thresh and not in_pulse:
            in_pulse = True
            start = k
        elif m < thresh and in_pulse:
            in_pulse = False
            pulses_found.append((start, k))
    if in_pulse:
        pulses_found.append((start, n))

    pw_us_list = [(e - s) * 1e6 / sample_rate_hz for s, e in pulses_found]
    pri_us_list = [
        (pulses_found[i + 1][0] - pulses_found[i][0]) * 1e6 / sample_rate_hz
        for i in range(len(pulses_found) - 1)
    ]

    # Compute pulse RMS power vs off-pulse floor power.
    pulse_pwr_sum = 0.0
    pulse_cnt = 0
    noise_pwr_sum = 0.0
    noise_cnt = 0
    mask = bytearray(n)
    for s, e in pulses_found:
        for k in range(s, e):
            mask[k] = 1
    for k in range(n):
        p = samples_i[k] * samples_i[k] + samples_q[k] * samples_q[k]
        if mask[k]:
            pulse_pwr_sum += p
            pulse_cnt += 1
        else:
            noise_pwr_sum += p
            noise_cnt += 1

    pulse_rms_pwr = pulse_pwr_sum / max(1, pulse_cnt)
    noise_rms_pwr = noise_pwr_sum / max(1, noise_cnt)
    snr_db = 10.0 * math.log10(pulse_rms_pwr / max(noise_rms_pwr, 1e-12))

    mean_pw_us = sum(pw_us_list) / max(1, len(pw_us_list))
    max_pw_err_us = max((abs(v - expected_pw_us) for v in pw_us_list), default=float('inf'))

    pri_errs = []
    for idx, measured in enumerate(pri_us_list):
        want = expected_pri_us_seq[idx % len(expected_pri_us_seq)]
        pri_errs.append(abs(measured - want))
    max_pri_err_us = max(pri_errs) if pri_errs else 0.0

    tol_us = max(0.35, 2.0e6 / sample_rate_hz)
    ok = (
        len(pulses_found) == expected_pulses
        and max_pw_err_us <= tol_us
        and max_pri_err_us <= tol_us
        and snr_db >= 20.0
    )
    return {
        'passed': ok,
        'pulses_detected': len(pulses_found),
        'pulses_expected': expected_pulses,
        'mean_pw_us': round(mean_pw_us, 4),
        'max_pw_err_us': round(max_pw_err_us, 4),
        'measured_pris_us': [round(p, 3) for p in pri_us_list],
        'max_pri_err_us': round(max_pri_err_us, 4),
        'snr_db': round(snr_db, 2),
        'tolerance_us': round(tol_us, 4),
    }


def _windowed_sinc_lpf(cutoff_norm: float, n_taps: int = 31) -> list[float]:
    """Symmetric Blackman-windowed low-pass FIR taps for normalized cutoff in (0, 0.5)."""
    half = n_taps // 2
    taps = []
    for i in range(n_taps):
        m = i - half
        if m == 0:
            h = 2.0 * cutoff_norm
        else:
            h = math.sin(2.0 * math.pi * cutoff_norm * m) / (math.pi * m)
        w = 0.42 - 0.5 * math.cos(2.0 * math.pi * i / (n_taps - 1)) + 0.08 * math.cos(4.0 * math.pi * i / (n_taps - 1))
        taps.append(h * w)
    s = sum(taps)
    return [t / s for t in taps]


def generate_blocker_waveform(
    waveform: str,
    offset_mhz: float,
    sample_rate_hz: float = 80_000_000.0,
    bw_mhz: float = 16.0,
    n_samples: int = 8192,
    amplitude: float = 0.70,
    seed: int = 1700,
) -> tuple[list[float], list[float], dict]:
    """Generate an adjacent-channel blocker / desensitization baseband IQ waveform."""
    if waveform not in ('cw', 'awgn', 'ofdm'):
        raise ValueError(f'unsupported blocker waveform {waveform!r}')
    if not (math.isfinite(sample_rate_hz) and sample_rate_hz >= 1e6):
        raise ValueError('sample_rate_hz must be finite and >= 1 MHz')
    if not (math.isfinite(offset_mhz) and math.isfinite(bw_mhz) and math.isfinite(amplitude)):
        raise ValueError('offset_mhz, bw_mhz, and amplitude must be finite')
    if n_samples < 256 or n_samples > MAX_IQ_SAMPLES:
        raise ValueError(f'n_samples {n_samples} outside [256, {MAX_IQ_SAMPLES}]')
    if not (0.0 < amplitude <= 1.0):
        raise ValueError('amplitude must be in (0, 1]')

    eff_bw_mhz = 0.0 if waveform == 'cw' else float(bw_mhz)
    if waveform != 'cw' and eff_bw_mhz <= 0.0:
        raise ValueError(f'{waveform} blocker requires bw_mhz > 0')
    edge_hz = abs(offset_mhz) * 1e6 + 0.5 * eff_bw_mhz * 1e6
    if edge_hz >= 0.48 * sample_rate_hz:
        raise ValueError(
            f'blocker edge ({edge_hz / 1e6:.2f} MHz) exceeds usable Nyquist ({0.48e-6 * sample_rate_hz:.2f} MHz)'
        )

    rng = random.Random(seed)
    two_pi = 2.0 * math.pi

    if waveform == 'cw':
        w = two_pi * (offset_mhz * 1e6 / sample_rate_hz)
        si = [amplitude * math.cos(w * k) for k in range(n_samples)]
        sq = [amplitude * math.sin(w * k) for k in range(n_samples)]
    elif waveform == 'awgn':
        # Band-limited complex Gaussian noise via 31-tap Blackman-sinc LPF, then shifted to offset_mhz.
        cutoff = max(0.01, min(0.45, (0.5 * eff_bw_mhz * 1e6) / sample_rate_hz))
        taps = _windowed_sinc_lpf(cutoff, 31)
        pad = len(taps)
        raw_i = [rng.gauss(0.0, 1.0) for _ in range(n_samples + pad)]
        raw_q = [rng.gauss(0.0, 1.0) for _ in range(n_samples + pad)]
        bb_i = [0.0] * n_samples
        bb_q = [0.0] * n_samples
        for k in range(n_samples):
            ai = 0.0
            aq = 0.0
            for j, h in enumerate(taps):
                ai += h * raw_i[k + j]
                aq += h * raw_q[k + j]
            bb_i[k] = ai
            bb_q[k] = aq
        peak = max(max(abs(v) for v in bb_i), max(abs(v) for v in bb_q), 1e-9)
        scale = amplitude / peak
        w = two_pi * (offset_mhz * 1e6 / sample_rate_hz)
        si = [0.0] * n_samples
        sq = [0.0] * n_samples
        for k in range(n_samples):
            c = math.cos(w * k)
            s = math.sin(w * k)
            xi = bb_i[k] * scale
            xq = bb_q[k] * scale
            si[k] = xi * c - xq * s
            sq[k] = xi * s + xq * c
    else:
        # 52-subcarrier QPSK OFDM-like multitone blocker using IEEE 802.11 64-pt spacing
        # (subcarriers -26..-1, +1..+26 span +-0.40625*bw_mhz, preserving real channel guard bands).
        sub_spacing_hz = (eff_bw_mhz * 1e6) / 64.0
        # Precompute subcarrier frequencies & deterministic QPSK phases.
        subs = []
        for idx in range(-26, 27):
            if idx == 0:
                continue
            f_hz = offset_mhz * 1e6 + idx * sub_spacing_hz
            phi = rng.choice((0.25, 0.75, 1.25, 1.75)) * math.pi
            subs.append((two_pi * f_hz / sample_rate_hz, phi))
        raw_i = [0.0] * n_samples
        raw_q = [0.0] * n_samples
        for w_sub, phi in subs:
            for k in range(n_samples):
                ang = w_sub * k + phi
                raw_i[k] += math.cos(ang)
                raw_q[k] += math.sin(ang)
        peak = max(max(abs(v) for v in raw_i), max(abs(v) for v in raw_q), 1e-9)
        scale = amplitude / peak
        si = [v * scale for v in raw_i]
        sq = [v * scale for v in raw_q]

    meta = {
        'kind': 'blocker',
        'waveform': waveform,
        'offset_mhz': offset_mhz,
        'bw_mhz': eff_bw_mhz,
        'sample_rate_hz': sample_rate_hz,
        'n_samples': n_samples,
        'amplitude': amplitude,
        'seed': seed,
        'annotations': [{
            'core:sample_start': 0,
            'core:sample_count': n_samples,
            'core:label': f'blocker:{waveform}@{offset_mhz:+.1f}MHz',
        }],
    }
    return si, sq, meta


def _fft_radix2(re: list[float], im: list[float]) -> None:
    """In-place iterative Cooley-Tukey radix-2 complex FFT (N must be a power of 2)."""
    n = len(re)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            re[i], re[j] = re[j], re[i]
            im[i], im[j] = im[j], im[i]

    length = 2
    two_pi = 2.0 * math.pi
    while length <= n:
        half = length >> 1
        ang = -two_pi / length
        wlen_re = math.cos(ang)
        wlen_im = math.sin(ang)
        for i in range(0, n, length):
            w_re = 1.0
            w_im = 0.0
            for k in range(half):
                u_re = re[i + k]
                u_im = im[i + k]
                v_re = re[i + k + half] * w_re - im[i + k + half] * w_im
                v_im = re[i + k + half] * w_im + im[i + k + half] * w_re
                re[i + k] = u_re + v_re
                im[i + k] = u_im + v_im
                re[i + k + half] = u_re - v_re
                im[i + k + half] = u_im - v_im
                nw_re = w_re * wlen_re - w_im * wlen_im
                w_im = w_re * wlen_im + w_im * wlen_re
                w_re = nw_re
        length <<= 1


def verify_blocker_iq(
    samples_i: list[float],
    samples_q: list[float],
    sample_rate_hz: float,
    target_offset_mhz: float,
    bw_mhz: float,
) -> dict:
    """Verify blocker RMS power, PAPR, and true FFT integrated band power vs DC victim."""
    max_n = min(len(samples_i), 4096)
    n = 1 << (max_n.bit_length() - 1)
    if n < 256:
        raise ValueError('blocker IQ buffer too short for FFT verification (need >= 256 samples)')

    si = samples_i[:n]
    sq = samples_q[:n]
    pwrs = [si[k] * si[k] + sq[k] * sq[k] for k in range(n)]
    rms_pwr = sum(pwrs) / n
    peak_pwr = max(pwrs)
    papr_db = 10.0 * math.log10(peak_pwr / max(rms_pwr, 1e-12))

    # Hann-windowed radix-2 FFT to integrate true band power across all in-band bins
    # (avoids subcarrier nulls in OFDM and resolves CW/AWGN accurately at all BWs).
    two_pi = 2.0 * math.pi
    re = [0.0] * n
    im = [0.0] * n
    for k in range(n):
        hw = 0.5 - 0.5 * math.cos(two_pi * k / (n - 1))
        re[k] = si[k] * hw
        im[k] = sq[k] * hw
    _fft_radix2(re, im)

    bin_hz = sample_rate_hz / n
    target_hz = target_offset_mhz * 1e6
    # Integration half-bandwidth: occupied passband (~0.42 * bw_mhz, leaving IEEE 802.11
    # adjacent-channel guard bands; at least 3 FFT bins for CW Hann mainlobe).
    half_bw_hz = max(0.42 * bw_mhz * 1e6, 3.0 * bin_hz)

    def _band_power(center_hz: float) -> float:
        total = 0.0
        for b in range(n):
            f_hz = b * bin_hz if b < (n // 2) else (b - n) * bin_hz
            # Signed wrapped frequency distance in [-fs/2, +fs/2)
            df = ((f_hz - center_hz + 0.5 * sample_rate_hz) % sample_rate_hz) - 0.5 * sample_rate_hz
            if abs(df) <= half_bw_hz:
                total += re[b] * re[b] + im[b] * im[b]
        return total

    target_pwr = _band_power(target_hz)
    victim_pwr = _band_power(0.0)
    aclr_db = 10.0 * math.log10(target_pwr / max(victim_pwr, 1e-18))

    non_overlapping = abs(target_offset_mhz) > (0.6 * bw_mhz + 1.0)
    passed = (rms_pwr > 1e-4) and ((not non_overlapping) or (aclr_db >= 25.0))
    return {
        'passed': passed,
        'rms_dbfs': round(10.0 * math.log10(max(rms_pwr, 1e-12)), 2),
        'papr_db': round(papr_db, 2),
        'target_offset_mhz': target_offset_mhz,
        'victim_isolation_db': round(aclr_db, 2),
    }


def build_sigmf_meta(
    iq_filename: str,
    iq_sha256: str,
    iq_sha512: str,
    fmt: str,
    meta: dict,
    safety: dict,
    center_freq_hz: float,
) -> dict:
    """Build a compliant SigMF v1.2 metadata document."""
    # ci16_le = 4 B/sample (2 x int16); ru32_le = 4 B/sample (1 packed MT7996_IQ_WORD).
    datatype = 'ci16_le' if fmt == 'cs16' else 'ru32_le'
    return {
        'global': {
            'core:datatype': datatype,
            'core:sample_rate': meta['sample_rate_hz'],
            'core:version': '1.2.0',
            'core:sha512': iq_sha512,
            'core:description': (
                f"W1700K T3-10 shielded-lab compliance waveform ({meta['kind']}); "
                f"mode={safety['mode']}"
            ),
            'core:author': 'w1700k-lab-compliance',
            'w1700k:iq_file': iq_filename,
            'w1700k:iq_sha256': iq_sha256,
            'w1700k:packing': 'cs16' if fmt == 'cs16' else 'mt7996_raw14',
            'w1700k:compliance_profile': {k: v for k, v in meta.items() if k != 'annotations'},
            'w1700k:safety_interlock': safety,
        },
        'captures': [
            {
                'core:sample_start': 0,
                'core:frequency': center_freq_hz,
            }
        ],
        'annotations': meta.get('annotations', []),
    }


def write_outputs(
    out_dir: Path,
    stem: str,
    iq_bytes: bytes,
    fmt: str,
    meta: dict,
    safety: dict,
    verification: dict,
    center_freq_hz: float,
) -> dict:
    if not SAFE_STEM_RE.match(stem) or '..' in stem:
        raise ValueError(f'unsafe output file stem {stem!r}')
    if not (math.isfinite(center_freq_hz) and center_freq_hz > 0.0):
        raise ValueError('center_freq_hz must be finite and > 0')

    iq_path = out_dir / f'{stem}.sigmf-data'
    meta_path = out_dir / f'{stem}.sigmf-meta'
    audit_path = out_dir / f'{stem}.audit.json'

    iq_sha256 = hashlib.sha256(iq_bytes).hexdigest()
    iq_sha512 = hashlib.sha512(iq_bytes).hexdigest()
    sigmf = build_sigmf_meta(iq_path.name, iq_sha256, iq_sha512, fmt, meta, safety, center_freq_hz)
    # Serialize strictly with allow_nan=False BEFORE touching disk so failures leave 0 files.
    meta_text = json.dumps(sigmf, indent=2, allow_nan=False) + '\n'
    audit = {
        'tool': 'tools/lab_compliance.py',
        'iq_file': str(iq_path),
        'sigmf_meta_file': str(meta_path),
        'iq_bytes': len(iq_bytes),
        'iq_sha256': iq_sha256,
        'iq_sha512': iq_sha512,
        'sigmf_meta_sha256': hashlib.sha256(meta_text.encode('utf-8')).hexdigest(),
        'format': fmt,
        'safety': safety,
        'profile': {k: v for k, v in meta.items() if k != 'annotations'},
        'verification': verification,
    }
    audit_text = json.dumps(audit, indent=2, allow_nan=False) + '\n'

    out_dir.mkdir(parents=True, exist_ok=True)
    iq_path.write_bytes(iq_bytes)
    meta_path.write_text(meta_text, encoding='utf-8', newline='\n')
    audit_path.write_text(audit_text, encoding='utf-8', newline='\n')
    return audit


def _add_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument('--mode', choices=('dry-run', 'loopback', 'cabled'), default='dry-run',
                   help='RF safety mode (default: dry-run; cabled requires --i-confirm-shielded-chamber + --attenuation-db >= 30)')
    p.add_argument('--i-confirm-shielded-chamber', action='store_true',
                   help='Explicit operator confirmation that output is terminated in a 50-ohm cabled bench or shielded RF chamber')
    p.add_argument('--attenuation-db', type=float, default=None,
                   help='Inline fixed RF attenuation in dB (required >= 30 dB for --mode cabled)')
    p.add_argument('--tx-power-dbm', type=float, default=-10.0,
                   help='Configured TX level in dBm (default: -10 dBm; <= 0 dBm for --mode cabled)')
    p.add_argument('--format', choices=('cs16', 'raw14'), default='cs16',
                   help='IQ sample packing (cs16 for w1700k-txd PLAY_RING, or MT7996 raw14)')
    p.add_argument('--center-freq-mhz', type=float, default=5260.0,
                   help='Nominal center frequency in MHz recorded in SigMF metadata')
    p.add_argument('--out-dir', type=Path, default=Path('build/lab-compliance'),
                   help='Output directory for .sigmf-data, .sigmf-meta, and .audit.json')
    p.add_argument('--name', type=str, default=None, help='Output file stem')
    p.add_argument('--json', action='store_true', help='Print machine-readable JSON summary')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest='cmd', required=True)

    sub.add_parser('list-profiles', help='List all built-in FCC Part 15.407 & ETSI EN 301 893 DFS profiles')

    p_dfs = sub.add_parser('dfs', help='Generate & verify FCC/ETSI DFS radar compliance IQ waveform')
    p_dfs.add_argument('--profile', choices=sorted(DFS_PROFILES), default='fcc-type0')
    p_dfs.add_argument('--sample-rate-hz', type=float, default=DEFAULT_DSP_TX_RATE_HZ)
    p_dfs.add_argument('--pw-us', type=float, default=None)
    p_dfs.add_argument('--pri-us', type=float, default=None)
    p_dfs.add_argument('--pulses', type=int, default=None)
    p_dfs.add_argument('--chirp-bw-mhz', type=float, default=None)
    p_dfs.add_argument('--freq-offset-mhz', type=float, default=0.0)
    p_dfs.add_argument('--amplitude', type=float, default=0.75)
    p_dfs.add_argument('--lead-us', type=float, default=50.0)
    p_dfs.add_argument('--tail-us', type=float, default=50.0)
    _add_common_args(p_dfs)

    p_blk = sub.add_parser('blocker', help='Generate & verify adjacent-channel blocker IQ waveform')
    p_blk.add_argument('--waveform', choices=('cw', 'awgn', 'ofdm'), default='ofdm')
    p_blk.add_argument('--offset-mhz', type=float, default=20.0)
    p_blk.add_argument('--bw-mhz', type=float, default=16.0)
    p_blk.add_argument('--sample-rate-hz', type=float, default=80_000_000.0)
    p_blk.add_argument('--samples', type=int, default=8192)
    p_blk.add_argument('--amplitude', type=float, default=0.70)
    p_blk.add_argument('--seed', type=int, default=1700)
    _add_common_args(p_blk)

    args = ap.parse_args(argv)

    if args.cmd == 'list-profiles':
        for name in sorted(DFS_PROFILES):
            p = DFS_PROFILES[name]
            print(f"{name:<12} {p['standard']:<18} PW={p['pw_us']:>5.1f}us  PRI={p['pri_us_seq']}  N={p['pulses']}  chirp={p['chirp_bw_mhz']}MHz")
        return 0

    try:
        safety = check_safety_interlock(
            args.mode,
            args.i_confirm_shielded_chamber,
            args.attenuation_db,
            args.tx_power_dbm,
        )
    except SafetyInterlockError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    try:
        if args.name is not None and (not SAFE_STEM_RE.match(args.name) or '..' in args.name):
            raise ValueError(f'unsafe --name {args.name!r}; allowed: [A-Za-z0-9][A-Za-z0-9._-]* without ..')
        if not (math.isfinite(args.center_freq_mhz) and args.center_freq_mhz > 0.0):
            raise ValueError('--center-freq-mhz must be finite and > 0')
        if args.cmd == 'dfs':
            si, sq, meta = generate_dfs_waveform(
                args.profile,
                sample_rate_hz=args.sample_rate_hz,
                pw_us=args.pw_us,
                pri_us=args.pri_us,
                pulses=args.pulses,
                chirp_bw_mhz=args.chirp_bw_mhz,
                freq_offset_mhz=args.freq_offset_mhz,
                amplitude=args.amplitude,
                lead_us=args.lead_us,
                tail_us=args.tail_us,
            )
            iq_bytes = pack_iq_samples(si, sq, args.format)
            ri, rq = unpack_iq_samples(iq_bytes, args.format)
            ver = verify_dfs_iq(ri, rq, meta['sample_rate_hz'], meta['pw_us'], meta['pri_us_seq'], meta['pulses'])
            stem = args.name or f'dfs_{args.profile}_{args.format}'
        else:
            si, sq, meta = generate_blocker_waveform(
                args.waveform,
                offset_mhz=args.offset_mhz,
                sample_rate_hz=args.sample_rate_hz,
                bw_mhz=args.bw_mhz,
                n_samples=args.samples,
                amplitude=args.amplitude,
                seed=args.seed,
            )
            iq_bytes = pack_iq_samples(si, sq, args.format)
            ri, rq = unpack_iq_samples(iq_bytes, args.format)
            ver = verify_blocker_iq(ri, rq, meta['sample_rate_hz'], meta['offset_mhz'], meta['bw_mhz'])
            stem = args.name or f'blocker_{args.waveform}_{args.format}'

        audit = write_outputs(
            args.out_dir,
            stem,
            iq_bytes,
            args.format,
            meta,
            safety,
            ver,
            args.center_freq_mhz * 1e6,
        )
    except ValueError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(audit, indent=2))
    else:
        print(
            f"[T3-10] {stem}: {audit['iq_bytes']} B ({args.format}) mode={safety['mode']} "
            f"verify={'PASS' if ver['passed'] else 'FAIL'}"
        )
    return 0 if ver['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
