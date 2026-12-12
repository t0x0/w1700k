# SPDX-License-Identifier: MIT
"""Regression tests for `--packing full` export-stall handling and reporting.

Covers:
- 160 Msps on a 5 Gbps link auto-selecting `full` (4.53 Gbit/s within LINK_FILL).
- Mid-stream `w1700k fw` snapshot matching the running `full` state (`op=8`, `arg0=2`,
  `req=ack+1`, `wa_start=2`, frozen outer-loop beats while streaming, resuming on stop).
- Mid-stream fatal export failure (`-ENOBUFS` / -105) where the pump stops and drains the
  producer: `poll()` / `status` surface the error, release the route, subsequent `stop` is a
  clean no-op, and restart works without a firmware reload.
- Old-driver `stop()` seeing `export.result = -105`: raises `ControlError` (CLI exit 1), sets
  `state.error`, and still restores two-channel count and AGC.
- Drain-only `-ETIMEDOUT` (-110) staying warning-only (`Result.ok` True, `stop` exits 0, no
  `state.error`).
- Clean `full` stop (`export.result=0`), `W1700K_SDR_EXPORT_SHORT` unsent warning, combined
  producer overrun + export failure, other non-zero export errnos, and `pci.c`/`export.c`/`pump.c`
  kernel wiring invariants.
"""
import argparse
import io
import json
import re
import struct
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import host_fake
from host_fake import ROOT
from w1700k import cli, controller, stream, wm
from w1700k.controller import ControlError, Controller, LINK_FILL, handle, packing_for


def _result_page(status, wa_status=0x101, chunks=1000, cycles=720_000_000):
    values = [0] * (len(stream.RES32) + 2 * len(stream.RES64))
    values[0] = status
    values[stream.RES32.index('wa_status')] = wa_status
    values[len(stream.RES32)] = chunks & 0xFFFFFFFF
    values[len(stream.RES32) + 1] = chunks >> 32
    values[len(stream.RES32) + 2] = cycles & 0xFFFFFFFF
    values[len(stream.RES32) + 3] = cycles >> 32
    return struct.pack('<2I', stream.DONE_MAGIC, status) + bytes(8) + struct.pack(f'<{len(values)}I', *values)


class ExportResultUnit(unittest.TestCase):
    """Low-level `stream.py` export error classification and Result properties."""

    def test_clean_export_result_zero(self):
        reader = {'at': 'stream', 'result': 0, 'export': {'result': 0, 'slices': 1000, 'unsent': 0}}
        res = stream.parse_result(_result_page(7), reader)
        self.assertIsNone(stream.export_error_text(reader))
        self.assertIsNone(res.export_error)
        self.assertTrue(res.ok)
        self.assertEqual(res.text, 'stopped')
        self.assertEqual(res.detail, 'stopped')

    def test_enobufs_is_fatal_export_error(self):
        reader = {'at': 'stream', 'result': -105,
                  'export': {'result': stream.EXPORT_ENOBUFS, 'slices': 0, 'unsent': 1024, 'max_lag': 1536}}
        res = stream.parse_result(_result_page(7), reader)
        self.assertEqual(stream.EXPORT_ENOBUFS, -105)
        self.assertFalse(res.ok)
        self.assertIn('-ENOBUFS', res.export_error)
        self.assertIn('-105', res.export_error)
        self.assertIn('1024 completions not sent', res.export_error)
        self.assertEqual(res.detail, res.export_error)

    def test_drain_only_etimedout_is_warning_only(self):
        reader = {'at': 'stream', 'result': 0,
                  'export': {'result': stream.EXPORT_ETIMEDOUT, 'slices': 990, 'unsent': 10, 'max_lag': 32}}
        res = stream.parse_result(_result_page(7), reader)
        self.assertEqual(stream.EXPORT_ETIMEDOUT, -110)
        self.assertIsNone(stream.export_error_text(reader))
        self.assertIsNone(res.export_error)
        self.assertTrue(res.ok)
        self.assertEqual(res.detail, 'stopped')

    def test_other_nonzero_export_errno_is_fatal(self):
        reader = {'at': 'stream', 'result': -5, 'export': {'result': -5, 'slices': 10, 'unsent': 0}}
        res = stream.parse_result(_result_page(7), reader)
        self.assertFalse(res.ok)
        self.assertEqual(res.export_error, 'driver export failed (-5)')
        self.assertEqual(res.detail, 'driver export failed (-5)')

    def test_overrun_combined_with_export_failure(self):
        reader = {'at': 'stream', 'result': -105,
                  'export': {'result': -105, 'slices': 0, 'unsent': 512, 'max_lag': 1536}}
        res = stream.parse_result(_result_page(3), reader)
        self.assertTrue(res.overrun)
        self.assertFalse(res.ok)
        self.assertEqual(res.text, 'overrun')
        self.assertIn('overrun', res.detail)
        self.assertIn('-ENOBUFS', res.detail)
        self.assertIn('512 completions not sent', res.detail)
        self.assertEqual(res.detail, f'overrun; {res.export_error}')

    def test_short_unsent_with_zero_result_is_not_fatal(self):
        reader = {'at': 'stream', 'result': 0,
                  'export': {'result': 0, 'slices': 900, 'unsent': 100, 'max_lag': 1536}}
        res = stream.parse_result(_result_page(7), reader)
        self.assertIsNone(res.export_error)
        self.assertTrue(res.ok)
        self.assertEqual(res.detail, 'stopped')

    def test_malformed_reader_or_export_fields_do_not_crash(self):
        for bad in (None, 'not a dict', [], {'export': None}, {'export': 'bad'},
                    {'export': {'result': True}}, {'export': {'result': '-105'}},
                    {'export': {'result': 0}}):
            with self.subTest(reader=bad):
                self.assertIsNone(stream.export_error_text(bad))
        # Non-int / bool / non-positive unsent is ignored while still reporting the fatal code.
        for bad_unsent in (True, '500', -3, 0, None):
            with self.subTest(unsent=bad_unsent):
                msg = stream.export_error_text({'export': {'result': -105, 'unsent': bad_unsent}})
                self.assertEqual(msg, 'driver export fell behind the ring (-ENOBUFS, -105)')


class FullPackingAndExportStall(unittest.TestCase):
    def setUp(self):
        self.tmp = host_fake.temp_dir()
        self.config = host_fake.make_config(self.tmp.name)
        self.unit = host_fake.FakeUnit()
        self.dev = self.unit.device
        self.events = []
        self.ctl = Controller(self.config, emit=self.events.append, unit=self.unit)
        self.ctl.attach()

    def tearDown(self):
        self.ctl.close()
        self.tmp.cleanup()

    def _start_full_160_5g(self):
        self.ctl.load(1)
        self.ctl.configure(1, sample_rate=160_000_000)
        self.dev.link_mbps = 5000
        self.dev.radio_commands.clear()
        self.events.clear()
        self.ctl.start()

    def _log_events(self):
        return [(e['level'], e['text']) for e in self.events if e.get('event') == 'log']

    def _run_cli(self, argv):
        """Invoke `cli.main(argv)` against self.config and self.unit, capturing exit code & streams."""
        stdout, stderr = io.StringIO(), io.StringIO()

        def make_ctl(cfg, emit=None):
            return Controller(cfg, emit=emit, unit=self.unit)

        with mock.patch.object(cli.config_mod, 'load', return_value=self.config), \
                mock.patch.object(cli, 'Controller', side_effect=make_ctl), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            rc = cli.main(argv)
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_160msps_5gbps_auto_selects_full(self):
        """160 Msps on 5 Gbps exceeds raw capacity and auto-selects `full` (~4.53 Gbit/s <= LINK_FILL)."""
        raw_bps = stream.wire_rate('raw', 160_000_000)
        full_bps = stream.wire_rate('full', 160_000_000)
        cap_bps = 5000 * 1e6 * LINK_FILL
        self.assertGreater(raw_bps, cap_bps)
        self.assertAlmostEqual(full_bps / 1e9, 4.53125, places=5)
        self.assertLessEqual(full_bps, cap_bps)
        self.assertEqual(packing_for(160_000_000, 5000), 'full')

        self._start_full_160_5g()
        self.assertEqual(self.dev.radio_commands, [('stream', (wm.RADIO_PACKING['full'],))])
        self.assertTrue(self.dev.wa_up)
        self.assertIn('--export', self.dev.pump_argv)
        self.assertNotIn('--send', self.dev.pump_argv)
        st = self.ctl.state()['stream']
        self.assertEqual((st['running'], st['packing'], st['packing_manual'], st['link_mbps']),
                         (True, 'full', False, 5000))

    def test_running_full_fw_snapshot_matches_fw1_json(self):
        """While a `full` stream runs, two `w1700k fw` snapshots are byte-identical with
        op=8, arg0=2, req=ack+1, wa_start=2, and outer-loop beats resume after stop."""
        self._start_full_160_5g()
        fw1 = cli.run_command(self.ctl, argparse.Namespace(command='fw'))
        fw2 = cli.run_command(self.ctl, argparse.Namespace(command='fw'))
        self.assertEqual(fw1, fw2, 'running packed stream keeps wm/wa outer-loop beats frozen')
        wm_st, wa_st = fw1['wm'], fw1['wa']
        self.assertEqual(wm_st['magic'], f'{wm.MAGIC:#010x}')
        self.assertEqual(wm_st['state'], wm.STATE_RUNNING)
        self.assertEqual(wm_st['traps'], 0)
        self.assertEqual(wm_st['wa_start'], f'{wm.WA_STARTED:#010x}')
        self.assertEqual(wm_st['radio_op'], f'{wm.RADIO_OPS["stream"]:#010x}')
        self.assertEqual(wm_st['radio_arg0'], f'{wm.RADIO_PACKING["full"]:#010x}')
        self.assertEqual(int(wm_st['radio_req'], 16), int(wm_st['radio_ack'], 16) + 1)
        self.assertEqual(wa_st['magic'], f'{wm.WA_MAGIC:#010x}')
        self.assertEqual(wa_st['calls'], 0)

        # Stopping lets WM/WA return to their outer loops so beats advance and ack catches up.
        self.ctl.stop()
        after1 = cli.run_command(self.ctl, argparse.Namespace(command='fw'))
        after2 = cli.run_command(self.ctl, argparse.Namespace(command='fw'))
        self.assertEqual(after1['wm']['radio_ack'], after1['wm']['radio_req'])
        self.assertGreater(after2['wm']['beats'], after1['wm']['beats'])
        self.assertGreater(after2['wa']['beats'], after1['wa']['beats'])

    def test_mid_stream_export_enobufs_poll_status_stop_and_restart(self):
        """New driver: export -ENOBUFS causes pump to write stop word (status 7, route released);
        poll() sets state.error naming the export failure, status shows it, subsequent stop is a
        clean no-op, and restart works without reload."""
        self._start_full_160_5g()
        self.assertEqual(self.unit.module_replacements, 1)
        self.unit.end_stream(
            7, result=-105, errno=105,
            export={'result': -105, 'slices': 0, 'busy': 0, 'unsent': 1000, 'max_lag': 1536, 'inflight_max': 0},
        )
        # Pump wrote stop word; WM released route and acknowledged STREAM with status 7.
        self.assertFalse(self.dev.streaming)
        self.assertFalse(self.dev.route_armed)
        self.assertEqual(self.dev.mem[stream.GO_ADDR], stream.STOP_MAGIC)
        self.assertEqual(self.dev.st('radio_ack'), self.dev.st('radio_req'))
        self.assertEqual(self.dev.st('radio_res'), 7)

        self.ctl.poll()
        st = self.ctl.state()
        self.assertFalse(st['stream']['running'])
        self.assertIsNone(st['stream']['packing'])
        self.assertIsNotNone(st['error'])
        self.assertIn('driver export fell behind the ring (-ENOBUFS, -105)', st['error'])
        self.assertIn('1000 completions not sent', st['error'])
        self.assertNotIn('stopped', st['error'])
        self.assertTrue(any(lvl == 'error' and '-ENOBUFS' in msg for lvl, msg in self._log_events()),
                        self._log_events())

        # `status` (via handle) reports the error.
        self.assertEqual(handle(self.ctl, {'op': 'status'}), {})
        self.assertEqual(self.ctl.snapshot['error'], st['error'])

        # Subsequent `stop` is a clean no-op (does not raise).
        self.assertIsNone(self.ctl.stop())
        self.assertFalse(self.dev.streaming)

        # Restart works cleanly without reloading the firmware or driver.
        self.ctl.start()
        st2 = self.ctl.state()
        self.assertTrue(st2['stream']['running'])
        self.assertEqual(st2['stream']['packing'], 'full')
        self.assertIsNone(st2['error'])
        self.assertEqual(self.unit.module_replacements, 1)

    def test_cli_status_surfaces_mid_stream_export_failure(self):
        """A fresh `w1700k status` CLI invocation notices the finished stream on attach() and
        reports the export failure in JSON `error`."""
        self._start_full_160_5g()
        self.unit.end_stream(
            7, result=-105, errno=105,
            export={'result': -105, 'slices': 0, 'busy': 0, 'unsent': 777, 'max_lag': 1536},
        )
        rc, out, err = self._run_cli(['status'])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertFalse(payload['stream']['running'])
        self.assertIn('-ENOBUFS', payload['error'])
        self.assertIn('777 completions not sent', payload['error'])
        self.assertIn('error:', err)

    def test_old_driver_stop_sees_enobufs_raises_and_restores_channels_and_agc(self):
        """Old driver (pump kept running until SIGINT): `stop()` sees export.result=-105, sets
        state.error, raises ControlError (CLI exit 1), and still restores channels=1 and AGC."""
        self.ctl.load(1)
        self.ctl.configure(1, sample_rate=80_000_000)
        self.dev.link_mbps = 5000
        self.assertTrue(self.ctl.state()['rf']['agc'])
        self.ctl.start(channels=2)
        self.assertEqual(self.ctl.state()['stream']['packing'], 'full')
        self.assertEqual(self.ctl.state()['stream']['channels'], 2)
        self.assertFalse(self.ctl.state()['rf']['agc'])
        self.events.clear()

        self.unit.next_export = {'result': -105, 'slices': 0, 'busy': 0, 'unsent': 2048, 'max_lag': 1536}
        with self.assertRaisesRegex(ControlError, r'driver export fell behind the ring \(-ENOBUFS, -105\), 2048'):
            self.ctl.stop()

        st = self.ctl.state()
        self.assertFalse(st['stream']['running'])
        self.assertIsNone(st['stream']['packing'])
        self.assertEqual(st['stream']['channels'], 1, 'channels restored even when stop raises')
        self.assertTrue(st['rf']['agc'], 'AGC restored even when stop raises')
        self.assertFalse(self.dev.route_armed)
        self.assertIn('-ENOBUFS', st['error'])
        self.assertTrue(any(lvl == 'error' and '-105' in msg for lvl, msg in self._log_events()),
                        self._log_events())

    def test_old_driver_cli_stop_exits_nonzero_on_enobufs(self):
        """CLI `w1700k stop` exits 1 when the driver export summary reports -ENOBUFS."""
        self._start_full_160_5g()
        self.unit.next_export = {'result': -105, 'slices': 0, 'busy': 0, 'unsent': 500, 'max_lag': 1536}
        rc, out, err = self._run_cli(['stop'])
        self.assertEqual(rc, 1)
        self.assertEqual(out, '')
        self.assertIn('w1700k stop:', err)
        self.assertIn('-ENOBUFS', err)
        self.assertFalse(self.dev.streaming or self.dev.route_armed)

    def test_drain_only_etimedout_stays_warning_only(self):
        """Post-stop drain/close -ETIMEDOUT (-110) stays a warning: Result.ok is True, no
        state.error, and CLI `w1700k stop` exits 0."""
        self._start_full_160_5g()
        self.unit.next_export = {'result': -110, 'slices': 990, 'busy': 3, 'unsent': 10, 'max_lag': 32}
        res = self.ctl.stop()
        self.assertTrue(res.ok)
        self.assertIsNone(res.export_error)
        self.assertIsNone(self.ctl.state()['error'])
        logs = self._log_events()
        self.assertTrue(any(lvl == 'warn' and '-110' in msg and '10 completions' in msg for lvl, msg in logs), logs)
        self.assertFalse(any(lvl == 'error' for lvl, _ in logs), logs)

        # CLI `w1700k stop` exits 0 on -ETIMEDOUT.
        self.ctl.start()
        self.unit.next_export = {'result': -110, 'slices': 995, 'busy': 1, 'unsent': 5, 'max_lag': 16}
        rc, out, err = self._run_cli(['stop'])
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertFalse(payload['stream']['running'])
        self.assertIsNone(payload['error'])
        self.assertIn('warn:', err)
        self.assertIn('-110', err)

    def test_clean_full_stop_export_result_zero(self):
        """Clean `full` stop with export.result=0 logs no warnings or errors."""
        self._start_full_160_5g()
        self.unit.next_export = {'result': 0, 'slices': 1000, 'busy': 0, 'unsent': 0, 'max_lag': 12}
        res = self.ctl.stop()
        self.assertTrue(res.ok)
        self.assertIsNone(res.export_error)
        self.assertIsNone(self.ctl.state()['error'])
        logs = self._log_events()
        self.assertTrue(any(lvl == 'info' and 'stream stopped: 1000 chunks' in msg for lvl, msg in logs), logs)
        self.assertFalse(any(lvl in ('warn', 'error') for lvl, _ in logs), logs)

    def test_short_export_unsent_warning_is_nonfatal(self):
        """With W1700K_SDR_EXPORT_SHORT (e.g. `split`), export.result=0 with unsent>0 warns
        without failing `stop()` or setting state.error."""
        self.ctl.load(1)
        self.dev.link_mbps = 5000
        self.ctl.start()
        self.assertEqual(self.ctl.state()['stream']['packing'], 'split')
        self.events.clear()
        self.unit.next_export = {'result': 0, 'slices': 900, 'busy': 12, 'unsent': 42, 'max_lag': 1536}
        res = self.ctl.stop()
        self.assertTrue(res.ok)
        self.assertIsNone(self.ctl.state()['error'])
        logs = self._log_events()
        self.assertTrue(any(lvl == 'warn' and 'passed over 42 completions (at most 1536 behind)' in msg
                            for lvl, msg in logs), logs)
        self.assertFalse(any(lvl == 'error' for lvl, _ in logs), logs)

    def test_overrun_and_export_failure_combined(self):
        """Producer overrun (status 3) together with export -ENOBUFS reports both causes."""
        self._start_full_160_5g()
        self.unit.end_stream(
            3, result=-105, errno=105,
            export={'result': -105, 'slices': 0, 'busy': 0, 'unsent': 640, 'max_lag': 1536},
        )
        self.ctl.poll()
        st = self.ctl.state()
        self.assertFalse(st['stream']['running'])
        self.assertIn('overrun', st['error'])
        self.assertIn('-ENOBUFS', st['error'])
        self.assertIn('640 completions not sent', st['error'])

    def test_abort_start_logs_export_failure_detail(self):
        """If the stream ends during startup with export -ENOBUFS, `_abort_start` logs the export detail."""
        self.ctl.load(1)
        self.ctl.configure(1, sample_rate=160_000_000)
        self.dev.link_mbps = 5000
        self.events.clear()

        orig_launch = self.ctl.stream.launch

        def launch_and_fail(*args, **kwargs):
            orig_launch(*args, **kwargs)
            self.unit.end_stream(
                7, result=-105, errno=105,
                export={'result': -105, 'slices': 0, 'busy': 0, 'unsent': 256, 'max_lag': 1536},
            )

        with mock.patch.object(self.ctl.stream, 'launch', side_effect=launch_and_fail):
            with self.assertRaises(stream.StreamError):
                self.ctl.start()
        logs = self._log_events()
        self.assertTrue(any(lvl == 'error' and 'stream start failed:' in msg and '-ENOBUFS' in msg
                            for lvl, msg in logs), logs)


class KernelExportPumpWiring(unittest.TestCase):
    """Static source-level checks that `pci.c`, `export.c`, and `pump.c` wire export-failure
    detection with release/acquire ordering and the existing stop+drain path."""

    def test_pci_wires_export_failed_callback(self):
        pci = (ROOT / 'kernel' / 'w1700k_sdr' / 'pci.c').read_text()
        self.assertRegex(pci, r'struct sdr_pump_ctx\s*\{[^}]*struct sdr_export\s*\*export;')
        self.assertRegex(pci, r'static int sdr_pump_failed\(void \*ctx\)\s*\{[^}]*sdr_export_failed\(p->export\)')
        self.assertRegex(pci, r'static const struct sdr_pump_ops sdr_pump_ops\s*=\s*\{[^}]*\.failed\s*=\s*sdr_pump_failed')
        self.assertRegex(pci, r'struct sdr_pump_ctx pump\s*=\s*\{\s*sdr,\s*rx,\s*&x\s*\};')

    def test_export_release_acquire_ordering(self):
        export_c = (ROOT / 'kernel' / 'w1700k_sdr' / 'export.c').read_text()
        # Producer side: result written before release-store of done.
        write_pos = export_c.find('WRITE_ONCE(x->result, ret)')
        rel_pos = export_c.find('smp_store_release(&x->done, true)')
        self.assertGreater(write_pos, 0)
        self.assertGreater(rel_pos, write_pos)
        # Consumer side: acquire-load of done before READ_ONCE(x->result) in sdr_export_failed.
        fn = re.search(r'int sdr_export_failed\(.*?\n\}', export_c, re.S)
        self.assertIsNotNone(fn)
        body = fn.group(0)
        acq_pos = body.find('smp_load_acquire(&x->done)')
        read_pos = body.find('READ_ONCE(x->result)')
        self.assertGreater(acq_pos, 0)
        self.assertGreater(read_pos, acq_pos)

    def test_pump_uses_stop_and_drain_path_on_worker_failure(self):
        pump_c = (ROOT / 'kernel' / 'w1700k_sdr' / 'pump.c').read_text()
        self.assertIn('ops->failed', pump_c)
        # Worker failure enters the same stop+drain block that sets req->stop_ns and drain_by.
        self.assertRegex(pump_c, r'else if\s*\(sdr_pump_should_end\([^)]*&ret\)\)\s*\{[^}]*ops->stop\(')
        self.assertIn('drain_by = now + SDR_PUMP_DRAIN_NS;', pump_c)


if __name__ == '__main__':
    unittest.main()
