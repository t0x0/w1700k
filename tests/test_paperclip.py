# SPDX-License-Identifier: MIT
"""The paperclip key: one slot for a login key that only a hand on the unit can change.

What is run here: the gestures and the key check (kernel/w1700k_sdr/keyd.h), the LED's say while
the button speaks (ledd.h), the service that watches the button (keyd.c, built for this host and
given presses through a FIFO), the slot's program on the unit (w1700k-keyslot, over a directory
standing in for durable storage), the loader handing the slot to the next boot (the model of
tests/test_loader_update.py), and the host's end (init/key).

A key that arrives is only held: the button keeps it (three seconds and let go, or five) or
discards it (a tap, or a minute). The service's tests say that from the unit's side and the
host's from the tool's."""
import base64
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'init'))
sys.path.insert(0, str(ROOT / 'tests'))
from initkit import config, paperclip, provision         # noqa: E402
import test_loader_update                                 # noqa: E402

CC = shutil.which(os.environ.get('CC', 'cc'))
SDR = ROOT / 'kernel' / 'w1700k_sdr'
KEYSLOT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-keyslot'


def ed25519(seed=1):
    """A well-formed Ed25519 public key line (the key itself is arbitrary bytes)."""
    body = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes([seed]) * 32
    return 'ssh-ed25519 ' + base64.b64encode(body).decode()


def rsa(bits=2048):
    body = b'\x00\x00\x00\x07ssh-rsa\x00\x00\x00\x03\x01\x00\x01' + (bits // 8 + 1).to_bytes(4, 'big') + b'\x00' + b'\xa5' * (bits // 8)
    return 'ssh-rsa ' + base64.b64encode(body).decode()


BAD = {
    'cut short': ed25519()[:-9],
    'another type inside': 'ssh-rsa ' + ed25519().split()[1],
    'no body': 'ssh-ed25519',
    'not base64': 'ssh-ed25519 AAAA****',
    'a private key': '-----BEGIN OPENSSH PRIVATE KEY-----',
    'some other line': 'root:x:0:0:root:/root:/bin/sh',
    'an unknown type': 'ssh-dss ' + ed25519().split()[1],
    'an Ed25519 key of another length': 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x10' + b'k' * 16).decode(),
}


@unittest.skipUnless(CC, 'no C compiler')
class Built(unittest.TestCase):
    """The unit's C built for this host."""
    @classmethod
    def setUpClass(cls):
        cls.built = tempfile.TemporaryDirectory()
        cls.check = os.path.join(cls.built.name, 'led_check')
        cls.service = os.path.join(cls.built.name, 'w1700k-key')
        flags = [CC, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', f'-I{SDR}']
        subprocess.run(flags + [str(ROOT / 'tests/led_check.c'), '-lm', '-o', cls.check], check=True)
        if sys.platform == 'linux':
            subprocess.run(flags + [str(SDR / 'keyd.c'), '-lm', '-o', cls.service], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.built.cleanup()

    def tool(self, *args):
        return subprocess.run([self.check, *map(str, args)], capture_output=True, text=True, check=True).stdout.strip()


class Keys(Built):
    def test_a_public_key_is_taken_in_the_form_the_slot_holds(self):
        for line in (ed25519(), ed25519() + ' me@host', '  ' + ed25519() + '\r\n', rsa(), rsa(4096)):
            with self.subTest(line=line[:30]):
                kind, body = line.split()[:2]
                self.assertEqual(self.tool('line', line), f'ok {kind}:{body}')
                self.assertEqual(paperclip.public_key(line), (kind, body), 'the host checks it the same way')

    def test_what_is_not_a_public_key_is_refused_by_the_unit_and_by_the_host(self):
        for what, line in BAD.items():
            with self.subTest(what):
                self.assertTrue(self.tool('line', line).startswith('bad '), self.tool('line', line))
                with self.assertRaises(paperclip.KeyProblem):
                    paperclip.public_key(line)
        self.assertIn('private key', self.tool('line', BAD['a private key']))
        self.assertTrue(self.tool('line', ed25519() + '\x1b[2J').startswith('bad '), 'control characters')

    def test_the_slot_form_is_one_word_for_a_shell_and_a_kernel_command_line(self):
        for line in (ed25519(), rsa(4096)):
            slot = self.tool('line', line + ' a comment; rm -rf /').split(' ', 1)[1]
            self.assertRegex(slot, r'^[a-z0-9-]+:[A-Za-z0-9+/=]+$')

    def test_the_install_tools_refuse_a_damaged_key_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'key.pub'
            path.write_text(ed25519() + ' me\n')
            self.assertEqual(provision.authorized_key(path), (ed25519() + ' me\n').encode())
            path.write_text(BAD['cut short'] + '\n')
            with self.assertRaises(provision.ProvisionError):
                provision.authorized_key(path)

    def test_what_a_press_means_is_how_long_it_was_held(self):
        self.assertEqual([self.tool('action', held) for held in (0.2, 4.9, 5.0, 9.9, 10.0, 14.9, 15.0, 40)],
                         ['none', 'none', 'toggle', 'toggle', 'program', 'program', 'purge', 'purge'])

    def test_the_fingerprint_is_the_one_ssh_shows(self):
        keygen = shutil.which('ssh-keygen')
        if not keygen:
            self.skipTest('no ssh-keygen')
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([keygen, '-q', '-t', 'ed25519', '-N', '', '-f', f'{tmp}/k'], check=True)
            line = Path(tmp, 'k.pub').read_text()
            shown = subprocess.run([keygen, '-lf', f'{tmp}/k.pub'], capture_output=True, text=True, check=True).stdout.split()[1]
            self.assertEqual(paperclip.fingerprint(paperclip.public_key(line)[1]), shown)
            self.assertTrue(self.tool('line', line.strip()).startswith('ok ssh-ed25519:'), 'a real key')


class Led(Built):
    """While the button speaks the LED is its own: (share, hue, saturation, brightness)."""
    def at(self, record, *times):
        rows = [tuple(float(v) for v in row.split()[1:]) for row in self.tool('key', record, *times).splitlines()]
        return rows[0] if len(times) == 1 else rows

    def test_the_first_five_seconds_say_which_way_the_key_will_be_switched(self):
        """In colour and in direction: green rising to switch it on, red sinking to switch it off."""
        times = [k / 4 for k in range(1, 20)]
        rising = self.at('held 0 off', *times)
        self.assertTrue(all((own, h, s) == (1.0, 120.0, 1.0) for own, h, s, _ in rising), 'green, and all of the LED')
        levels = [b for *_, b in rising]
        self.assertEqual(levels, sorted(levels))
        self.assertLess(levels[0], 0.15)
        self.assertGreater(levels[-1], 0.9)
        sinking = self.at('held 0 on', *times)
        self.assertTrue(all((own, h, s) == (1.0, 0.0, 1.0) for own, h, s, _ in sinking), 'red')
        levels = [b for *_, b in sinking]
        self.assertEqual(levels, sorted(levels, reverse=True))
        self.assertGreater(levels[0], 0.9)
        self.assertLess(levels[-1], 0.2)
        self.assertGreater(levels[-1], 0.1, 'never dark: the button is still held')

    def test_with_nothing_in_the_slot_white_rises_for_all_of_ten_seconds(self):
        """Nothing can happen before a new key can go in: no flash at five seconds, no pulse."""
        rows = self.at('held 0 empty', *[k / 4 for k in range(1, 40)])
        self.assertTrue(all(own == 1 and s == 0 for own, _, s, _ in rows))
        levels = [b for *_, b in rows]
        self.assertEqual(levels, sorted(levels))
        self.assertAlmostEqual(self.at('held 0 empty', 5.05)[3], 0.06 + 0.94 * 0.505, places=2, msg='half way, not a flash')
        self.assertGreater(levels[-1], 0.95)
        self.assertEqual(self.at('held 0 empty', 10.05)[2:], (0.0, 1.0), 'the first flash is the one before the blue')
        self.assertEqual(self.at('held 0 empty', 10.6)[1:3], (225.0, 1.0))

    def test_at_five_seconds_a_flash_then_the_colour_of_what_letting_go_would_do(self):
        for slot, hue in (('off', 120), ('on', 0)):
            with self.subTest(slot):
                self.assertEqual(self.at(f'held 0 {slot}', 5.05)[2:], (0.0, 1.0), 'the flash is white')
                own, h, s, b = self.at(f'held 0 {slot}', 5.5)
                self.assertEqual((own, h, s), (1.0, hue, 1.0))
                levels = [row[3] for row in self.at(f'held 0 {slot}', *[5.3 + k / 20 for k in range(32)])]
                self.assertLess(min(levels), 0.4)
                self.assertGreater(max(levels), 0.95, 'it pulses')

    def test_at_ten_seconds_a_flash_then_blue_whatever_the_slot_holds(self):
        for slot in ('on', 'off', 'empty'):
            self.assertEqual(self.at(f'held 0 {slot}', 10.05)[2:], (0.0, 1.0))
            own, h, s, _ = self.at(f'held 0 {slot}', 10.6)
            self.assertEqual((own, h, s), (1.0, 225.0, 1.0))

    def test_at_fifteen_seconds_a_flash_then_red_lit_and_dark(self):
        for slot in ('on', 'off'):
            self.assertEqual(self.at(f'held 0 {slot}', 15.05)[2:], (0.0, 1.0))
            rows = self.at(f'held 0 {slot}', *[15.13 + k / 100 for k in range(90)])
            self.assertTrue(all((own, h, s) == (1.0, 0.0, 1.0) for own, h, s, _ in rows))
            levels = [row[3] for row in rows]
            self.assertEqual(sorted(set(levels)), [0.06, 1.0], 'a blink, not a pulse')
            self.assertEqual(sum(1 for a, b in zip(levels, levels[1:]) if b > a), 2, 'three times a second')
        own, _, s, b = self.at('held 0 empty', 16.0)
        self.assertEqual((own, s), (1.0, 0.0), 'nothing to erase: no colour')

    def test_the_colours_of_the_hold_are_green_red_and_blue_and_nothing_between(self):
        hues = {row[1] for slot in ('on', 'off') for row in self.at(f'held 0 {slot}', *[5.3 + k / 10 for k in range(150)])
                if row[2] == 1.0}
        self.assertEqual(hues, {0.0, 120.0, 225.0})

    def test_erased_the_red_pales_as_it_sinks(self):
        rows = self.at('purged 0', *[k / 10 for k in range(18)])
        self.assertEqual(rows[0][1:], (0.0, 1.0, 1.0), 'red, full')
        self.assertEqual([row[2] for row in rows], sorted((row[2] for row in rows), reverse=True))
        self.assertEqual([row[3] for row in rows], sorted((row[3] for row in rows), reverse=True))
        self.assertEqual(rows[-1][3], 0.0)
        self.assertEqual(self.at('purged 0', 3.0)[0], 0.0)

    def test_letting_go_early_runs_the_fill_out_and_gives_the_led_back(self):
        for slot, hue, level in (('off', 120, 0.06 + 0.94 * 3 / 5), ('on', 0, 1 - 0.88 * 3 / 5), ('empty', 0, 0.06 + 0.94 * 3 / 10)):
            rows = self.at(f'drain 0 3.000 {slot}', 0.0, 0.1, 0.3, 0.6)
            self.assertAlmostEqual(rows[0][3], level, places=2, msg='from where it stood')
            self.assertEqual(rows[0][1:3], (hue, 0.0 if slot == 'empty' else 1.0), 'in the colour it had')
            self.assertEqual([row[3] for row in rows], sorted((row[3] for row in rows), reverse=True))
            self.assertEqual(rows[-1][0], 0.0)

    def test_every_flourish_ends_and_gives_the_led_back(self):
        for record, colour in (('on 0', 120), ('off 0', 0), ('taken 0', 120), ('failed 0', 0), ('closed 0', 225),
                               ('discarded 0', 0)):
            with self.subTest(record):
                self.assertEqual(self.at(record, 0.5)[0], 1.0)
                self.assertEqual(self.at(record, 3.0)[0], 0.0)
                self.assertEqual(self.at(record, {'closed 0': 0.3, 'discarded 0': 1.0}.get(record, 1.5))[1], colour)
        self.assertEqual(self.at('empty 0', 1.0)[0], 0.0)

    def test_switched_on_rises_twice_and_off_sinks_into_the_dark(self):
        on = [row[3] for row in self.at('on 0', *[k / 40 for k in range(40)])]
        peaks = [k for k in range(1, 39) if on[k] > on[k - 1] and on[k] >= on[k + 1] and on[k] > 0.9]
        self.assertEqual(len(peaks), 3, 'up, up, and up to stay')
        off = [row[3] for row in self.at('off 0', *[k / 10 for k in range(16)])]
        self.assertEqual(off, sorted(off, reverse=True))
        self.assertEqual((off[0], off[-1]), (1.0, 0.0))

    def test_waiting_for_a_key_breathes_blue_until_it_is_over(self):
        rows = self.at('window 0', *[k / 5 for k in range(40)])
        self.assertTrue(all((own, h, s) == (1.0, 225.0, 1.0) for own, h, s, _ in rows))
        self.assertLess(min(row[3] for row in rows), 0.3)
        self.assertEqual(self.at('window 0', 179.0)[0], 1.0)
        self.assertEqual(self.at('window 0', 190.0)[0], 0.0, 'a record nobody ended')

    def test_a_key_that_has_come_flashes_magenta_in_pairs_until_the_hand_answers(self):
        times = (0.05, 0.2, 0.35, 0.5, 0.9, 1.3, 1.45, 28.05)
        rows = self.at('pending 0 -', *times)
        for own, hue, saturation, _ in rows:
            self.assertEqual((own, hue, saturation), (1, 300, 1), 'magenta: the button says nothing else in it')
        self.assertEqual([row[3] > 0.5 for row in rows], [True, False, True, False, False, False, True, True],
                         'lit, dark, lit, and a rest as long as both: then the same again')
        self.assertEqual({row[3] for row in rows}, {1.0, 0.06}, 'lit and dark, nothing between: not the breath of the wait')
        self.assertEqual(self.at('pending 0 -', 70)[0], 0, 'a record nobody ended: the LED is given back')

    def test_held_for_that_key_green_rises_three_seconds_then_flashes_and_pulses(self):
        rising = self.at('confirm 0 -', 0.1, 1.5, 2.9)
        self.assertEqual([(own, hue, saturation) for own, hue, saturation, _ in rising], [(1, 120, 1)] * 3)
        self.assertLess(rising[0][3], 0.15)
        self.assertTrue(rising[0][3] < rising[1][3] < rising[2][3] > 0.9, rising)
        own, _, saturation, brightness = self.at('confirm 0 -', 3.05)
        self.assertEqual((own, saturation, brightness), (1, 0, 1), 'the flash: letting go now keeps the key')
        own, hue, saturation, _ = self.at('confirm 0 -', 3.6)
        self.assertEqual((own, hue, saturation), (1, 120, 1))
        self.assertEqual(self.at('confirm 0 -', 70)[0], 0)

    def test_a_key_taken_is_a_flash_then_green_steady_for_two_seconds(self):
        self.assertEqual(self.at('taken 0', 0.05)[2:], (0.0, 1.0), 'a flash first')
        steady = self.at('taken 0', *[0.25 + k / 10 for k in range(19)])
        self.assertEqual(set(steady), {(1.0, 120.0, 1.0, 1.0)}, 'green and still: the pulsing of the hold has stopped')
        self.assertEqual(self.at('taken 0', 2.8)[0], 0.0, 'and the LED is given back')

    def test_a_key_discarded_is_red_twice_up_and_down_and_not_the_three_blinks_of_a_fault(self):
        rows = self.at('discarded 0 -', 0.3, 0.6, 0.9, 1.2, 0.15, 0.45)
        self.assertTrue(all((own, hue, saturation) == (1, 0, 1) for own, hue, saturation, _ in rows))
        up, down, up_again, out, rising, falling = (row[3] for row in rows)
        self.assertEqual((up, down, up_again, out), (1.0, 0.0, 1.0, 0.0))
        self.assertTrue(0.3 < rising < 0.7 and 0.3 < falling < 0.7, 'up and down, not lit and dark')
        self.assertEqual(self.at('discarded 0 -', 1.8)[0], 0.0)
        self.assertEqual([self.at('failed 0', t)[3] for t in (0.1, 0.5, 0.9)], [1.0, 1.0, 1.0], 'a fault is three, lit and dark')

    def test_a_button_down_for_a_minute_says_nothing_more(self):
        self.assertEqual(self.at('held 0 on', 30.0)[0], 1.0)
        self.assertEqual(self.at('held 0 on', 61.0)[0], 0.0)

    def test_no_record_or_one_not_understood_leaves_the_led_alone(self):
        for record in ('none 0 -', 'gibberish', '', 'held'):
            self.assertEqual(self.at(record or ' ', 1.0)[0], 0.0)


@unittest.skipUnless(sys.platform == 'linux', 'Linux GPIO API (use `uv run build.py check` with Docker on macOS/Windows)')
class Service(Built):
    """w1700k-key with presses from a FIFO, short times, and a slot program that only takes notes."""
    TOGGLE, PROGRAM, PURGE, WINDOW = 0.3, 0.7, 1.2, 2.5
    CONFIRM, APPLY, PENDING = 0.4, 1.2, 1.5
    LONGER = {'test_a_sender_that_trickles_is_cut_off_and_holds_nothing_up': 6.0}       # where the times above are too short

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        os.mkfifo(self.dir / 'buttons')
        (self.dir / 'slot-state').write_text('empty 1\n')
        slot = self.dir / 'slot'
        slot.write_text(f'''#!/bin/sh
d={self.dir}
echo "$1" >> $d/calls
[ ! -e $d/slot-fails ] || exit 1
[ ! -e $d/slot-full ] || exit 3
case $1 in
toggle) case $(cut -d' ' -f1 $d/slot-state) in on) new=off ;; off) new=on ;; *) new=empty ;; esac
        echo "$new 1" > $d/slot-state; echo $new ;;
purge) case $(cut -d' ' -f1 $d/slot-state) in empty) echo empty ;; *) echo "empty 1" > $d/slot-state; echo purged ;; esac ;;
program) cat > $d/programmed; echo "on 1" > $d/slot-state; echo "persist=1 hostkey=ssh-ed25519:HOSTKEY" ;;
esac
''')
        slot.chmod(0o755)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            self.port = probe.getsockname()[1]
        self.service_process = subprocess.Popen(
            [self.service, '--buttons', str(self.dir / 'buttons'), '--state', str(self.dir / 'state'),
             '--slot-state', str(self.dir / 'slot-state'), '--slot', str(slot), '--listen', '127.0.0.1',
             '--port', str(self.port), '--toggle', str(self.TOGGLE), '--program', str(self.PROGRAM),
             '--purge', str(self.PURGE), '--window', str(self.LONGER.get(self._testMethodName, self.WINDOW)),
             '--confirm', str(self.CONFIRM), '--apply', str(self.APPLY),
             '--pending', str(self.LONGER.get(self._testMethodName, self.PENDING))],
            stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.stop)
        self.buttons = open(self.dir / 'buttons', 'w')
        self.addCleanup(self.buttons.close)
        self.phase('none')

    def stop(self):
        self.service_process.terminate()
        self.service_process.wait(5)
        self.service_process.stderr.close()

    def phase(self, wanted, within=3.0):
        """Wait for the record to say `wanted`; the whole record."""
        until = time.monotonic() + within
        words = []
        while time.monotonic() < until:
            try:
                words = (self.dir / 'state').read_text().split()
            except FileNotFoundError:
                words = []
            if words and words[0] == wanted:
                return words
            time.sleep(0.01)
        self.fail(f'the record never said {wanted}: {words}')

    def press(self, seconds):
        self.buttons.write('d'); self.buttons.flush()
        time.sleep(seconds)
        self.buttons.write('u'); self.buttons.flush()

    def calls(self):
        path = self.dir / 'calls'
        return path.read_text().split() if path.exists() else []

    def offer(self, line):
        with socket.create_connection(('127.0.0.1', self.port), timeout=3) as link:
            link.sendall(line.encode() + b'\n')
            return link.makefile().readline().strip()

    def sender(self, line):
        """A sender that stays for the outcome: read its answers with .readline()."""
        link = socket.create_connection(('127.0.0.1', self.port), timeout=5)
        self.addCleanup(link.close)
        link.sendall(line.encode() + b'\n')
        reader = link.makefile()
        self.addCleanup(reader.close)
        return reader

    def held(self, line):
        kind, body = line.split()[:2]
        return f'pending key={kind}:{body} hold={self.CONFIRM:g} within={self.PENDING:g}'

    def open_slot(self):
        self.press(self.PROGRAM + 0.15)
        self.phase('window')

    def test_a_short_press_means_nothing(self):
        (self.dir / 'slot-state').write_text('off 1\n')
        self.press(0.1)
        record = self.phase('drain')
        self.assertAlmostEqual(float(record[2]), 0.1, delta=0.08)
        self.assertEqual(record[3], 'off', 'the slot, for the colour of what runs out')
        self.assertEqual(self.calls(), [])

    def test_while_held_the_record_says_since_when_and_what_the_slot_is(self):
        (self.dir / 'slot-state').write_text('on 1\n')
        before = time.monotonic()
        self.buttons.write('d'); self.buttons.flush()
        record = self.phase('held')
        self.assertEqual(record[2], 'on')
        self.assertAlmostEqual(float(record[1]), before, delta=0.3)
        self.buttons.write('u'); self.buttons.flush()
        self.phase('drain')

    def test_five_seconds_switch_the_key_off_and_on_again(self):
        (self.dir / 'slot-state').write_text('on 1\n')
        self.press(self.TOGGLE + 0.15)
        self.phase('off')
        self.press(self.TOGGLE + 0.15)
        self.phase('on')
        self.assertEqual(self.calls(), ['toggle', 'toggle'])

    def test_an_empty_slot_has_nothing_to_switch(self):
        self.press(self.TOGGLE + 0.15)
        record = self.phase('drain')
        self.assertAlmostEqual(float(record[2]), self.TOGGLE + 0.15, delta=0.1)
        self.assertEqual(record[3], 'empty', 'what had filled runs out, from where it stood')
        self.assertEqual(self.calls(), ['toggle'], 'the slot itself was asked: this boot may not know of its key')

    def test_fifteen_seconds_erase_the_key(self):
        (self.dir / 'slot-state').write_text('off 1\n')
        self.press(self.PURGE + 0.15)
        self.phase('purged')
        self.assertEqual(self.calls(), ['purge'])
        self.assertEqual((self.dir / 'slot-state').read_text(), 'empty 1\n')
        with self.assertRaises(OSError, msg='held past programming: the slot was never opened'):
            socket.create_connection(('127.0.0.1', self.port), timeout=1)
        self.press(self.PURGE + 0.15)
        self.phase('empty')

    def test_ten_seconds_open_the_slot_and_a_key_is_held_until_the_button_keeps_it(self):
        with self.assertRaises(OSError, msg='closed until the button says so'):
            socket.create_connection(('127.0.0.1', self.port), timeout=1)
        self.open_slot()
        sender = self.sender(ed25519(7) + ' me@host')
        self.assertEqual(sender.readline().strip(), self.held(ed25519(7)), 'which key the unit holds, and what to do')
        self.phase('pending')
        time.sleep(0.2)
        self.assertEqual(self.calls(), [], 'held, not kept: the slot was not touched')
        self.assertFalse((self.dir / 'programmed').exists())
        self.buttons.write('d'); self.buttons.flush()
        self.phase('confirm')
        time.sleep(self.CONFIRM + 0.15)
        self.assertEqual(self.calls(), [], 'nothing until the button is let go')
        self.buttons.write('u'); self.buttons.flush()
        self.assertEqual(sender.readline().strip(), 'ok persist=1 hostkey=ssh-ed25519:HOSTKEY')
        self.phase('taken')
        kind, body = ed25519(7).split()
        self.assertEqual((self.dir / 'programmed').read_text(), f'{kind}:{body}\n')
        self.assertEqual(self.calls(), ['program'])
        with self.assertRaises(OSError, msg='one key, and the slot is closed again'):
            socket.create_connection(('127.0.0.1', self.port), timeout=1)

    def test_held_on_the_key_is_kept_without_waiting_for_the_button_to_be_let_go(self):
        self.open_slot()
        sender = self.sender(ed25519(7))
        self.assertTrue(sender.readline().startswith('pending '))
        self.buttons.write('d'); self.buttons.flush()
        began = time.monotonic()
        self.phase('confirm')
        self.assertEqual(sender.readline().strip(), 'ok persist=1 hostkey=ssh-ed25519:HOSTKEY', 'the button is still down')
        self.assertAlmostEqual(time.monotonic() - began, self.APPLY, delta=0.4)
        self.phase('taken')
        self.assertEqual(self.calls(), ['program'])
        time.sleep(0.3)
        self.buttons.write('u'); self.buttons.flush()
        time.sleep(0.3)
        self.assertEqual(self.phase('taken')[0], 'taken', 'letting go then means nothing more')
        self.assertEqual(self.calls(), ['program'])
        self.press(0.1)
        self.phase('drain')

    def test_a_tap_discards_the_key_that_came(self):
        self.open_slot()
        sender = self.sender(ed25519(7))
        self.assertTrue(sender.readline().startswith('pending '))
        self.phase('pending')
        self.press(0.1)
        self.assertEqual(sender.readline().strip(), 'error: the key was discarded: the button was pressed, not held')
        self.phase('discarded')
        self.assertEqual(self.calls(), [])
        with self.assertRaises(OSError, msg='that was the one key of this wait'):
            socket.create_connection(('127.0.0.1', self.port), timeout=1)
        self.press(0.1)
        self.phase('drain')

    def test_a_key_nobody_holds_the_button_for_is_discarded(self):
        self.open_slot()
        sender = self.sender(ed25519(7))
        self.assertTrue(sender.readline().startswith('pending '))
        began = time.monotonic()
        self.assertEqual(sender.readline().strip(), 'error: the key was discarded: nobody held the button for it in time')
        self.assertAlmostEqual(time.monotonic() - began, self.PENDING, delta=0.5)
        self.phase('discarded')
        self.assertEqual(self.calls(), [])
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.port), timeout=1)

    def test_one_key_a_wait_and_whoever_comes_second_is_told_whose_the_unit_holds(self):
        self.open_slot()
        first = self.sender(ed25519(7))
        self.assertEqual(first.readline().strip(), self.held(ed25519(7)))
        kind, body = ed25519(7).split()
        for _ in range(3):
            self.assertEqual(self.offer(ed25519(9)), f'busy key={kind}:{body}', 'the first key, for the second host to name')
        self.press(self.CONFIRM + 0.15)
        self.assertTrue(first.readline().startswith('ok '))
        self.phase('taken')
        self.assertEqual((self.dir / 'programmed').read_text(), f'{kind}:{body}\n', 'the first key, and only that')

    def test_the_same_key_sent_again_is_still_the_held_one_and_its_newest_sender_hears(self):
        self.open_slot()
        first = self.sender(ed25519(7))
        self.assertTrue(first.readline().startswith('pending '))
        again = self.sender(ed25519(7) + ' the same, from a second run')
        self.assertTrue(again.readline().startswith('pending key=ssh-ed25519:'))
        self.assertEqual(first.readline(), '', 'the first run was let go')
        self.press(self.CONFIRM + 0.15)
        self.assertTrue(again.readline().startswith('ok '))
        self.assertEqual(self.calls(), ['program'])

    def test_what_is_not_a_key_is_refused_and_the_wait_goes_on(self):
        self.open_slot()
        answer = self.offer(BAD['cut short'])
        self.assertTrue(answer.startswith('error: not a public key'), answer)
        self.assertEqual(self.calls(), [])
        self.assertTrue(self.offer(ed25519()).startswith('pending '))
        self.phase('pending')

    def test_lines_that_are_not_keys_do_not_end_the_wait_however_many(self):
        self.open_slot()
        for _ in range(8):
            self.assertTrue(self.offer('nonsense').startswith('error:'))
        self.assertEqual(self.phase('window')[0], 'window', 'nobody on the network can close the slot')
        self.assertTrue(self.offer(ed25519()).startswith('pending '))

    def test_a_sender_that_trickles_is_cut_off_and_holds_nothing_up(self):
        self.open_slot()
        slow = socket.create_connection(('127.0.0.1', self.port), timeout=6)
        self.addCleanup(slow.close)
        began = time.monotonic()
        slow.sendall(b'ssh-ed25519 AAAA')
        time.sleep(0.3)
        slow.sendall(b'C3Nz')
        quick = self.sender(ed25519(7))
        self.assertTrue(quick.readline().startswith('pending key=ssh-ed25519:'), 'heard beside the slow one')
        self.assertLess(time.monotonic() - began, 1.5)
        self.assertEqual(slow.makefile().readline().strip(), 'error: send one line, a public key, ended by a newline')
        self.assertAlmostEqual(time.monotonic() - began, 3.0, delta=0.6, msg='three seconds all told, however it trickles')
        self.press(self.CONFIRM + 0.15)
        self.assertTrue(quick.readline().startswith('ok '), 'and the button was heard throughout')

    def test_a_press_ends_the_wait_and_means_no_more(self):
        self.open_slot()
        self.press(self.TOGGLE + 0.15)
        self.phase('closed')
        time.sleep(0.2)
        self.assertEqual(self.calls(), [], 'that press switched nothing')
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.port), timeout=1)
        self.press(0.1)
        self.phase('drain')

    def test_the_wait_ends_by_itself(self):
        self.open_slot()
        self.phase('closed', within=self.WINDOW + 2)
        self.assertEqual(self.calls(), [])

    def test_a_key_the_slot_cannot_keep_is_said_to_the_host_and_on_the_led(self):
        (self.dir / 'slot-fails').touch()
        self.open_slot()
        sender = self.sender(ed25519())
        self.assertTrue(sender.readline().startswith('pending '))
        self.press(self.CONFIRM + 0.15)
        self.assertTrue(sender.readline().startswith('error: the unit could not keep the key'))
        self.phase('failed')
        self.press(self.TOGGLE + 0.15)
        self.phase('failed')

    def test_a_full_slot_is_said_to_the_host_in_its_own_words_not_as_a_storage_failure(self):
        (self.dir / 'slot-full').touch()
        self.open_slot()
        sender = self.sender(ed25519())
        self.assertTrue(sender.readline().startswith('pending '))
        self.press(self.CONFIRM + 0.15)
        answer = sender.readline()
        self.assertTrue(answer.startswith('error: '), answer)
        self.assertIn('slot is full', answer)
        self.assertIn('fifteen seconds', answer, 'what to do about it')
        self.assertNotIn('try again', answer)
        self.assertNotIn('storage is in use', answer)
        self.phase('failed')
        self.assertEqual(self.calls(), ['program'])

    def test_usage(self):
        for arguments in (['--nonsense', '1'], ['--toggle', '5', '--program', '3'], ['--purge', '8'], ['--port'],
                          ['--confirm', '5'], ['--apply', '2'], ['--pending', '0']):
            result = subprocess.run([self.service, *arguments], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('usage', result.stderr)


class Slot(unittest.TestCase):
    """w1700k-keyslot as the unit runs it, with a directory for durable storage."""
    BUILT_IN = ed25519(9) + ' installer'

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        (self.dir / 'durable').mkdir()
        (self.dir / 'cmdline').write_text('console=ttyS0,115200 ro\n')
        (self.dir / 'host.pub').write_text('ssh-ed25519 HOSTBODY root@w1700k\n')
        run = self.dir / 'durable-run'
        run.write_text(f'#!/bin/sh\n[ ! -e {self.dir}/durable-busy ] || {{ echo "durable-open: durable is already open" >&2; exit 1; }}\n'
                       'echo "durable-open: /durable mounted from mtd6"\n"$@"\nstatus=$?\n'
                       'echo "durable-close: /durable closed"\nexit $status\n')
        run.chmod(0o755)
        self.env = dict(os.environ, W1700K_KEYSLOT_RUN=str(self.dir / 'run'), W1700K_KEYSLOT_KEYS=str(self.dir / 'root/.ssh/authorized_keys'),
                        W1700K_KEYSLOT_BUILT_IN=str(self.dir / 'built-in'), W1700K_KEYSLOT_CMDLINE=str(self.dir / 'cmdline'),
                        W1700K_KEYSLOT_HOST_KEY=str(self.dir / 'host.pub'), W1700K_KEYSLOT_DURABLE_RUN=str(run),
                        W1700K_KEYSLOT_DIR=str(self.dir / 'durable/key'))

    def keyslot(self, verb, stdin='', ok=True):
        result = subprocess.run(['sh', str(KEYSLOT), verb], input=stdin, capture_output=True, text=True, env=self.env)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def slot_form(self, line):
        kind, body = line.split()[:2]
        return f'{kind}:{body}'

    def keys(self):
        return (self.dir / 'root/.ssh/authorized_keys').read_text().splitlines()

    def record(self):
        return (self.dir / 'run').read_text().strip()

    def boot(self, *words):
        (self.dir / 'cmdline').write_text(' '.join(('console=ttyS0,115200 ro',) + words) + '\n')
        return self.keyslot('boot')

    def test_a_boot_under_a_loader_that_says_nothing(self):
        self.boot()
        self.assertEqual(self.keys(), [])
        self.assertEqual(self.record(), 'empty 0')
        self.assertEqual(oct((self.dir / 'root/.ssh').stat().st_mode & 0o777), '0o700')
        self.assertEqual(oct((self.dir / 'root/.ssh/authorized_keys').stat().st_mode & 0o777), '0o600')

    def test_the_key_the_loader_hands_over_is_a_login_key_beside_the_built_in_one(self):
        (self.dir / 'built-in').write_text(self.BUILT_IN + '\n')
        self.boot('w1700k.keyslot=on', 'w1700k.key=' + self.slot_form(ed25519(3)))
        self.assertEqual(self.keys(), [self.BUILT_IN, ed25519(3) + ' paperclip'])
        self.assertEqual(self.record(), 'on 1')

    def test_a_slot_that_is_off_or_empty_gives_no_key(self):
        (self.dir / 'built-in').write_text(self.BUILT_IN + '\n')
        for state in ('off', 'empty'):
            self.boot(f'w1700k.keyslot={state}')
            self.assertEqual(self.keys(), [self.BUILT_IN])
            self.assertEqual(self.record(), f'{state} 1')

    def test_a_command_line_is_not_trusted_to_be_a_key(self):
        for key in ('', 'ssh-ed25519:AAAA$(reboot)', 'ssh-ed25519:AAAA;reboot', 'root::0:0', 'ssh-ed25519:AAAA:more', 'nothing'):
            with self.subTest(key):
                (self.dir / 'cmdline').write_text(f'ro w1700k.keyslot=on w1700k.key={key}\n')
                self.keyslot('boot')
                self.assertEqual(self.keys(), [])
                self.assertEqual(self.record(), 'off 1')

    def test_programming_keeps_the_key_in_the_form_the_loader_imports(self):
        self.boot('w1700k.keyslot=empty')
        result = self.keyslot('program', self.slot_form(ed25519(5)) + '\n')
        self.assertEqual(result.stdout.strip(), 'persist=1 hostkey=ssh-ed25519:HOSTBODY')
        self.assertEqual((self.dir / 'durable/key/slot').read_text(),
                         f'key_line={self.slot_form(ed25519(5))}\nkey_on=1\n')
        self.assertEqual(self.keys(), [ed25519(5) + ' paperclip'], 'and it works at once')
        self.assertEqual(self.record(), 'on 1')
        self.assertEqual(os.listdir(self.dir / 'durable/key'), ['slot'])

    def test_a_new_key_is_added_to_the_slot_without_replacing_prior_keys(self):
        (self.dir / 'built-in').write_text(self.BUILT_IN + '\n')
        self.boot('w1700k.keyslot=empty')
        self.keyslot('program', self.slot_form(ed25519(5)) + '\n')
        self.keyslot('program', self.slot_form(rsa()) + '\n')
        # Re-adding an already present key is idempotent (no duplicates).
        self.keyslot('program', self.slot_form(ed25519(5)) + '\n')
        self.assertEqual(self.keys(), [self.BUILT_IN, ed25519(5) + ' paperclip', rsa() + ' paperclip'])
        expected_line = f'{self.slot_form(ed25519(5))},{self.slot_form(rsa())}'
        self.assertEqual((self.dir / 'durable/key/slot').read_text(), f'key_line={expected_line}\nkey_on=1\n')
        # Toggle switches both slot keys off and back on together.
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'off')
        self.assertEqual(self.keys(), [self.BUILT_IN])
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'on')
        self.assertEqual(self.keys(), [self.BUILT_IN, ed25519(5) + ' paperclip', rsa() + ' paperclip'])

    def test_adding_past_bootargs_limit_fails_closed_without_losing_existing_keys(self):
        self.boot('w1700k.keyslot=empty')
        self.keyslot('program', self.slot_form(rsa(4096)) + '\n')
        k2 = 'ssh-rsa ' + base64.b64encode(
            b'\x00\x00\x00\x07ssh-rsa\x00\x00\x00\x03\x01\x00\x01' + (513).to_bytes(4, 'big') + b'\x00' + b'\x5a' * 512
        ).decode()
        self.keyslot('program', self.slot_form(k2) + '\n')
        k3 = 'ssh-rsa ' + base64.b64encode(
            b'\x00\x00\x00\x07ssh-rsa\x00\x00\x00\x03\x01\x00\x01' + (513).to_bytes(4, 'big') + b'\x00' + b'\x3c' * 512
        ).decode()
        res = self.keyslot('program', self.slot_form(k3) + '\n', ok=False)
        self.assertEqual(res.returncode, 3, 'its own status, which the service reports as a full slot')
        self.assertIn('slot is full', res.stderr)
        self.assertIn('15 s', res.stderr.replace('fifteen seconds', '15 s'), 'what to do')
        self.assertNotIn('could not be written', res.stderr, 'one reason, not two')
        self.assertEqual(res.stdout.strip(), '')
        self.assertEqual(self.keys(), [rsa(4096) + ' paperclip', k2 + ' paperclip'])

    # --- adversarial: the additive slot (comma list, 1600 B cap, damaged slot files) ---

    def slot_file(self, text):
        path = self.dir / 'durable/key/slot'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())

    @staticmethod
    def fabricated(length, kind='ssh-rsa'):
        """A slot-form word of exactly `length` bytes: what the slot's own check takes (type and
        base64 characters), whatever the body means."""
        return kind + ':' + 'A' * (length - len(kind) - 1)

    def slot_line(self):
        text = (self.dir / 'durable/key/slot').read_text()
        self.assertRegex(text, r'\Akey_line=[^\n,]+(,[^\n,]+)*\nkey_on=[01]\n\Z', 'one line each, no CR, no empty entry')
        return text.split('\n')[0][len('key_line='):]

    def assertAuthorized(self, expected):
        """root's logins are exactly the built-in key(s) and `expected` slot words as `type body paperclip`."""
        lines = self.keys()
        for line in lines:
            self.assertNotIn('\r', line)
        self.assertEqual(lines, [w.replace(':', ' ', 1) + ' paperclip' for w in expected])

    def test_the_bootargs_cap_is_exactly_1600_bytes_alone_and_summed_with_commas(self):
        self.boot('w1700k.keyslot=empty')
        self.keyslot('program', self.fabricated(1600) + '\n')
        self.assertEqual(len(self.slot_line()), 1600)
        self.assertAuthorized([self.fabricated(1600)])
        self.keyslot('purge')
        res = self.keyslot('program', self.fabricated(1601) + '\n', ok=False)
        self.assertEqual(res.returncode, 3)
        self.assertIn('slot is full', res.stderr)
        self.assertFalse((self.dir / 'durable/key/slot').exists(), 'a refused key leaves no slot behind')
        self.assertAuthorized([])
        # 799 + ',' + 800 = 1600 fits; one more byte in either does not.
        a, b = self.fabricated(799), self.fabricated(800, 'ssh-ed25519')
        self.keyslot('program', a + '\n')
        self.keyslot('program', b + '\n')
        self.assertEqual(len(self.slot_line()), 1600)
        self.assertAuthorized([a, b])
        before = (self.dir / 'durable/key/slot').read_text()
        for extra in (self.fabricated(8), 'ssh-rsa:A'):
            self.assertNotEqual(self.keyslot('program', extra + '\n', ok=False).returncode, 0)
        self.assertEqual((self.dir / 'durable/key/slot').read_text(), before, 'a full slot is not touched')
        self.assertAuthorized([a, b])
        # Already present: not an addition, so it is not refused for size either.
        self.keyslot('program', a + '\n')
        self.assertEqual((self.dir / 'durable/key/slot').read_text(), before)

    def test_a_full_slot_still_boots_and_toggles(self):
        a, b = self.fabricated(799), self.fabricated(800, 'ssh-ed25519')
        self.boot('w1700k.keyslot=empty')
        self.keyslot('program', a + '\n')
        self.keyslot('program', b + '\n')
        self.boot('w1700k.keyslot=on', f'w1700k.key={a},{b}')
        self.assertAuthorized([a, b])
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'off')
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'on')
        self.assertAuthorized([a, b])

    def test_program_reads_one_clean_line_only(self):
        self.boot('w1700k.keyslot=empty')
        k1, k2 = self.slot_form(ed25519(5)), self.slot_form(ed25519(6))
        for text in (k1 + '\r\n', k1 + '\r', k1 + ' \n', ' ' + k1 + '\n', k1 + ',' + k2 + '\n', ',' + k1 + '\n',
                     k1 + ',\n', k1 + '*\n', k1 + '\\\n', k1 + '$IFS\n', k1 + '\x1b[2J\n'):
            with self.subTest(text=repr(text[-12:])):
                self.assertNotEqual(self.keyslot('program', text, ok=False).returncode, 0)
                self.assertFalse((self.dir / 'durable/key/slot').exists())
                self.assertAuthorized([])
        # Anything after the first line is not read as another key.
        self.keyslot('program', k1 + '\n' + k2 + '\n')
        self.assertEqual(self.slot_line(), k1)
        self.assertAuthorized([k1])
        # No trailing newline at all is a key (read returns non-zero at EOF but the word is there).
        self.keyslot('program', k2)
        self.assertEqual(self.slot_line(), f'{k1},{k2}')

    def test_programming_over_a_damaged_slot_file_keeps_only_what_is_a_key(self):
        good1, good2 = self.slot_form(ed25519(5)), self.slot_form(ed25519(6))
        new = self.slot_form(rsa())
        damaged = {
            'empty file': ('', [new]),
            'no key_line': ('key_on=1\n', [new]),
            'empty key_line': ('key_line=\nkey_on=0\n', [new]),
            'only commas': ('key_line=,,,\nkey_on=1\n', [new]),
            'a bad word between good ones': (f'key_line={good1},ssh-rsa:AAA$(reboot),{good2}\nkey_on=1\n', [good1, good2, new]),
            'a word that is no key': (f'key_line=root:x:0:0,{good1}\nkey_on=1\n', [good1, new]),
            'doubled commas': (f'key_line={good1},,{good2}\nkey_on=0\n', [good1, good2, new]),
            'a trailing comma': (f'key_line={good1},\nkey_on=1\n', [good1, new]),
            'a leading comma': (f'key_line=,{good1}\nkey_on=1\n', [good1, new]),
            'a glob': (f'key_line={good1},*,ssh-rsa:*\nkey_on=1\n', [good1, new]),
            'a second key_line is ignored': (f'key_line={good1}\nkey_line={good2}\nkey_on=1\n', [good1, new]),
            'no final newline': (f'key_line={good1}', [good1, new]),
            'a NUL byte': (f'key_line={good1}\x00,{good2}\nkey_on=1\n', None),
        }
        for what, (text, expected) in damaged.items():
            with self.subTest(what):
                shutil.rmtree(self.dir / 'durable', ignore_errors=True)
                self.boot('w1700k.keyslot=empty')
                self.slot_file(text)
                self.keyslot('program', new + '\n')
                if expected is not None:
                    self.assertEqual(self.slot_line().split(','), expected)
                    self.assertAuthorized(expected)
                else:
                    self.assertIn(new, self.slot_line().split(','))
                self.assertEqual((self.dir / 'durable/key/slot').read_text().splitlines()[1], 'key_on=1')
                self.assertEqual(os.listdir(self.dir / 'durable/key'), ['slot'])

    def test_a_slot_file_with_crlf_never_puts_a_carriage_return_into_the_logins(self):
        good1, new = self.slot_form(ed25519(5)), self.slot_form(rsa())
        self.boot('w1700k.keyslot=empty')
        self.slot_file(f'key_line={good1}\r\nkey_on=1\r\n')
        res = self.keyslot('program', new + '\n', ok=False)
        if res.returncode == 0:
            self.assertAuthorized(self.slot_line().split(','))
            self.assertIn(new, self.slot_line().split(','))
        else:
            self.assertAuthorized([])
        for verb in ('toggle', 'toggle'):
            self.keyslot(verb, ok=False)
            for line in self.keys():
                self.assertNotIn('\r', line)

    def test_a_key_already_in_the_slot_twice_is_kept_once(self):
        good1, good2, new = self.slot_form(ed25519(5)), self.slot_form(ed25519(6)), self.slot_form(rsa())
        self.boot('w1700k.keyslot=empty')
        self.slot_file(f'key_line={good1},{good2},{good1}\nkey_on=1\n')
        self.keyslot('program', new + '\n')
        self.assertEqual(self.slot_line().split(','), [good1, good2, new])
        self.assertAuthorized([good1, good2, new])

    def test_toggle_and_purge_over_a_damaged_slot_do_not_log_anything_in(self):
        good1 = self.slot_form(ed25519(5))
        self.boot('w1700k.keyslot=empty')
        for what, text in {'bad word': 'key_line=ssh-rsa:AAA;reboot\nkey_on=0\n',
                           'doubled comma': f'key_line={good1},,{good1}\nkey_on=0\n',
                           'trailing comma': f'key_line={good1},\nkey_on=0\n',
                           'only a comma': 'key_line=,\nkey_on=0\n'}.items():
            with self.subTest(what):
                self.slot_file(text)
                res = self.keyslot('toggle', ok=False)          # off -> on: must refuse
                self.assertNotEqual(res.returncode, 0)
                self.assertNotIn('on', res.stdout.split())
                self.assertAuthorized([])
                self.assertEqual(self.keyslot('purge').stdout.strip(), 'purged')
                self.assertFalse((self.dir / 'durable/key/slot').exists())
                self.assertAuthorized([])

    def test_a_loader_handing_over_a_damaged_list_gives_no_key_at_all(self):
        good1, good2 = self.slot_form(ed25519(5)), self.slot_form(ed25519(6))
        for what, key in {'doubled comma': f'{good1},,{good2}', 'leading comma': f',{good1}', 'trailing comma': f'{good1},',
                          'only a comma': ',', 'a bad word among good ones': f'{good1},ssh-ed25519:AAAA$(reboot),{good2}',
                          'a glob': f'{good1},*', 'a space': f'{good1}, {good2}', 'a second colon': f'{good1},ssh-rsa:AAA:BBB',
                          'a path': f'{good1},/etc/passwd', 'an unknown type': f'{good1},ssh-dss:AAAA'}.items():
            with self.subTest(what):
                (self.dir / 'cmdline').write_text(f'ro w1700k.keyslot=on w1700k.key={key}\n')
                self.keyslot('boot')
                self.assertAuthorized([])
                self.assertEqual(self.record(), 'off 1')

    def test_a_loader_handing_over_several_keys_gives_every_one_in_order_beside_the_built_in_key(self):
        (self.dir / 'built-in').write_text(self.BUILT_IN + '\n')
        words = [self.slot_form(ed25519(n)) for n in (5, 6, 7)] + [self.slot_form(rsa(4096))]
        self.boot('w1700k.keyslot=on', 'w1700k.key=' + ','.join(words))
        self.assertEqual(self.keys(), [self.BUILT_IN] + [w.replace(':', ' ', 1) + ' paperclip' for w in words])
        self.assertEqual(self.record(), 'on 1')

    def test_the_slot_script_leaves_the_shells_globbing_and_field_splitting_alone(self):
        """A key list never expands against the files in the directory the script runs in."""
        words = [self.slot_form(ed25519(5)), self.slot_form(ed25519(6))]
        trap = self.dir / 'cwd'
        trap.mkdir()
        for name in [w.split(':')[0] + ':' for w in words] + ['*', 'ssh-ed25519:*']:
            (trap / name).touch()
        for verb, stdin, args in (('boot', '', ('w1700k.keyslot=on', 'w1700k.key=' + ','.join(words))),
                                  ('program', words[0] + '\n', ())):
            (self.dir / 'cmdline').write_text(' '.join(('ro',) + args) + '\n')
            res = subprocess.run(['sh', str(KEYSLOT), verb], input=stdin, capture_output=True, text=True, env=self.env,
                                 cwd=trap)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertAuthorized(words if verb == 'boot' else words[:1])
        # And whatever the caller's own `set -f` / IFS were, they are the callee's alone: a fresh
        # `sh -f` run behaves the same.
        (self.dir / 'cmdline').write_text('ro w1700k.keyslot=on w1700k.key=' + ','.join(words) + '\n')
        res = subprocess.run(['sh', '-f', str(KEYSLOT), 'boot'], capture_output=True, text=True, env=self.env, cwd=trap)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertAuthorized(words)

    def test_what_is_not_a_key_never_reaches_the_slot(self):
        self.boot()
        for text in ('', 'ssh-ed25519 AAAA\n', 'ssh-ed25519:AAAA; reboot\n', 'ssh-ed25519:\n', 'key_on=1\n'):
            with self.subTest(text):
                self.assertNotEqual(self.keyslot('program', text, ok=False).returncode, 0)
                self.assertFalse((self.dir / 'durable/key').exists())
                self.assertEqual(self.keys(), [])

    def test_toggling_switches_the_key_off_and_on_and_keeps_it(self):
        self.boot('w1700k.keyslot=empty')
        self.keyslot('program', self.slot_form(ed25519(5)) + '\n')
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'off')
        self.assertEqual(self.keys(), [])
        self.assertEqual(self.record(), 'off 1')
        self.assertEqual((self.dir / 'durable/key/slot').read_text(), f'key_line={self.slot_form(ed25519(5))}\nkey_on=0\n')
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'on')
        self.assertEqual(self.keys(), [ed25519(5) + ' paperclip'])
        self.assertEqual(self.record(), 'on 1')

    def test_purging_erases_the_key_from_the_slot_and_from_the_logins(self):
        (self.dir / 'built-in').write_text(self.BUILT_IN + '\n')
        self.boot('w1700k.keyslot=empty')
        self.keyslot('program', self.slot_form(ed25519(5)) + '\n')
        self.assertEqual(self.keyslot('purge').stdout.strip(), 'purged')
        self.assertEqual(os.listdir(self.dir / 'durable/key'), [])
        self.assertEqual(self.keys(), [self.BUILT_IN], 'the key built into the root is not the slot\'s to erase')
        self.assertEqual(self.record(), 'empty 1')
        self.assertEqual(self.keyslot('purge').stdout.strip(), 'empty')
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'empty', 'nothing left to switch on')

    def test_a_key_that_is_off_is_erased_as_well(self):
        self.boot('w1700k.keyslot=empty')
        self.keyslot('program', self.slot_form(ed25519(5)) + '\n')
        self.keyslot('toggle')
        self.assertEqual(self.keyslot('purge').stdout.strip(), 'purged')
        self.assertFalse((self.dir / 'durable/key/slot').exists())

    def test_toggling_an_empty_slot_says_so_and_writes_nothing(self):
        self.boot('w1700k.keyslot=empty')
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'empty')
        self.assertFalse((self.dir / 'durable/key').exists())

    def test_toggling_goes_by_the_slot_not_by_what_this_boot_was_told(self):
        """Under a loader that does not hand the slot over, the record says empty; the slot knows."""
        self.boot()
        self.keyslot('program', self.slot_form(ed25519(5)) + '\n')
        self.boot()
        self.assertEqual(self.record(), 'empty 0')
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'off')
        self.assertEqual(self.keyslot('toggle').stdout.strip(), 'on')
        self.assertEqual(self.keys(), [ed25519(5) + ' paperclip'])
        self.assertEqual(self.record(), 'on 0')

    def test_storage_in_use_fails_and_changes_nothing(self):
        self.boot('w1700k.keyslot=on', 'w1700k.key=' + self.slot_form(ed25519(3)))
        (self.dir / 'durable-busy').touch()
        self.assertNotEqual(self.keyslot('program', self.slot_form(ed25519(5)) + '\n', ok=False).returncode, 0)
        self.assertNotEqual(self.keyslot('toggle', ok=False).returncode, 0)
        self.assertNotEqual(self.keyslot('purge', ok=False).returncode, 0)
        self.assertEqual(self.keys(), [ed25519(3) + ' paperclip'])
        self.assertEqual(self.record(), 'on 1')

    def test_status_and_usage(self):
        self.boot('w1700k.keyslot=off')
        self.assertEqual(self.keyslot('status').stdout.split(), ['slot=off', 'persist=1'])
        self.assertEqual(self.keyslot('nonsense', ok=False).returncode, 2)


class AcrossAReboot(test_loader_update.Model):
    """The whole way round: the slot's program writes the slot, the loader reads it at the next
    boot, and the slot's program makes root's login keys of what the loader handed over."""
    def setUp(self):
        super().setUp()
        self.slot = Slot('test_status_and_usage')
        self.slot.setUp()
        self.addCleanup(self.slot.doCleanups)
        self.slot.env['W1700K_KEYSLOT_DIR'] = str(self.model / 'durable/key')

    def reboot(self):
        handed = self.model / 'bootargs'
        handed.unlink(missing_ok=True)
        self.boot()
        (self.slot.dir / 'cmdline').write_text(handed.read_text())
        self.slot.keyslot('boot')

    def test_a_programmed_key_is_there_after_a_reboot_and_a_switched_off_one_is_not(self):
        self.reboot()
        self.assertEqual((self.slot.keys(), self.slot.record()), ([], 'empty 1'))
        self.slot.keyslot('program', self.slot.slot_form(ed25519(5)) + '\n')
        self.reboot()
        self.assertEqual((self.slot.keys(), self.slot.record()), ([ed25519(5) + ' paperclip'], 'on 1'))
        self.slot.keyslot('toggle')
        self.reboot()
        self.assertEqual((self.slot.keys(), self.slot.record()), ([], 'off 1'))
        self.slot.keyslot('toggle')
        self.reboot()
        self.assertEqual((self.slot.keys(), self.slot.record()), ([ed25519(5) + ' paperclip'], 'on 1'))
        self.slot.keyslot('purge')
        self.reboot()
        self.assertEqual((self.slot.keys(), self.slot.record()), ([], 'empty 1'))

    def test_the_longest_key_the_unit_takes_survives_the_way(self):
        self.slot.keyslot('boot')
        self.slot.keyslot('program', self.slot.slot_form(rsa(4096)) + '\n')
        self.reboot()
        self.assertEqual(self.slot.keys(), [rsa(4096) + ' paperclip'])

    def test_multiple_additive_keys_survive_reboot_through_existing_loader(self):
        self.reboot()
        self.slot.keyslot('program', self.slot.slot_form(ed25519(5)) + '\n')
        self.slot.keyslot('program', self.slot.slot_form(ed25519(6)) + '\n')
        self.reboot()
        self.assertEqual(self.slot.keys(), [ed25519(5) + ' paperclip', ed25519(6) + ' paperclip'])
        self.assertEqual(self.slot.record(), 'on 1')
        self.slot.keyslot('toggle')
        self.reboot()
        self.assertEqual(self.slot.keys(), [])
        self.assertEqual(self.slot.record(), 'off 1')
        self.slot.keyslot('toggle')
        self.reboot()
        self.assertEqual(self.slot.keys(), [ed25519(5) + ' paperclip', ed25519(6) + ' paperclip'])


@unittest.skipUnless((config.SQUASHFS_TOOLS / 'unsquashfs').exists() and config.ROOTFS.exists(),
                     'needs the built root and squashfs tools (uv run build.py)')
class NoLoginKey(unittest.TestCase):
    """init/install, init/flash and init/provision --no-login-key: a unit's root with no key
    built in, for a unit that takes its key from its reset button alone. Not the default."""
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        (self.dir / 'k.pub').write_text(ed25519(4) + ' installer\n')
        self.said = []

    def root(self, **options):
        image, _ = provision.provision(self.dir / 'unit', self.dir / 'k.pub', say=self.said.append, **options)
        listing = subprocess.run([str(config.SQUASHFS_TOOLS / 'unsquashfs'), '-l', str(image)],
                                 capture_output=True, text=True, check=True).stdout
        return {line.split('squashfs-root/', 1)[1] for line in listing.splitlines() if 'squashfs-root/' in line}

    def test_by_default_the_installers_key_is_built_in(self):
        self.assertIn('root/.ssh/authorized_keys', self.root())
        self.assertEqual((self.dir / 'unit/login-key').read_text().strip(), paperclip.fingerprint(ed25519(4).split()[1]))

    def test_with_the_option_the_root_has_no_login_key_and_everything_else(self):
        with_key, without = self.root(), self.root(no_login_key=True)
        self.assertEqual(with_key - without, {'root/.ssh/authorized_keys', 'root/.ssh'})
        self.assertIn('etc/dropbear/dropbear_ed25519_host_key', without, 'the unit still has its host key')
        self.assertIn('usr/sbin/w1700k-key', without, 'and the button that gives it a login key')
        self.assertEqual((self.dir / 'unit/login-key').read_text().strip(), 'none')
        self.assertEqual(self.said, [])

    def test_no_key_file_is_needed_for_it(self):
        (self.dir / 'k.pub').unlink()
        self.assertNotIn('root/.ssh/authorized_keys', self.root(no_login_key=True))

    def test_a_key_built_in_after_a_root_without_one_is_said(self):
        self.root(no_login_key=True)
        self.root(no_login_key=True)
        self.assertEqual(self.said, [])
        self.root()
        self.assertEqual(len(self.said), 1)
        self.assertIn('the last one made for this unit had none', self.said[0])
        self.root()
        self.assertEqual(len(self.said), 1, 'said once, when it changes')


class Unit:
    """A unit waiting for a key on a local port: answers each line offered with the next answer
    (several lines where the answer holds them), and hangs up."""
    def __init__(self, *answers):
        self.answers, self.offered = list(answers), []
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(4)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        for answer in self.answers:
            try:
                link, _ = self.listener.accept()
            except OSError:
                return
            with link:
                self.offered.append(link.makefile().readline())
                link.sendall(answer.encode() + b'\n')

    def close(self):
        self.listener.close()


class Host(unittest.TestCase):
    """init/key against a unit that waits (or does not)."""
    HOST = 'hostkey=' + ed25519(8).replace(' ', ':')
    HELD = 'pending key=' + ed25519(2).replace(' ', ':') + ' hold=3 within=60'
    KEPT = HELD + '\nok persist=1 ' + HOST

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        (self.dir / 'k.pub').write_text(ed25519(2) + ' me@host\n')
        (self.dir / 'k').write_text('private\n')
        self.said, self.ssh = [], []
        self.login_works = True

    def unit(self, *answers):
        unit = Unit(*answers)
        self.addCleanup(unit.close)
        return unit

    def ssh_run(self, command, **options):
        self.ssh.append(command)
        known = [o.split('=', 1)[1] for o in command if o.startswith('UserKnownHostsFile=')][0]
        self.known = Path(known).read_text()
        return subprocess.CompletedProcess(command, 0 if self.login_works else 255, '', '' if self.login_works else 'Permission denied (publickey).')

    def send(self, unit, key='k.pub', **options):
        return paperclip.run('127.0.0.1', self.dir / key, port=unit.port, say=self.said.append, run=self.ssh_run,
                             **options)

    def test_the_key_is_sent_as_its_type_and_body_and_the_login_is_tried_against_the_units_own_host_key(self):
        unit = self.unit(self.KEPT)
        self.assertEqual(self.send(unit), 0)
        self.assertEqual(unit.offered, [ed25519(2) + '\n'], 'no comment, nothing else')
        self.assertEqual(self.known, f'127.0.0.1 {ed25519(8)}\n')
        command = self.ssh[0]
        self.assertIn('StrictHostKeyChecking=yes', command)
        self.assertIn('GlobalKnownHostsFile=/dev/null', command)
        self.assertEqual(command[command.index('-i') + 1], str(self.dir / 'k'))
        self.assertEqual(command[-2:], ['root@127.0.0.1', 'true'])
        text = '\n'.join(self.said)
        self.assertIn(paperclip.fingerprint(ed25519(2).split()[1]), text, 'which key went')
        self.assertIn(paperclip.fingerprint(ed25519(8).split()[1]), text, "the unit's host key, to compare")
        self.assertIn('login works', text)

    def test_while_the_unit_holds_the_key_it_says_whose_it_is_and_what_the_hand_should_do(self):
        unit = self.unit(self.KEPT)
        self.assertEqual(self.send(unit), 0)
        text = '\n'.join(self.said)
        self.assertIn(f'the unit holds your key ({paperclip.fingerprint(ed25519(2).split()[1])})', text)
        self.assertIn('HOLD the reset button 3 s', text)
        self.assertIn('A tap discards it, and so do 60 s without a press', text)
        self.assertLess(text.index('HOLD the reset button'), text.index('the unit has it'), 'before the outcome, not after')
        self.assertNotIn('keeps the first key', text)

    def test_a_unit_holding_somebody_elses_key_is_said_with_what_to_do_about_it(self):
        unit = self.unit('busy key=' + ed25519(9).replace(' ', ':'))
        with self.assertRaises(paperclip.KeyProblem) as raised:
            self.send(unit)
        text = str(raised.exception)
        self.assertIn('holding another key, not yours: ' + paperclip.fingerprint(ed25519(9).split()[1]), text)
        self.assertIn('DO NOT HOLD THE BUTTON. Tap it once', text)
        self.assertEqual(self.ssh, [])
        self.assertNotIn('HOLD the reset button', '\n'.join(self.said), 'never told to keep it')

    def test_a_unit_that_says_it_holds_a_key_other_than_the_one_sent_is_not_believed(self):
        for answer in ('pending key=' + ed25519(9).replace(' ', ':') + ' hold=3 within=60\nok persist=1 ' + self.HOST,
                       'pending hold=3 within=60\nok persist=1 ' + self.HOST, 'pending key=nonsense'):
            self.said.clear()
            unit = self.unit(answer)
            with self.subTest(answer[:24]), self.assertRaisesRegex(paperclip.KeyProblem, 'not the key sent. DO NOT HOLD'):
                self.send(unit)
            self.assertNotIn('HOLD the reset button', '\n'.join(self.said))
        self.assertEqual(self.ssh, [])

    def test_a_key_the_button_discarded_is_a_failure_in_the_units_words(self):
        unit = self.unit(self.HELD + '\nerror: the key was discarded: the button was pressed, not held')
        with self.assertRaisesRegex(paperclip.KeyProblem, 'did not take the key: the key was discarded: the button was pressed'):
            self.send(unit)
        self.assertEqual(self.ssh, [])

    def test_a_unit_that_hangs_up_before_the_outcome(self):
        unit = self.unit(self.HELD)
        with self.assertRaisesRegex(paperclip.KeyProblem, 'did not take the key: it gave no answer'):
            self.send(unit)

    def test_a_unit_that_keeps_the_first_key_it_is_sent_is_said_to_need_an_update(self):
        unit = self.unit('ok persist=1 ' + self.HOST)
        self.assertEqual(self.send(unit), 0)
        text = '\n'.join(self.said)
        self.assertIn('keeps the first key it is sent', text)
        self.assertIn('init/flash --ssh', text)

    def test_a_key_that_is_not_one_is_never_sent(self):
        unit = self.unit('ok persist=1 ' + self.HOST)
        for what, line in BAD.items():
            (self.dir / 'bad.pub').write_text(line + '\n')
            with self.subTest(what), self.assertRaises(paperclip.KeyProblem):
                self.send(unit, 'bad.pub')
        with self.assertRaises(paperclip.KeyProblem):
            self.send(unit, 'absent.pub')
        self.assertEqual(unit.offered, [])

    def test_the_units_refusal_is_reported_in_its_words(self):
        unit = self.unit('error: not a public key: its body is not base64 (cut short?)')
        with self.assertRaisesRegex(paperclip.KeyProblem, 'did not take the key: not a public key: its body is not base64'):
            self.send(unit)
        self.assertEqual(self.ssh, [])

    def test_a_unit_that_never_opens_its_slot(self):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        clock = iter(range(0, 1000, 10))
        with self.assertRaisesRegex(paperclip.KeyProblem, 'did not open its slot.*Hold the reset button'):
            paperclip.run('127.0.0.1', self.dir / 'k.pub', port=port, wait=30, say=self.said.append,
                          clock=lambda: next(clock), sleep=lambda seconds: None)
        self.assertEqual(sum('Hold its reset button' in line for line in self.said), 1, 'said once what to do')

    def test_it_waits_for_the_button(self):
        unit = self.unit(self.KEPT)
        attempts = []

        def connect(address, timeout):
            attempts.append(address)
            if len(attempts) < 4:
                raise ConnectionRefusedError('refused')
            return socket.create_connection(address, timeout=timeout)
        self.assertEqual(self.send(unit, connect=connect, sleep=lambda seconds: None), 0)
        self.assertEqual(len(attempts), 4)

    def test_a_loader_that_does_not_keep_the_key_is_said(self):
        unit = self.unit(self.HELD + '\nok persist=0 ' + self.HOST)
        self.assertEqual(self.send(unit), 0)
        self.assertIn('until the unit restarts', '\n'.join(self.said))

    def test_a_key_taken_that_does_not_log_in_is_a_failure(self):
        unit = self.unit(self.KEPT)
        self.login_works = False
        self.assertEqual(self.send(unit), 1)
        self.assertIn('Permission denied', '\n'.join(self.said))

    def test_the_host_key_is_kept_where_asked_once(self):
        known = self.dir / 'known/hosts'
        for _ in range(2):
            unit = self.unit(self.KEPT)
            self.assertEqual(self.send(unit, known_hosts=known), 0)
        self.assertEqual(known.read_text(), f'127.0.0.1 {ed25519(8)}\n')

    def test_a_host_key_that_is_not_a_key_is_not_trusted(self):
        unit = self.unit(self.HELD + '\nok persist=1 hostkey=ssh-ed25519:AAAA')
        with self.assertRaises(paperclip.KeyProblem):
            self.send(unit)
        self.assertEqual(self.ssh, [])

    def test_multi_address_probe_connects_to_responding_candidate_and_uses_it_for_ssh(self):
        unit = self.unit(self.KEPT)
        tried = []

        def connect(address, timeout):
            host, port = address
            tried.append((host, port, timeout))
            if host == '10.77.0.1':
                return socket.create_connection(('127.0.0.1', port), timeout=timeout)
            raise TimeoutError('timed out')

        known = self.dir / 'known_hosts'
        rc = paperclip.run(('w1700k.local', '10.77.0.1', '192.168.1.1'), self.dir / 'k.pub', port=unit.port,
                           say=self.said.append, run=self.ssh_run, connect=connect, sleep=lambda s: None,
                           known_hosts=known)
        self.assertEqual(rc, 0)
        self.assertEqual([t[0] for t in tried], ['w1700k.local', '10.77.0.1'])
        self.assertEqual(tried[0][2], 1.5)
        self.assertEqual(known.read_text(), f'10.77.0.1 {ed25519(8)}\n')
        self.assertEqual(self.ssh[0][-2:], ['root@10.77.0.1', 'true'])
        self.assertIn('connected to 10.77.0.1:', '\n'.join(self.said))

    def test_non_refused_connect_errors_surface_target_ip_diagnostic(self):
        ticks = iter(range(0, 1000, 2))

        def connect(address, timeout):
            raise TimeoutError('timed out')

        with self.assertRaises(paperclip.KeyProblem):
            paperclip.run('192.168.1.1', self.dir / 'k.pub', port=7722, wait=25, say=self.said.append,
                          connect=connect, clock=lambda: next(ticks), sleep=lambda s: None)
        text = '\n'.join(self.said)
        self.assertIn('192.168.1.1 (port 7722)', text)
        self.assertIn('still waiting', text)
        self.assertIn('--device-ip', text)

    # --- adversarial: candidate list, DNS, timeouts ---

    def probe(self, targets, connect, *, wait=25, **options):
        ticks = iter(range(0, 100000))
        return paperclip.run(targets, self.dir / 'k.pub', port=7722, wait=wait, say=self.said.append, connect=connect,
                             clock=lambda: next(ticks), sleep=lambda s: None, **options)

    def test_candidates_are_one_deduplicated_list_of_the_non_empty_ones_in_order(self):
        self.assertEqual(paperclip._targets('10.77.0.1'), ('10.77.0.1',))
        self.assertEqual(paperclip._targets(['b', '', None, 'a', 'b', 'a']), ('b', 'a'))
        self.assertEqual(paperclip._targets(iter(['x', 'y'])), ('x', 'y'))
        for nothing in ((), [], ('', None), iter(())):
            self.assertEqual(paperclip._targets(nothing), paperclip.DEFAULT_ADDRESSES)
        self.assertEqual(len(set(paperclip.DEFAULT_ADDRESSES)), len(paperclip.DEFAULT_ADDRESSES))

    def test_the_default_candidates_are_the_numeric_addresses_then_the_name_that_may_stall(self):
        import ipaddress
        *numeric, name = paperclip.DEFAULT_ADDRESSES
        self.assertEqual(name, 'w1700k.local', 'mDNS last: a host without it costs time only after the others failed')
        for address in numeric:
            self.assertIsInstance(ipaddress.ip_address(address), ipaddress.IPv4Address)
        self.assertEqual(numeric[0], '10.77.0.1')
        self.assertIn('192.168.1.1', numeric)

    def test_a_name_that_does_not_resolve_falls_through_to_the_next_candidate(self):
        unit = self.unit(self.KEPT)
        tried = []

        def connect(address, timeout):
            tried.append(address[0])
            if address[0] == 'w1700k.local':
                raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')
            return socket.create_connection(('127.0.0.1', address[1]), timeout=timeout)
        rc = paperclip.run(('w1700k.local', '192.168.1.1'), self.dir / 'k.pub', port=unit.port, say=self.said.append,
                           run=self.ssh_run, connect=connect, sleep=lambda s: None)
        self.assertEqual((rc, tried), (0, ['w1700k.local', '192.168.1.1']))
        self.assertEqual(self.ssh[0][-2:], ['root@192.168.1.1', 'true'])
        self.assertNotIn('still waiting', '\n'.join(self.said), 'it connected on the first pass')

    def test_a_name_that_resolves_wins_and_is_what_ssh_and_known_hosts_use(self):
        unit = self.unit(self.KEPT)
        known = self.dir / 'known_hosts'
        tried = []

        def connect(address, timeout):
            tried.append(address[0])
            return socket.create_connection(('127.0.0.1', address[1]), timeout=timeout)
        rc = paperclip.run('w1700k.local', self.dir / 'k.pub', port=unit.port, say=self.said.append, run=self.ssh_run,
                           connect=connect, sleep=lambda s: None, known_hosts=known)
        self.assertEqual((rc, tried), (0, ['w1700k.local']))
        self.assertEqual(known.read_text(), f'w1700k.local {ed25519(8)}\n')
        self.assertEqual(self.ssh[0][-2:], ['root@w1700k.local', 'true'])
        self.assertIn('login works: ssh root@w1700k.local', '\n'.join(self.said))

    def test_the_first_candidate_that_answers_wins_though_later_ones_would_too(self):
        unit = self.unit(self.KEPT)
        tried = []

        def connect(address, timeout):
            tried.append(address[0])
            return socket.create_connection(('127.0.0.1', address[1]), timeout=timeout)
        paperclip.run(('10.77.0.1', '192.168.1.1', '10.77.1.1'), self.dir / 'k.pub', port=unit.port,
                      say=self.said.append, run=self.ssh_run, connect=connect, sleep=lambda s: None)
        self.assertEqual(tried, ['10.77.0.1'])

    def test_probe_timeouts_a_single_address_keeps_its_five_seconds_several_share_a_short_one(self):
        seen = []

        def connect(address, timeout):
            seen.append(timeout)
            raise ConnectionRefusedError('refused')
        for targets, expected in ((('192.168.1.1',), 5), ('192.168.1.1', 5), (('a', 'b'), 1.5), (('a', 'a'), 5)):
            seen.clear()
            with self.assertRaises(paperclip.KeyProblem):
                self.probe(targets, connect, wait=0)
            self.assertEqual(set(seen), {expected}, targets)

    def test_wait_zero_tries_every_candidate_exactly_once_and_names_them_all(self):
        tried = []

        def connect(address, timeout):
            tried.append(address[0])
            raise TimeoutError('timed out')
        targets = ('w1700k.local', '10.77.0.1', '192.168.1.1')
        with self.assertRaisesRegex(paperclip.KeyProblem, r'unit at w1700k\.local, 10\.77\.0\.1, 192\.168\.1\.1 did not open its slot in 0 s'):
            self.probe(targets, connect, wait=0)
        self.assertEqual(tried, list(targets))
        self.assertNotIn('Hold its reset button', '\n'.join(self.said), 'nothing is asked of the hand when no time is given')

    def test_every_candidate_failing_each_pass_is_said_once_with_the_first_unusual_error(self):
        tried = []

        def connect(address, timeout):
            tried.append(address[0])
            if address[0] == 'w1700k.local':
                raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')
            raise TimeoutError('timed out')
        with self.assertRaises(paperclip.KeyProblem) as raised:
            self.probe(('w1700k.local', '10.77.0.1', '192.168.1.1'), connect, wait=45)
        order = ['w1700k.local', '10.77.0.1', '192.168.1.1']
        self.assertGreater(len(tried), 3, 'more than one pass')
        self.assertEqual(tried, (order * len(tried))[:len(tried)], 'in order, each pass (the last may stop at the deadline)')
        text = '\n'.join(self.said)
        self.assertEqual(text.count('waiting for the unit on w1700k.local, 10.77.0.1, 192.168.1.1 (port 7722)'), 1)
        self.assertEqual(text.count('still waiting'), 1, 'warned once, not once a pass')
        self.assertLess(text.index('waiting for the unit on'), text.index('still waiting'), 'after the first pass, not before')
        self.assertIn('w1700k.local:7722: [Errno', text, 'the first error that was not a refusal: the name')
        self.assertIn('--device-ip', text)
        self.assertIn('w1700k.local:7722: [Errno', str(raised.exception), 'and the failure ends with the same one')

    def test_a_unit_that_refuses_anywhere_in_a_pass_is_a_unit_waiting_and_there_is_no_warning(self):
        """Refused is the unit saying its slot is shut: a name that does not resolve beside it is no news."""
        def connect(address, timeout):
            if address[0] == '10.77.0.1':
                raise ConnectionRefusedError(111, 'Connection refused')
            raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')
        with self.assertRaises(paperclip.KeyProblem) as raised:
            self.probe(('w1700k.local', '10.77.0.1', '192.168.1.1'), connect, wait=45)
        text = '\n'.join(self.said)
        self.assertNotIn('still waiting', text)
        self.assertNotIn('--device-ip', text)
        self.assertEqual(text.count('Hold its reset button'), 1)
        self.assertIn('10.77.0.1:7722: [Errno 111]', str(raised.exception), 'the refusal is the reason given')

    def test_a_unit_that_refuses_everywhere_is_just_waited_for_without_a_warning(self):
        def connect(address, timeout):
            raise ConnectionRefusedError('refused')
        with self.assertRaisesRegex(paperclip.KeyProblem, 'did not open its slot'):
            self.probe(('10.77.0.1', '192.168.1.1'), connect, wait=45)
        text = '\n'.join(self.said)
        self.assertEqual(text.count('Hold its reset button'), 1)
        self.assertNotIn('still waiting', text)

    def test_an_unreachable_candidate_alone_is_named_and_with_a_refusing_one_it_is_not(self):
        def unreachable(address, timeout):
            raise OSError(113, 'No route to host')
        with self.assertRaises(paperclip.KeyProblem):
            self.probe(('10.77.0.1', '192.168.1.1'), unreachable, wait=25)
        self.assertIn('10.77.0.1:7722: [Errno 113] No route to host', '\n'.join(self.said))
        self.said.clear()

        def mixed(address, timeout):
            if address[0] == '10.77.0.1':
                raise ConnectionRefusedError(111, 'Connection refused')
            raise OSError(113, 'No route to host')
        with self.assertRaises(paperclip.KeyProblem):
            self.probe(('10.77.0.1', '192.168.1.1'), mixed, wait=25)
        self.assertNotIn('No route', '\n'.join(self.said))

    def test_later_passes_stop_at_the_deadline_and_their_timeouts_shrink_to_what_is_left(self):
        now = [0.0]
        seen = []

        def connect(address, timeout):
            seen.append((address[0], timeout))
            now[0] += 1.0
            raise TimeoutError('timed out')

        def sleep(seconds):
            now[0] += seconds
        with self.assertRaises(paperclip.KeyProblem):
            paperclip.run(('a.example', 'b.example'), self.dir / 'k.pub', port=7722, wait=3, say=self.said.append,
                          connect=connect, clock=lambda: now[0], sleep=sleep)
        self.assertEqual(seen, [('a.example', 1.5), ('b.example', 1.5), ('a.example', 0.5)], 'no attempt past the deadline')

    def test_a_late_pass_never_sets_a_timeout_below_the_floor(self):
        now = [0.0]
        seen = []

        def connect(address, timeout):
            seen.append(timeout)
            now[0] += 1.99
            raise TimeoutError('t')
        with self.assertRaises(paperclip.KeyProblem):
            paperclip.run(('a.example', 'b.example'), self.dir / 'k.pub', port=7722, wait=4, say=self.said.append,
                          connect=connect, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + 0.01))
        self.assertTrue(all(t >= 0.2 for t in seen), seen)

    def test_the_connected_link_is_given_time_for_the_units_answer_not_the_probes_timeout(self):
        unit = self.unit(self.KEPT)
        timeouts = []

        class Recording(socket.socket):
            def settimeout(self, value):
                timeouts.append(value)
                super().settimeout(value)

        def connect(address, timeout):
            link = Recording()
            link.settimeout(timeout)
            link.connect(('127.0.0.1', address[1]))
            return link
        paperclip.run(('10.77.0.1', '192.168.1.1'), self.dir / 'k.pub', port=unit.port, say=self.said.append,
                      run=self.ssh_run, connect=connect, sleep=lambda s: None)
        self.assertEqual(timeouts[:2], [1.5, paperclip.ANSWER_SECONDS], 'probe, then the unit\'s first answer')
        self.assertGreater(paperclip.ANSWER_SECONDS, 1.5)

    def test_a_candidate_that_starts_answering_on_a_later_pass_is_taken(self):
        unit = self.unit(self.KEPT)
        calls = []

        def connect(address, timeout):
            calls.append(address[0])
            if len(calls) < 5:
                raise (ConnectionRefusedError if len(calls) % 2 else TimeoutError)('no')
            return socket.create_connection(('127.0.0.1', address[1]), timeout=timeout)
        rc = paperclip.run(('10.77.0.1', '192.168.1.1'), self.dir / 'k.pub', port=unit.port, say=self.said.append,
                           run=self.ssh_run, connect=connect, sleep=lambda s: None)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, ['10.77.0.1', '192.168.1.1', '10.77.0.1', '192.168.1.1', '10.77.0.1'])
        self.assertEqual(self.ssh[0][-2:], ['root@10.77.0.1', 'true'])
        self.assertEqual(sum('Hold its reset button' in line for line in self.said), 1)

    def test_ipv6_and_hostname_candidates_are_passed_through_untouched(self):
        seen = []

        def connect(address, timeout):
            seen.append(address)
            raise ConnectionRefusedError('refused')
        with self.assertRaises(paperclip.KeyProblem):
            self.probe(('fe80::1%eth0', 'unit.example'), connect, wait=0)
        self.assertEqual(seen, [('fe80::1%eth0', 7722), ('unit.example', 7722)])

    def test_the_key_is_never_sent_to_a_candidate_that_did_not_answer(self):
        unit = self.unit(self.KEPT)
        paperclip.run(('203.0.113.9', '127.0.0.1'), self.dir / 'k.pub', port=unit.port, say=self.said.append, run=self.ssh_run,
                      connect=lambda a, timeout: (_ for _ in ()).throw(TimeoutError('t')) if a[0] == '203.0.113.9'
                      else socket.create_connection(a, timeout=timeout), sleep=lambda s: None)
        self.assertEqual(unit.offered, [ed25519(2) + '\n'], 'once, to the one that answered')


    def test_a_sleep_that_crosses_the_deadline_still_says_what_went_wrong(self):
        now = [0.0]

        def connect(address, timeout):
            now[0] += 0.8
            raise TimeoutError('timed out')
        with self.assertRaises(paperclip.KeyProblem) as raised:
            paperclip.run('a.example', self.dir / 'k.pub', port=7722, wait=1.0, say=self.said.append, connect=connect,
                          clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
        self.assertNotIn('no attempt', str(raised.exception))
        self.assertIn('a.example:7722: timed out', str(raised.exception))

    def test_a_sleep_that_crosses_the_deadline_across_several_targets_keeps_the_best_reason(self):
        now = [0.0]

        def connect(address, timeout):
            now[0] += 0.3
            if address[0] == 'b.example':
                raise ConnectionRefusedError(111, 'Connection refused')
            raise TimeoutError('timed out')
        with self.assertRaises(paperclip.KeyProblem) as raised:
            paperclip.run(('a.example', 'b.example'), self.dir / 'k.pub', port=7722, wait=0.8, say=self.said.append,
                          connect=connect, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
        self.assertNotIn('no attempt', str(raised.exception))
        self.assertIn('b.example:7722: [Errno 111]', str(raised.exception), 'the refusal, not a bare "no attempt"')


class Connect(unittest.TestCase):
    """paperclip._connect_ipv4: the probe's own IPv4-only connector, its name lookups bounded."""
    def setUp(self):
        from unittest import mock
        self.mock = mock
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(8)
        self.addCleanup(self.listener.close)
        self.port = self.listener.getsockname()[1]
        paperclip._LOOKUPS.clear()
        self.addCleanup(paperclip._LOOKUPS.clear)
        self.opened = []

    def answer(self, *ips):
        return lambda host, port, family=0, type=0, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, port)) for ip in ips]

    def connected(self, link):
        self.addCleanup(link.close)
        return link

    def test_a_numeric_ipv4_address_never_asks_the_resolver(self):
        with self.mock.patch.object(socket, 'getaddrinfo', side_effect=AssertionError('resolver asked')):
            link = self.connected(paperclip._connect_ipv4(('127.0.0.1', self.port), 1.0))
        self.assertEqual(link.family, socket.AF_INET)
        self.assertEqual(link.getpeername(), ('127.0.0.1', self.port))
        self.assertEqual(paperclip._LOOKUPS, {})

    def test_a_name_is_resolved_for_ipv4_only(self):
        seen = []

        def getaddrinfo(host, port, family=0, type=0, *args, **kwargs):
            seen.append((host, port, family, type))
            return self.answer('127.0.0.1')(host, port)
        with self.mock.patch.object(socket, 'getaddrinfo', getaddrinfo):
            link = self.connected(paperclip._connect_ipv4(('w1700k.local', self.port), 1.0))
        self.assertEqual(seen, [('w1700k.local', self.port, socket.AF_INET, socket.SOCK_STREAM)])
        self.assertEqual(link.family, socket.AF_INET)
        self.assertEqual(paperclip._LOOKUPS, {}, 'a finished lookup is not kept')

    def test_an_ipv6_literal_is_not_a_candidate_for_an_ipv4_only_service(self):
        with self.assertRaises(OSError):
            paperclip._connect_ipv4(('::1', self.port), 0.5)
        with self.assertRaises(OSError):
            paperclip._connect_ipv4(('fe80::1%lo', self.port), 0.5)

    def test_a_resolver_that_stalls_costs_no_more_than_the_timeout_and_one_thread_per_name(self):
        release, calls = threading.Event(), []

        def getaddrinfo(host, port, family=0, type=0, *args, **kwargs):
            calls.append(host)
            release.wait(10)
            return self.answer('127.0.0.1')(host, port)
        self.addCleanup(release.set)
        with self.mock.patch.object(socket, 'getaddrinfo', getaddrinfo):
            for _ in range(3):
                started = time.monotonic()
                with self.assertRaisesRegex(TimeoutError, 'cannot resolve w1700k.local'):
                    paperclip._connect_ipv4(('w1700k.local', self.port), 0.3)
                self.assertLess(time.monotonic() - started, 1.5)
            self.assertEqual(calls, ['w1700k.local'], 'the same lookup is waited for, not started again')
            self.assertEqual(list(paperclip._LOOKUPS), [('w1700k.local', self.port)])
            release.set()                                   # the resolver answers at last
            link = self.connected(paperclip._connect_ipv4(('w1700k.local', self.port), 1.0))
        self.assertEqual(link.getpeername(), ('127.0.0.1', self.port))
        self.assertEqual(paperclip._LOOKUPS, {})
        self.assertEqual(calls, ['w1700k.local'], 'the late answer was used')

    def test_two_names_stall_independently(self):
        release, calls = threading.Event(), []

        def getaddrinfo(host, port, family=0, type=0, *args, **kwargs):
            calls.append(host)
            release.wait(10)
            return []
        self.addCleanup(release.set)
        with self.mock.patch.object(socket, 'getaddrinfo', getaddrinfo):
            for host in ('a.local', 'b.local', 'a.local'):
                with self.assertRaises(TimeoutError):
                    paperclip._connect_ipv4((host, self.port), 0.1)
        self.assertEqual(sorted(calls), ['a.local', 'b.local'])

    def test_a_name_that_does_not_resolve_is_an_oserror_and_is_asked_again_next_time(self):
        calls = []

        def getaddrinfo(host, port, family=0, type=0, *args, **kwargs):
            calls.append(host)
            raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')
        with self.mock.patch.object(socket, 'getaddrinfo', getaddrinfo):
            for _ in range(2):
                with self.assertRaises(socket.gaierror):
                    paperclip._connect_ipv4(('w1700k.local', self.port), 1.0)
        self.assertEqual(calls, ['w1700k.local'] * 2)
        self.assertEqual(paperclip._LOOKUPS, {})

    def test_a_name_with_no_ipv4_address_is_an_oserror(self):
        with self.mock.patch.object(socket, 'getaddrinfo', self.answer()):
            with self.assertRaises(OSError):
                paperclip._connect_ipv4(('w1700k.local', self.port), 1.0)

    def test_every_address_of_a_name_is_tried_in_turn_and_the_first_that_answers_wins(self):
        with self.mock.patch.object(socket, 'getaddrinfo', self.answer('127.0.0.2', '127.0.0.1')):
            link = self.connected(paperclip._connect_ipv4(('w1700k.local', self.port), 1.0))
        self.assertEqual(link.getpeername(), ('127.0.0.1', self.port), '127.0.0.2 refuses: nothing listens there')

    def test_a_refusal_is_the_error_when_no_address_answers(self):
        with self.mock.patch.object(socket, 'getaddrinfo', self.answer('127.0.0.2', '127.0.0.3')):
            with self.assertRaises(ConnectionRefusedError):
                paperclip._connect_ipv4(('w1700k.local', self.port), 1.0)

    def test_the_addresses_of_one_name_share_one_timeout_budget_and_a_refusal_outlives_a_timeout(self):
        now, timeouts = [100.0], []

        class Slow:
            def __init__(self, *args):
                self.ip = None

            def settimeout(self, value):
                timeouts.append(value)

            def connect(self, address):
                self.ip = address[0]
                if self.ip == '10.0.0.1':
                    raise ConnectionRefusedError(111, 'Connection refused')
                now[0] += timeouts[-1]                       # a silent address: the whole timeout passes
                raise TimeoutError('timed out')

            def close(self):
                pass
        with self.mock.patch.object(socket, 'getaddrinfo', self.answer('10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4')), \
                self.mock.patch.object(socket, 'socket', Slow), self.mock.patch.object(paperclip.time, 'monotonic', lambda: now[0]):
            with self.assertRaises(ConnectionRefusedError):
                paperclip._connect_ipv4(('w1700k.local', self.port), 1.5)
        self.assertLessEqual(now[0] - 100.0, 1.5 + 0.2, f'{timeouts}: four A records are not four times the budget')
        self.assertTrue(all(t <= 1.5 for t in timeouts), timeouts)


class KeyCommand(unittest.TestCase):
    """init/key: which candidate list the command hands to paperclip.run."""
    @classmethod
    def setUpClass(cls):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader('init_key_cli', str(ROOT / 'init/key'))
        spec = importlib.util.spec_from_loader('init_key_cli', loader)
        cls.cli = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.cli)

    def run_cli(self, argv, settings=None, result=0, raises=None):
        from unittest import mock
        merged = dict(config.DEFAULTS, **(settings or {}))
        with mock.patch.object(sys, 'argv', ['key'] + argv), mock.patch.object(self.cli.config, 'load', return_value=merged), \
                mock.patch.object(self.cli.paperclip, 'run', side_effect=raises, return_value=result) as run:
            try:
                code = self.cli.main()
            except SystemExit as exit_:
                code = exit_.code
        return code, run

    def test_with_nothing_said_every_default_address_is_probed(self):
        code, run = self.run_cli([])
        self.assertEqual(code, 0)
        self.assertEqual(tuple(run.call_args.args[0]), paperclip.DEFAULT_ADDRESSES)

    def test_device_ip_on_the_command_line_is_the_only_target(self):
        _, run = self.run_cli(['--device-ip', '10.0.0.7'], settings={'device_ip': '10.9.9.9'})
        self.assertEqual(run.call_args.args[0], '10.0.0.7')
        _, run = self.run_cli(['--device-ip', 'unit.lan'])
        self.assertEqual(run.call_args.args[0], 'unit.lan')

    def test_an_empty_device_ip_is_not_a_target(self):
        _, run = self.run_cli(['--device-ip', ''])
        self.assertEqual(tuple(run.call_args.args[0]), paperclip.DEFAULT_ADDRESSES)
        _, run = self.run_cli(['--device-ip', ''], settings={'device_ip': '10.9.9.9'})
        self.assertEqual(run.call_args.args[0], '10.9.9.9')

    def test_a_configured_address_other_than_the_default_is_the_only_target(self):
        _, run = self.run_cli([], settings={'device_ip': '10.9.9.9'})
        self.assertEqual(run.call_args.args[0], '10.9.9.9')

    def test_a_configured_default_address_still_leads_to_a_list_that_has_it(self):
        _, run = self.run_cli([], settings={'device_ip': config.DEFAULTS['device_ip']})
        self.assertIn(config.DEFAULTS['device_ip'], run.call_args.args[0])

    def test_wait_port_key_and_known_hosts_are_passed_on(self):
        _, run = self.run_cli(['--wait', '0', '--port', '7800', '--known-hosts', 'kh', 'k.pub'])
        self.assertEqual((run.call_args.args[1], run.call_args.kwargs),
                         ('k.pub', {'port': 7800, 'wait': 0.0, 'known_hosts': 'kh'}))
        _, run = self.run_cli([], settings={'authorized_key': 'cfg.pub'})
        self.assertEqual(run.call_args.args[1], 'cfg.pub')

    def test_a_problem_ends_the_command_with_its_words_and_an_interrupt_sends_nothing(self):
        code, _ = self.run_cli([], raises=paperclip.KeyProblem('the unit at x did not open its slot'))
        self.assertEqual(code, 'key: the unit at x did not open its slot')
        code, _ = self.run_cli([], raises=KeyboardInterrupt())
        self.assertEqual(code, 'key: stopped; nothing was sent')


if __name__ == '__main__':
    unittest.main()
