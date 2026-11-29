# W1700K SDR

Turns a Gemtek W1700K / W1700K2 (or XR1710G) Wi-Fi 7 router into a wideband software-defined receiver and standalone multi-protocol RF sensor. Its MediaTek MT7996 radio captures raw 14-bit IQ at up to **320 Msps**, its Airoha AN7581 quad-core Cortex-A53 SoC either streams IQ over **10 GbE** to a host or demodulates protocols directly on-unit, and the MT7996 runs **only our own open-source RISC-V firmware** (zero MediaTek code; receive-only by default, with an opt-in `--with-tx` full-duplex build path).

![The 2.4 GHz band live: spectrum and waterfall](docs/images/live-2g4.gif)

*The entire 2.4 GHz band at 320 Msps, live, with decimation roll-off flattening enabled: 262,144-point FFT over every sample at 100 spectra/s.*

---

## Credit

This project was built with AI (Gemini Neon) on the [foundation](https://github.com/h0m3us3r/w1700k-sdr) provided by h0m3us3r.

---

## Documentation

All project documentation is centralized under [`docs/`](docs/):

| Guide | What it covers |
| --- | --- |
| [**Quickstart**](docs/quickstart.md) | End-to-end build, first-time install (Linux/macOS/Windows), SSH OTA updates, Control Hub, and Wideband IQ capture |
| [**Architecture**](docs/architecture.md) | Hardware (AN7581 + MT7996 + MT7976/7977), bring-up, 1 GiB DMA ring, 10 GbE data path, control mailbox, and service coexistence |
| [**On-Unit Services**](docs/services.md) | Complete reference for all on-unit daemons (`hub`, `sniffer`, `elrs`, `esb`, `esb-video`, `droneid`, optional `tx`) and `services/common/` |
| [**Full-Duplex 3-Band TX SDR**](docs/tx-sdr.md) | Opt-in `--with-tx` arbitrary-IQ TX architecture across 2.4 / 5 / 6 GHz (up to 17.81 Msps on the 3 DSP cores), loopback autocal, VNA, FMCW radar, relay, and `:7701`/`:7702` streaming API |
| [**Wi-Fi Silicon Offload & Optimization**](docs/wifi-silicon-offload.md) | All-channel wardriving NEON/DSP optimizations, Hybrid HW-MAC + Wideband ICAP (Approach #1), zero-PLL subband switching (Approach #2), and DSP/NPU roadmap |
| [**Host Tools & Utilities**](docs/host-tools.md) | `host/bin/w1700k`, `w1700k-stream`, `w1700k-spectrum`, `sdr-recv`, SoapySDR (`driver=w1700k`), RTL8159 5 GbE USB adapter, and DSP tools |
| [**Platform, Firmware & Provisioning**](docs/platform-and-firmware.md) | `build.py`, Buildroot/Linux/U-Boot, NAND/BMT layout, OTA root & dual-loader updates, paperclip SSH key, `w1700k_sdr` driver, MT7996 firmware, and `include/hw/` registers |
| [**Front LED**](docs/led.md) | Animated status LED legend and paperclip reset-button feedback |
| [**BLE/Zigbee & GPS**](docs/ble-zigbee-and-gps.md) | Enabling and forwarding the onboard EFR32MG21 radio and AG3352 GNSS receiver |
| [**Gemtek XR1710G**](docs/boards/xr1710g.md) | Board-specific notes and hardware measurements for the XR1710G variant |
| [**Roadmap**](docs/roadmap.md) | Firmware reverse-engineering milestones, open items, and release checklist |

---

## Capabilities

| Capability | Summary |
| --- | --- |
| **Sample Rates** | 40, 80, 160, or 320 Msps of 14-bit complex IQ on every band (plus `640/2` on 6 GHz), independent of LO and analog filter |
| **Bands & Tuning** | 2.4 GHz (MT7976), 5 GHz & 6 GHz (two MT7977s); continuous LO tuning (~2.08–2.75 GHz and 4.65–7.58 GHz), mid-stream retune (~1 ms) and band switch |
| **Coherent Dual-Channel** | Chains 0 and 1 sampled simultaneously up to 2 × 160 Msps (`w1700k start --channels 2`), with phase-preserving retune and automated phase alignment |
| **Front End & DSP** | AGC or manual LNA/LPF gain; 20–320 MHz analog filter; on-chip MT7996 DSP core 0 spectrum occupancy (`w1700k occupancy`) beside a live stream |
| **Adaptive Link Packing** | Automatic packing to fit 10, 5, 2.5, or 1 Gbit/s Ethernet (and optional 1500-byte MTU fragmentation) |
| **Host Suite** | `w1700k-stream` (shared memory + zero-phase roll-off flattening), `w1700k-spectrum` (browser FFT/waterfall + live controls), `sdr-recv`, SoapySDR (`driver=w1700k`) |
| **On-Unit Services & Hub** | Always-on Control Hub (`http://10.77.0.1/` with 5 s CPU meter) managing 802.11 Wi-Fi, ExpressLRS 2.4 GHz, nRF24/ESB/XN297, optional ESB 4:2:0 JPEG Video Monitor, DJI OcuSync DroneID, and Wideband SDR streaming |
| **Full-Duplex TX (`--with-tx`)** | Opt-in build path (`uv run build.py --with-tx`): arbitrary-IQ TX on 2.4 / 5 / 6 GHz via the 3 × 640 MHz DSP cores (up to 17.81 Msps), disabled at boot (`TX_ENABLE=0`) and defaulting to non-radiating on-die loopback (`TX_MODE=loopback`, ePA OFF) |
| **Onboard Peripherals** | AG3352 GNSS receiver (feeds UTC time & GPS coordinates to all sniffers or host `pty`) and EFR32MG21 BLE/Zigbee/Thread radio — both hardware-off at boot until explicitly enabled |

### Adaptive Link Packing

| Link | 14-bit Lossless (Zero-Copy) | Reduced on Unit |
| --- | --- | --- |
| **10 Gbit/s** | 320 Msps (`half` 28-bit), 160 Msps (`raw`) | — |
| **5 Gbit/s** (e.g. RTL8159 USB) | 160 Msps (`full` 28-bit, 4.5 Gbit/s), 80 Msps (`raw`) | 320 Msps `split` 14-bit (4.6 Gbit/s, radio + SoC) |
| **2.5 Gbit/s** | 80 Msps (`full`), 40 Msps (`raw`) | 160 Msps (`14`-bit) |
| **1 Gbit/s** | — | 80 Msps (`8`-bit), 40 Msps (`16`-bit) |

Details on packings, non-jumbo links (`export.piece: 1456`), and RTL8159 5 GbE USB tuning are in [docs/host-tools.md](docs/host-tools.md).

---

## On-Unit Services & Control Hub

The unit demodulates directly from the 160 Msps DMA ring on its Cortex-A53 cores (1 GbE is plenty). The **Control Hub** (`w1700k-hubd`) stays permanently available at `http://10.77.0.1/` without touching `/dev/w1700k-sdr`, reports 5-second aggregate/per-core CPU load, and coordinates exclusive radio ownership across services:

| Service | Endpoint / Port | Unit CLI | Description |
| --- | --- | --- | --- |
| **Control Hub** | `http://10.77.0.1/` | `w1700k-hub` | Service launcher, live status, 5 s CPU meter, and radio release (`Stop All`) |
| **802.11 Wi-Fi Sniffer** | `TCP@10.77.0.1:57012` | `w1700k-sniffer` | Active at boot; wideband 2.4 GHz DSSS/CCK/OFDM/HT pcapng stream (PPI/radiotap + GPS) |
| **ExpressLRS 2.4 GHz** | `http://10.77.0.1:57013/` | `w1700k-elrs` | Passive 80-ch LoRa & FLRC FHSS tracker, CRSF/MAVLink telemetry, Web SPA + SSE |
| **nRF24 / ESB / XN297** | `TCP@10.77.0.1:57014`, `http://10.77.0.1:57015/` | `w1700k-esb` | 126-ch 2.4 GHz GFSK (250k/1M/2M) ESB, Legacy, 257-bit video & XN297 sniffer, PCAP + `unix:///tmp/esb.sock` + SPA |
| **ESB Video Monitor** | `http://10.77.0.1:57017/` | `w1700k-esb-video` | Optional companion to `esb`: live 4:2:0 JPEG video wall & FHSS telemetry over `unix:///tmp/esb.sock` |
| **DJI OcuSync DroneID** | `http://10.77.0.1:57016/` | `w1700k-droneid` | Passive 2.4 / 5.8 GHz OcuSync OFDM/Turbo RemoteID tracker + radar SPA |
| **Wideband SDR Stream** | `UDP 10.77.0.10:7700` | `w1700k-sdr` | Launches 40–320 Msps IQ export for `w1700k-stream`, `w1700k-spectrum`, `sdr-recv`, and SoapySDR |
| **Full-Duplex TX SDR** *(opt-in `--with-tx`)* | `TCP/UDP :7701`, `TCP :7702` | `w1700k-tx` | Off at boot (`TX_ENABLE=0`), loopback ePA OFF default; 3-band arbitrary-IQ TX, `autocal`, `vna`, `radar`, `relay`, `serve` |

Full DSP, API, configuration, and replay details are in [docs/services.md](docs/services.md).

---

## Front Status LED

| | Pattern | Meaning |
| --- | --- | --- |
| <img src="docs/images/led/start.svg" width="48" height="20" alt="rainbow start"> | Rainbow once out of dark | Booted; software controls LED |
| <img src="docs/images/led/no-link.svg" width="48" height="20" alt="yellow breathing"> | Yellow, breathing | No link on `eth1` (or negotiating) |
| <img src="docs/images/led/idle.svg" width="48" height="20" alt="white brightening"> | White, brightening -> steady | Reachable and linked; radio idle/loading |
| <img src="docs/images/led/ready.svg" width="48" height="20" alt="green"> | Green, steady | Radio loaded and tuned |
| <img src="docs/images/led/rates.svg" width="48" height="20" alt="cyan blue magenta"> | Cyan / blue / magenta | Streaming at 40 / 80 / 160 Msps |
| <img src="docs/images/led/rainbow.svg" width="48" height="20" alt="rainbow"> | Rainbow (6 s cycle) | Streaming at 320 Msps |
| <img src="docs/images/led/steady.svg" width="48" height="20" alt="steady"> | … steady / <img src="docs/images/led/breathing.svg" width="48" height="20" alt="breathing"> breathing | Lossless / reduced packing |
| <img src="docs/images/led/warning.svg" width="48" height="20" alt="yellow blinking"> | Yellow / <img src="docs/images/led/fault.svg" width="48" height="20" alt="red blinking"> Red, blinking | Synth unlocked / stream fault |

See [docs/led.md](docs/led.md) for the complete legend and paperclip reset-button LED states.

---

## Repository Structure

```text
.
├── build.py                     # Unified PEP 723 build orchestrator (native Linux or Docker/Podman)
├── docs/                        # Centralized project documentation (all guides & hardware notes)
├── services/                    # On-unit user-space daemons (cross-compiled to aarch64 musl / Go)
│   ├── common/                  #   Shared radio, GPS, socket server, Viterbi, kissfft & minmea
│   ├── hub/                     #   w1700k-hubd (Control Hub + CPU meter) & w1700k-sdrd
│   ├── sniffer/                 #   w1700k-sniffd (802.11 Wi-Fi wideband sniffer)
│   ├── elrs/                    #   w1700k-elrsd (ExpressLRS 2.4 GHz LoRa/FLRC sniffer)
│   ├── esb/                     #   w1700k-esbd (126-ch nRF24/ESB/XN297 sniffer + tools/esb.lua)
│   ├── esb-video/               #   w1700k-esb-videod (Go + Angular ESB JPEG video monitor)
│   ├── droneid/                 #   w1700k-droneidd (DJI OcuSync 2.4/5.8 GHz DroneID tracker)
│   └── tx/                      #   w1700k-txd (opt-in --with-tx 3-band full-duplex TX SDR + DSP firmware)
├── host/                        # Host SDR software (w1700k controller, stream, spectrum, recv, soapy)
├── firmware/                    # Our MT7996 RISC-V firmware (ROM patch, WM, WA, DSP occupancy)
├── kernel/w1700k_sdr/           # Out-of-tree Linux driver (1 GiB DMA ring, zero-copy UDP) & static clients
├── platform/                    # Buildroot rootfs overlay, Linux 6.18, U-Boot, BMT engine, Docker, images
├── init/                        # First-time install, SSH OTA flash, paperclip key, NAND backup/restore
├── include/                     # Hardware register datasheet headers (include/hw/) & UAPI ioctl ABI
├── tools/                       # Build helpers, CI/test reporting, RTL8159 USB driver, DSP & RF benches
└── tests/                       # Automated unit, DSP, protocol, loader, and integration test suite
```

---

## Quick Start

See [docs/quickstart.md](docs/quickstart.md) for prerequisites, OS-specific instructions (Linux/macOS/Windows), and full examples.

```sh
# 1. Build everything (receive-only default; uses Docker/Podman automatically on macOS/Windows):
uv run build.py
# Or include the opt-in full-duplex 3-band TX SDR service (silent on boot, loopback default):
uv run build.py --with-tx

# 2. First-time install from stock (backs up NAND & calibration EEPROM first):
uv run init/install.py

# 3. Fast SSH OTA updates afterwards (over eth1 10.77.0.1 or lan3 192.168.1.1):
uv run build.py sdr rootfs images                  # add --with-tx for the TX image
uv run init/flash.py --rootfs --ssh --device-ip 10.77.0.1
# On W25N04LV (256 KiB-block NAND) units where /durable holds ~11.6 MiB free:
uv run init/flash.py --rootfs --ssh --no-rollback --device-ip 10.77.0.1

# 4. Open the Control Hub or connect Wireshark:
#    http://10.77.0.1/
#    wireshark -k -i TCP@10.77.0.1:57012

# 5. Or consume Wideband IQ on the host:
sudo init/host/link keep IFACE10G 10.77.0.10/24 9216
host/stream/build/w1700k-stream &
PATH="$PWD/host/bin:$PATH" host/spectrum/build/w1700k-spectrum
```

### Testing

```sh
uv run build.py check    # Full test suite -> tests/build/report.html (no hardware needed)
uv run build.py sweep    # Live sweep of every band/rate/packing on a connected unit
uv run build.py bench    # Measure host UDP loss, CPU, and IRQ load beside a live stream
```

---

## Read Before Use

- **Receive-only default vs `--with-tx`:** The default build (`uv run build.py`) is strictly receive-only and omits all TX binaries and configs. The opt-in `--with-tx` path installs `w1700k-txd` / `w1700k-tx`, which still boots silent (`TX_ENABLE=0`) and defaults to non-radiating on-die loopback (`TX_MODE=loopback`, ePA OFF). Always use a 50 Ω load or attenuator before cabling antenna ports to sensitive lab gear.
- **No eFuse writes:** Our ROM patch never writes MT7996 eFuses (unlike stock MediaTek patches since 2025).
- **Keep your NAND backup:** `init/install.py` saves the full factory NAND and calibration EEPROM to `~/.local/share/w1700k/units/<SERIAL>/`. `init/restore` returns the unit to stock firmware.
- **Register hazards:** Undocumented MT7996/AN7581 accesses can hang the SoC or wedge the radio until power cycle; check `HAZARD:` notes in `include/hw/`.

---

## Community & License

- **Community:** Questions, captures, and development discussion on the [SDR Labs Discord](https://discord.com/invite/AGDYSdUPsz).
- **License:** MIT, except the Linux driver, kernel patches, `sdr-recv`, and `tools/r8152-rtl8159` (GPL-2.0-only), U-Boot patches (GPL-2.0+), the driver UAPI header (`GPL-2.0 WITH Linux-syscall-note`), and files derived from MediaTek's `mt76` driver (`BSD-3-Clause-Clear`). See [LICENSE](LICENSE).
