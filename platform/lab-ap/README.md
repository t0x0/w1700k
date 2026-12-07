# Authorized Dual-Boot `mt76` / `hostapd` Lab AP Image (`platform/lab-ap/`, `T3-10`)

> **Authorized-Use & Isolation Scope:** This directory defines a **completely separate, host-built, opt-in** `mt76` (`mt7996e`) + `hostapd` laboratory Access Point image recipe for authorized WPA2/WPA3-PMF and WPA-Enterprise/EAP testing inside owned or shielded testbeds. It is **NEVER** bundled into the default W1700K SDR image and **MUST NOT** be flashed to an active SDR unit's primary rootfs slot.

---

## 1. Why `mt76` / `hostapd` Never Belongs in the Default SDR Rootfs

The primary W1700K SDR root filesystem (`platform/rootfs/` + `platform/linux/receiver.config`) is intentionally kept **100% MediaTek-blob-free, receive-only by default, and rollback-safe (`<= 5,500,000 B`)**:

1. **Kernel Driver Mutual Exclusion:** `w1700k_sdr.ko` binds PCIe `14c3:7990` / `14c3:7991` directly with our own open-source RISC-V firmware and zero `cfg80211`/`mac80211` stack. Mainline `mt7996e` (`mt76`) claims the same PCI IDs and requires MediaTek's proprietary WM/WA/DSP/ROM-patch firmware blobs.
2. **SPI-NAND Budget & W25N04LV OTA Rollback:** `ubi0_3` (`rootfs`) is hard-capped at **`7,618,560 B` (`7.27 MiB`)**, and automatic transactional rollback on W25N04LV (`256 KiB`-block) NAND requires `<= 5,500,000 B`. Adding `mt7996e` + MediaTek firmware blobs (`~4.0–5.5 MiB` compressed) + `hostapd` + `dnsmasq` (`~450 KiB`) into the SDR rootfs would immediately exceed the `7.27 MiB` UBI volume ceiling.
3. **Clean Separation (`T3-10`):** Keeping `platform/lab-ap/` completely standalone guarantees **`0 B` delta** on the default W1700K SDR rootfs while giving authorized lab operators a reproducible, zero-NAND-wear multi-SSID / PMF / EAP AP recipe.

---

## 2. Projected Standalone Lab-AP Image Budget

| Component | Projected Compressed Size | Notes |
| --- | ---: | --- |
| Minimal musl/BusyBox + Dropbear base | `2,200,000 B` | No SDR services (`sniffer`, `esb`, `elrs`, `fpv`, etc.) |
| `mt7996e` kernel modules + vendor blobs *(supplied externally by operator)* | `4,200,000 B` | Never committed to this repository |
| `hostapd` + `wpa_cli` + OpenSSL/mbedTLS crypto | `480,000 B` | WPA2/WPA3-SAE, 802.11w PMF, WPA-EAP/RADIUS |
| `dnsmasq` + `iproute2`/`brctl` | `140,000 B` | Isolated lab bridge `br-lab` (`10.77.99.0/24`) |
| `platform/lab-ap/` overlay (`hostapd-*.conf`, `dnsmasq-lab.conf`, `lab-ap-ctl`) | `8,192 B` | Zero `/durable` mounts; logs/leases strictly in `/work/lab-ap/` tmpfs |
| **Projected Total (Standalone Lab-AP)** | **`7,028,192 B`** | **`<= 7,618,560 B` UBI hard cap (`590,368 B` headroom)** |
| **Impact on Default W1700K SDR Rootfs** | **`0 B`** | **`platform/rootfs/` and `platform/linux/receiver.config` untouched** |

---

## 3. Safe Dual-Slot / RAM-Boot Deployment Model

- **Preferred (Zero NAND Touch):** Boot the standalone Lab-AP FIT (`kernel + initramfs`) over TFTP/U-Boot RAM boot (`bootm`) on an isolated bench unit so the SPI-NAND `system` and `durable` partitions are never modified.
- **Explicit Runtime Authorization:** `usr/sbin/lab-ap-ctl` refuses to start `hostapd` unless `LAB_AP_AUTHORIZED=1` (or `/run/lab-ap/authorized` exists) AND verifies `/sys/module/w1700k_sdr` is not loaded.
- **Zero Private Data & Zero NAND Wear:** All generated profiles use synthetic SSIDs (`W1700K-LAB-TEST`, `W1700K-LAB-EAP`), RFC 7042 locally-administered BSSIDs (`02:00:00:17:00:*`), RFC 1918 isolated lab bridge `10.77.99.1/24`, and store all leases/logs/PIDs strictly inside RAM tmpfs (`/work/lab-ap/` and `/run/lab-ap/`).

---

## 4. Validating & Generating the Lab-AP Overlay (Host-Side)

```bash
# Validate Kconfig fragment, hostapd syntax, lab-ap-ctl (sh -n), NAND budget & zero-private-data hygiene:
python3 platform/lab-ap/build_lab_ap.py --check

# Render the standalone overlay tree to a host build directory:
python3 platform/lab-ap/build_lab_ap.py --output build/lab-ap-overlay
```
