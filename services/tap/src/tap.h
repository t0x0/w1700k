// SPDX-License-Identifier: MIT
/*
 * Common definitions, bounded inventory tables, and utility declarations for
 * w1700k-tapd (T2-21 Inline 1G/10G L2 Network Tap & Passive LAN Recon).
 */
#ifndef W1700K_TAP_H
#define W1700K_TAP_H

#include <stddef.h>
#include <stdint.h>

#define TAP_DEFAULT_LISTEN       "0.0.0.0"
#define TAP_DEFAULT_PORT         57033
#define TAP_DEFAULT_IFACES       "eth2,lan4"
#define TAP_DEFAULT_CAP_DIR      "/work/captures/tap"
#define TAP_DEFAULT_CAP_MB       64u
#define TAP_MAX_CAP_MB           256u
#define TAP_DEFAULT_SEG_MB       4u

#define TAP_MAX_IFACES           4u
#define TAP_IFNAME_MAX           16u
#define TAP_MAX_FRAME_LEN        2048u

#define TAP_MAX_SWITCHES         32u
#define TAP_MAX_VLANS            64u
#define TAP_MAX_HOSTS            256u
#define TAP_MAX_DHCP_SERVERS     16u
#define TAP_MAX_DNS              128u
#define TAP_MAX_JA4              128u

#define TAP_MAX_CAP_FILES        260u
#define TAP_FILENAME_MAX         64u

#define TAP_HTTP_MAX_CLIENTS     16u

/* Monotonic and wall-clock time helpers (implemented in tap_capture.c). */
uint64_t tap_now_ms(void);
uint64_t tap_now_us(void);

/* Format 6-byte MAC as "aa:bb:cc:dd:ee:ff" (cap >= 18). */
void tap_fmt_mac(const uint8_t mac[6], char *out, size_t cap);

/* Format host-order IPv4 uint32_t as dotted quad (cap >= 16). */
void tap_fmt_ipv4(uint32_t ip_be, char *out, size_t cap);

/* Strict filename validation for PCAPng files in captures dir. */
int tap_filename_valid(const char *name);

/* Strict interface name validation ([A-Za-z0-9_.-]{1,15}). */
int tap_ifname_valid(const char *name);

#endif /* W1700K_TAP_H */
