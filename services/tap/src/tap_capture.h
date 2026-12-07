// SPDX-License-Identifier: MIT
/*
 * Passive AF_PACKET (ETH_P_ALL) capture, Linux bridge capability detector,
 * bounded tmpfs PCAPng ring recorder, PCAPng replay reader, and deterministic
 * offline --demo frame generator for w1700k-tapd.
 */
#ifndef W1700K_TAP_CAPTURE_H
#define W1700K_TAP_CAPTURE_H

#include "tap.h"
#include "tap_parse.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum tap_iface_state {
	TAP_IF_DOWN = 0,
	TAP_IF_UP,
	TAP_IF_MISSING,
	TAP_IF_NO_PERM,
	TAP_IF_VIRTUAL
};

struct tap_iface_stat {
	char                 name[TAP_IFNAME_MAX];
	int                  fd;
	int                  ifindex;
	enum tap_iface_state state;
	int                  in_bridge;
	uint64_t             rx_packets;
	uint64_t             rx_bytes;
	uint64_t             prev_packets;
	uint64_t             prev_bytes;
	uint64_t             pps;
	uint64_t             bps;
};

struct tap_cap_file_info {
	char     name[TAP_FILENAME_MAX];
	uint64_t size_bytes;
	uint64_t mtime_s;
	int      active;
};

struct tap_ring {
	char     dir[256];
	uint64_t cap_bytes;
	uint64_t segment_bytes;
	int      active;
	int      fd;
	char     active_file[TAP_FILENAME_MAX];
	uint64_t active_size;
	uint32_t seq;
	uint64_t frames_written;
	uint64_t bytes_written;
	uint64_t dropped_frames;
	uint64_t total_used_bytes;
	size_t   file_count;
	struct tap_cap_file_info files[TAP_MAX_CAP_FILES];
};

struct tap_capture {
	struct tap_iface_stat ifaces[TAP_MAX_IFACES];
	size_t                iface_count;
	int                   bridge_supported;
	int                   demo_mode;
	int                   replay_mode;
	char                  replay_path[256];
	uint64_t              last_rate_ms;
	uint64_t              last_reopen_ms;
	uint64_t              last_demo_ms;
	uint32_t              demo_tick;
	struct tap_ring       ring;
};

/* Detect whether kernel supports Linux L2 bridging (read-only, zero mutation). */
int tap_detect_bridge_support(void);

/* Initialize capture subsystem with comma-separated iface list and ring settings. */
int tap_capture_init(struct tap_capture *cap, const char *ifaces_csv,
		     const char *captures_dir, uint64_t cap_bytes,
		     uint64_t segment_bytes, int demo_mode,
		     const char *replay_path);

/* Close open AF_PACKET sockets and flush/close any active PCAPng file. */
void tap_capture_destroy(struct tap_capture *cap);

/* Reconfigure monitored interfaces (comma-separated, validated). Returns 0 on success. */
int tap_capture_set_ifaces(struct tap_capture *cap, const char *ifaces_csv);

/* Start / stop PCAPng ring recording in cap->ring.dir. */
int tap_ring_start(struct tap_ring *r);
void tap_ring_stop(struct tap_ring *r);

/* Refresh directory file list & total_used_bytes. */
void tap_ring_refresh(struct tap_ring *r);

/* Write one raw Ethernet frame to an active PCAPng ring (enforcing cap_bytes). */
int tap_ring_write_frame(struct tap_ring *r, const uint8_t *frame, size_t len, uint64_t ts_us);

/* Safely delete a validated PCAPng file inside r->dir (returns 0 on success, -1 invalid, -2 not found). */
int tap_ring_delete(struct tap_ring *r, const char *filename);

/* Safely open a validated PCAPng file inside r->dir for read-only download (O_NOFOLLOW). */
int tap_ring_open_ro(const struct tap_ring *r, const char *filename, uint64_t *size_out);

/* Write a standalone PCAPng SHB+IDB header to fd (returns 0 on success). */
int tap_pcapng_write_header(int fd);

/* Write a single EPB block to fd (returns bytes written or -1). */
ssize_t tap_pcapng_write_epb(int fd, const uint8_t *frame, size_t len, uint64_t ts_us);

/* Replay a PCAPng (or classic libpcap) file into inv (returns frame count >= 0, or -1 on error). */
int tap_pcapng_replay(const char *path, const char *iface_label,
		      struct tap_inventory *inv, struct tap_ring *opt_ring);

/* Emit one deterministic RFC-safe demo batch into inv (and ring if active). */
void tap_demo_emit_batch(struct tap_capture *cap, struct tap_inventory *inv,
			 uint32_t tick, uint64_t now_ms, uint64_t now_us);

/* Poll AF_PACKET sockets (up to timeout_ms) and/or emit demo frames; updates rates. */
void tap_capture_step(struct tap_capture *cap, struct tap_inventory *inv, int timeout_ms);

/* Return string name of interface state. */
const char *tap_iface_state_str(enum tap_iface_state st);

/* Return overall capture mode ("demo", "replay", "bridge", "passive"). */
const char *tap_capture_mode_str(const struct tap_capture *cap);

#endif /* W1700K_TAP_CAPTURE_H */
