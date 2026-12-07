// SPDX-License-Identifier: MIT
/*
 * Passive AF_PACKET (ETH_P_ALL) capture, Linux bridge capability detection,
 * bounded tmpfs PCAPng ring recorder, PCAPng replay reader, and deterministic
 * offline --demo frame generator for w1700k-tapd.
 *
 * Strictly passive: NEVER transmits frames on any capture interface.
 * Zero NAND writes: PCAPng ring lives strictly inside the configured tmpfs dir.
 */
#define _POSIX_C_SOURCE 200809L

#include "tap_capture.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* --------------------------------------------------------------------------
 * Time & Validation Helpers
 * -------------------------------------------------------------------------- */

uint64_t tap_now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0u;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint64_t tap_now_us(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
		return 0u;
	return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)(ts.tv_nsec / 1000L);
}

int tap_ifname_valid(const char *name)
{
	if (!name || !name[0])
		return 0;
	size_t len = strlen(name);

	if (len == 0u || len >= TAP_IFNAME_MAX)
		return 0;
	if (name[0] == '.' || name[0] == '-')
		return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];

		if (!(isalnum(c) || c == '_' || c == '-' || c == '.'))
			return 0;
	}
	return 1;
}

int tap_filename_valid(const char *name)
{
	if (!name || !name[0])
		return 0;
	size_t len = strlen(name);

	if (len <= 7u || len >= TAP_FILENAME_MAX)
		return 0;
	if (name[0] == '.' || name[0] == '-')
		return 0;
	if (strstr(name, "..") != NULL)
		return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];

		if (!(isalnum(c) || c == '_' || c == '-' || c == '.'))
			return 0;
	}
	if (strcmp(name + len - 7u, ".pcapng") != 0)
		return 0;
	return 1;
}

const char *tap_iface_state_str(enum tap_iface_state st)
{
	switch (st) {
	case TAP_IF_UP:      return "up";
	case TAP_IF_DOWN:    return "down";
	case TAP_IF_MISSING: return "missing";
	case TAP_IF_NO_PERM: return "no_perm";
	case TAP_IF_VIRTUAL: return "virtual";
	default:             return "down";
	}
}

const char *tap_capture_mode_str(const struct tap_capture *cap)
{
	if (!cap)
		return "passive";
	if (cap->replay_mode)
		return "replay";
	if (cap->demo_mode)
		return "demo";
	if (cap->bridge_supported) {
		for (size_t i = 0; i < cap->iface_count; i++) {
			if (cap->ifaces[i].in_bridge)
				return "bridge";
		}
	}
	return "passive";
}

/* --------------------------------------------------------------------------
 * Read-Only Bridge Capability Detection
 * -------------------------------------------------------------------------- */

int tap_detect_bridge_support(void)
{
	struct stat st;

	if (stat("/sys/module/bridge", &st) == 0 ||
	    stat("/proc/sys/net/bridge", &st) == 0)
		return 1;

	/* Check if any existing interface exposes /sys/class/net/<if>/bridge */
	DIR *d = opendir("/sys/class/net");

	if (!d)
		return 0;
	struct dirent *de;
	int found = 0;

	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		char p[256];

		if (snprintf(p, sizeof(p), "/sys/class/net/%.64s/bridge", de->d_name) < (int)sizeof(p) &&
		    stat(p, &st) == 0) {
			found = 1;
			break;
		}
	}
	closedir(d);
	return found;
}

static int iface_is_in_bridge(const char *ifname)
{
	char p[256];
	struct stat st;

	if (!tap_ifname_valid(ifname))
		return 0;
	if (snprintf(p, sizeof(p), "/sys/class/net/%s/master/bridge", ifname) < (int)sizeof(p) &&
	    stat(p, &st) == 0)
		return 1;
	if (snprintf(p, sizeof(p), "/sys/class/net/%s/bridge", ifname) < (int)sizeof(p) &&
	    stat(p, &st) == 0)
		return 1;
	return 0;
}

/* --------------------------------------------------------------------------
 * Little-Endian Helpers & PCAPng Format Writer/Reader
 * -------------------------------------------------------------------------- */

static inline void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] |
	       ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static inline uint32_t rd_u32_end(const uint8_t *p, int big_endian)
{
	if (big_endian)
		return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
	return rd_le32(p);
}

static int write_all(int fd, const uint8_t *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t w = write(fd, buf + off, len - off);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (w == 0)
			return -1;
		off += (size_t)w;
	}
	return 0;
}

int tap_pcapng_write_header(int fd)
{
	/* Section Header Block (28 bytes) + Interface Description Block (20 bytes) */
	uint8_t hdr[48];

	memset(hdr, 0, sizeof(hdr));
	/* SHB */
	wr_le32(hdr + 0u, 0x0a0d0d0au);  /* Block Type */
	wr_le32(hdr + 4u, 28u);          /* Block Total Length */
	wr_le32(hdr + 8u, 0x1a2b3c4du);  /* Byte-Order Magic */
	wr_le16(hdr + 12u, 1u);          /* Major Version */
	wr_le16(hdr + 14u, 0u);          /* Minor Version */
	wr_le32(hdr + 16u, 0xffffffffu); /* Section Length low (-1) */
	wr_le32(hdr + 20u, 0xffffffffu); /* Section Length high (-1) */
	wr_le32(hdr + 24u, 28u);         /* Trailing Block Total Length */

	/* IDB (LinkType 1 = Ethernet, SnapLen matches TAP_MAX_FRAME_LEN) */
	wr_le32(hdr + 28u, 0x00000001u); /* Block Type */
	wr_le32(hdr + 32u, 20u);         /* Block Total Length */
	wr_le16(hdr + 36u, 1u);          /* LINKTYPE_ETHERNET */
	wr_le16(hdr + 38u, 0u);          /* Reserved */
	wr_le32(hdr + 40u, TAP_MAX_FRAME_LEN); /* SnapLen */
	wr_le32(hdr + 44u, 20u);         /* Trailing Block Total Length */

	return write_all(fd, hdr, sizeof(hdr));
}

ssize_t tap_pcapng_write_epb(int fd, const uint8_t *frame, size_t len, uint64_t ts_us)
{
	if (!frame || len == 0u || len > 65535u)
		return -1;
	size_t padded = (len + 3u) & ~((size_t)3u);
	uint32_t total_len = (uint32_t)(32u + padded);
	uint8_t pre[28];
	uint8_t post[8]; /* up to 3 pad bytes + 4-byte trailing length */
	size_t pad_len = padded - len;

	wr_le32(pre + 0u, 0x00000006u); /* EPB */
	wr_le32(pre + 4u, total_len);
	wr_le32(pre + 8u, 0u);          /* Interface ID 0 */
	wr_le32(pre + 12u, (uint32_t)(ts_us >> 32));
	wr_le32(pre + 16u, (uint32_t)(ts_us & 0xffffffffu));
	wr_le32(pre + 20u, (uint32_t)len);
	wr_le32(pre + 24u, (uint32_t)len);

	memset(post, 0, sizeof(post));
	wr_le32(post + pad_len, total_len);

	if (write_all(fd, pre, sizeof(pre)) != 0 ||
	    write_all(fd, frame, len) != 0 ||
	    write_all(fd, post, pad_len + 4u) != 0)
		return -1;
	return (ssize_t)total_len;
}

/* --------------------------------------------------------------------------
 * Bounded tmpfs PCAPng Ring Recorder
 * -------------------------------------------------------------------------- */

static int mkdir_p(const char *path)
{
	char tmp[256];
	size_t len = strlen(path);

	if (len == 0u || len >= sizeof(tmp))
		return -1;
	memcpy(tmp, path, len + 1u);
	for (size_t i = 1u; i < len; i++) {
		if (tmp[i] == '/') {
			tmp[i] = '\0';
			if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
				return -1;
			tmp[i] = '/';
		}
	}
	if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
		return -1;
	return 0;
}

static int cmp_cap_files(const void *a, const void *b)
{
	const struct tap_cap_file_info *fa = (const struct tap_cap_file_info *)a;
	const struct tap_cap_file_info *fb = (const struct tap_cap_file_info *)b;

	if (fa->mtime_s != fb->mtime_s)
		return (fa->mtime_s < fb->mtime_s) ? -1 : 1;
	return strcmp(fa->name, fb->name);
}

void tap_ring_refresh(struct tap_ring *r)
{
	if (!r || !r->dir[0])
		return;
	r->file_count = 0;
	r->total_used_bytes = 0;

	DIR *d = opendir(r->dir);

	if (!d)
		return;
	int dfd = dirfd(d);
	struct dirent *de;

	while ((de = readdir(d)) != NULL) {
		if (!tap_filename_valid(de->d_name))
			continue;
		struct stat st;

		if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
			continue;
		if (!S_ISREG(st.st_mode))
			continue;
		uint64_t sz = (st.st_size > 0) ? (uint64_t)st.st_size : 0u;

		r->total_used_bytes += sz;
		if (r->file_count < TAP_MAX_CAP_FILES) {
			struct tap_cap_file_info *fi = &r->files[r->file_count++];

			memset(fi, 0, sizeof(*fi));
			snprintf(fi->name, sizeof(fi->name), "%.63s", de->d_name);
			fi->size_bytes = sz;
			fi->mtime_s = (st.st_mtime > 0) ? (uint64_t)st.st_mtime : 0u;
			fi->active = (r->active && strcmp(fi->name, r->active_file) == 0) ? 1 : 0;
		}
	}
	closedir(d);

	if (r->file_count > 1u)
		qsort(r->files, r->file_count, sizeof(r->files[0]), cmp_cap_files);
}

static void ring_evict_to_fit(struct tap_ring *r, uint64_t incoming_bytes)
{
	tap_ring_refresh(r);
	if (r->total_used_bytes + incoming_bytes <= r->cap_bytes)
		return;

	int dfd = open(r->dir, O_RDONLY | O_DIRECTORY);

	if (dfd < 0)
		return;
	for (size_t i = 0; i < r->file_count; i++) {
		if (r->total_used_bytes + incoming_bytes <= r->cap_bytes)
			break;
		if (r->files[i].active)
			continue;
		if (unlinkat(dfd, r->files[i].name, 0) == 0) {
			if (r->total_used_bytes >= r->files[i].size_bytes)
				r->total_used_bytes -= r->files[i].size_bytes;
			else
				r->total_used_bytes = 0u;
		}
	}
	close(dfd);
	tap_ring_refresh(r);
}

static int ring_open_segment(struct tap_ring *r)
{
	if (r->fd >= 0) {
		close(r->fd);
		r->fd = -1;
	}
	/* Clear active_file before eviction so the just-closed segment can be evicted. */
	r->active_file[0] = '\0';
	r->active_size = 0;
	if (mkdir_p(r->dir) != 0)
		return -1;

	ring_evict_to_fit(r, 48u);

	time_t now = time(NULL);
	struct tm tm_utc;

	if (!gmtime_r(&now, &tm_utc))
		memset(&tm_utc, 0, sizeof(tm_utc));

	int dfd = open(r->dir, O_RDONLY | O_DIRECTORY);

	if (dfd < 0)
		return -1;

	char fname[TAP_FILENAME_MAX];
	int fd = -1;

	for (unsigned attempt = 0; attempt < 1000u; attempt++) {
		r->seq++;
		snprintf(fname, sizeof(fname), "tap-%04d%02d%02d-%02d%02d%02d-%03u.pcapng",
			 tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
			 tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec,
			 (unsigned)(r->seq % 1000u));
		fd = openat(dfd, fname, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
		if (fd >= 0)
			break;
		if (errno != EEXIST)
			break;
	}
	if (fd < 0) {
		close(dfd);
		return -1;
	}
	if (tap_pcapng_write_header(fd) != 0) {
		close(fd);
		(void)unlinkat(dfd, fname, 0);
		close(dfd);
		tap_ring_refresh(r);
		return -1;
	}
	close(dfd);
	r->fd = fd;
	snprintf(r->active_file, sizeof(r->active_file), "%s", fname);
	r->active_size = 48u;
	r->bytes_written += 48u;
	tap_ring_refresh(r);
	return 0;
}

int tap_ring_start(struct tap_ring *r)
{
	if (!r || !r->dir[0])
		return -1;
	if (r->active && r->fd >= 0)
		return 0;
	r->active = 1;
	if (ring_open_segment(r) != 0) {
		r->active = 0;
		return -1;
	}
	return 0;
}

void tap_ring_stop(struct tap_ring *r)
{
	if (!r)
		return;
	if (r->fd >= 0) {
		close(r->fd);
		r->fd = -1;
	}
	r->active = 0;
	r->active_file[0] = '\0';
	r->active_size = 0;
	tap_ring_refresh(r);
}

int tap_ring_write_frame(struct tap_ring *r, const uint8_t *frame, size_t len, uint64_t ts_us)
{
	if (!r || !r->active || r->fd < 0 || !frame || len == 0u)
		return 0;

	uint64_t est_blk = 32u + ((len + 3u) & ~((size_t)3u));

	if (r->active_size + est_blk > r->segment_bytes) {
		if (ring_open_segment(r) != 0) {
			r->active = 0;
			r->active_file[0] = '\0';
			r->active_size = 0;
			r->dropped_frames++;
			return -1;
		}
	}
	if (r->total_used_bytes + est_blk > r->cap_bytes) {
		ring_evict_to_fit(r, est_blk);
		if (r->total_used_bytes + est_blk > r->cap_bytes) {
			/* Active segment itself fills the cap: rotate and evict old active */
			if (ring_open_segment(r) != 0) {
				r->active = 0;
				r->active_file[0] = '\0';
				r->active_size = 0;
				r->dropped_frames++;
				return -1;
			}
			ring_evict_to_fit(r, est_blk);
			if (r->total_used_bytes + est_blk > r->cap_bytes) {
				r->dropped_frames++;
				return -1;
			}
		}
	}

	ssize_t w = tap_pcapng_write_epb(r->fd, frame, len, ts_us);

	if (w < 0) {
		r->dropped_frames++;
		return -1;
	}
	r->active_size += (uint64_t)w;
	r->total_used_bytes += (uint64_t)w;
	r->bytes_written += (uint64_t)w;
	r->frames_written++;
	return 0;
}

int tap_ring_delete(struct tap_ring *r, const char *filename)
{
	if (!r || !r->dir[0] || !tap_filename_valid(filename))
		return -1;
	if (r->active && strcmp(r->active_file, filename) == 0)
		tap_ring_stop(r);

	int dfd = open(r->dir, O_RDONLY | O_DIRECTORY);

	if (dfd < 0)
		return -2;
	int rc = unlinkat(dfd, filename, 0);
	int err = errno;

	close(dfd);
	if (rc != 0)
		return (err == ENOENT) ? -2 : -1;
	tap_ring_refresh(r);
	return 0;
}

int tap_ring_open_ro(const struct tap_ring *r, const char *filename, uint64_t *size_out)
{
	if (!r || !r->dir[0] || !tap_filename_valid(filename))
		return -1;

	int dfd = open(r->dir, O_RDONLY | O_DIRECTORY);

	if (dfd < 0)
		return -2;
	int fd = openat(dfd, filename, O_RDONLY | O_NOFOLLOW);
	int err = errno;

	close(dfd);
	if (fd < 0)
		return (err == ENOENT) ? -2 : -1;
	struct stat st;

	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return -1;
	}
	if (size_out)
		*size_out = (st.st_size > 0) ? (uint64_t)st.st_size : 0u;
	return fd;
}

/* --------------------------------------------------------------------------
 * PCAPng & Classic PCAP Offline Replay Reader
 * -------------------------------------------------------------------------- */

static int read_exact(FILE *f, uint8_t *buf, size_t n)
{
	return (fread(buf, 1u, n, f) == n) ? 0 : -1;
}

int tap_pcapng_replay(const char *path, const char *iface_label,
		      struct tap_inventory *inv, struct tap_ring *opt_ring)
{
	if (!path || !inv)
		return -1;
	FILE *f = fopen(path, "rb");

	if (!f)
		return -1;

	uint8_t magic[4];

	if (read_exact(f, magic, 4u) != 0) {
		fclose(f);
		return -1;
	}
	rewind(f);

	int count = 0;
	uint8_t frame_buf[TAP_MAX_FRAME_LEN];
	uint32_t m_le = rd_le32(magic);

	if (m_le == 0x0a0d0d0au) {
		/* PCAPng stream */
		int big_endian = 0;

		while (1) {
			uint8_t bh[8];

			if (read_exact(f, bh, 8u) != 0)
				break;
			uint32_t btype = rd_u32_end(bh, big_endian);
			uint32_t blen = rd_u32_end(bh + 4u, big_endian);

			if (btype == 0x0a0d0d0au) {
				/* SHB: inspect byte-order magic */
				uint8_t shb_magic[4];

				if (read_exact(f, shb_magic, 4u) != 0)
					break;
				if (rd_le32(shb_magic) == 0x1a2b3c4du) {
					big_endian = 0;
				} else if (rd_le32(shb_magic) == 0x4d3c2b1au) {
					big_endian = 1;
				} else {
					fclose(f);
					return -1;
				}
				blen = rd_u32_end(bh + 4u, big_endian);
				if (blen < 28u || blen > 1048576u)
					break;
				if (fseek(f, (long)(blen - 12u), SEEK_CUR) != 0)
					break;
				continue;
			}
			if (blen < 12u || blen > 1048576u)
				break;
			size_t body_len = (size_t)blen - 12u;

			if (btype == 0x00000006u && body_len >= 20u) {
				/* Enhanced Packet Block */
				uint8_t epb[20];

				if (read_exact(f, epb, 20u) != 0)
					break;
				uint32_t ts_hi = rd_u32_end(epb + 4u, big_endian);
				uint32_t ts_lo = rd_u32_end(epb + 8u, big_endian);
				uint32_t cap_len = rd_u32_end(epb + 12u, big_endian);
				uint64_t ts_us = ((uint64_t)ts_hi << 32) | (uint64_t)ts_lo;
				size_t rem_body = body_len - 20u;

				if (cap_len > rem_body) {
					if (fseek(f, (long)(rem_body + 4u), SEEK_CUR) != 0)
						break;
					continue;
				}
				size_t to_read = cap_len < sizeof(frame_buf) ? cap_len : sizeof(frame_buf);

				if (to_read > 0u && read_exact(f, frame_buf, to_read) != 0)
					break;
				size_t skip = (rem_body - to_read) + 4u;

				if (skip > 0u && fseek(f, (long)skip, SEEK_CUR) != 0)
					break;
				uint64_t now_ms = ts_us ? (ts_us / 1000u) : tap_now_ms();

				tap_parse_frame(inv, iface_label ? iface_label : "replay",
						frame_buf, to_read, now_ms);
				if (opt_ring && opt_ring->active)
					tap_ring_write_frame(opt_ring, frame_buf, to_read,
							     ts_us ? ts_us : tap_now_us());
				count++;
			} else if (btype == 0x00000003u && body_len >= 4u) {
				/* Simple Packet Block */
				uint8_t spb[4];

				if (read_exact(f, spb, 4u) != 0)
					break;
				size_t rem_body = body_len - 4u;
				size_t to_read = rem_body < sizeof(frame_buf) ? rem_body : sizeof(frame_buf);

				if (to_read > 0u && read_exact(f, frame_buf, to_read) != 0)
					break;
				size_t skip = (rem_body - to_read) + 4u;

				if (skip > 0u && fseek(f, (long)skip, SEEK_CUR) != 0)
					break;
				tap_parse_frame(inv, iface_label ? iface_label : "replay",
						frame_buf, to_read, tap_now_ms());
				count++;
			} else {
				if (fseek(f, (long)(body_len + 4u), SEEK_CUR) != 0)
					break;
			}
		}
	} else if (m_le == 0xa1b2c3d4u || m_le == 0xd4c3b2a1u ||
		   m_le == 0xa1b23c4du || m_le == 0x4d3cb2a1u) {
		/* Classic libpcap fallback */
		int big_endian = (m_le == 0xd4c3b2a1u || m_le == 0x4d3cb2a1u);
		int nano = (m_le == 0xa1b23c4du || m_le == 0x4d3cb2a1u);
		uint8_t ghdr[24];

		if (read_exact(f, ghdr, 24u) != 0) {
			fclose(f);
			return -1;
		}
		while (1) {
			uint8_t ph[16];

			if (read_exact(f, ph, 16u) != 0)
				break;
			uint32_t ts_s = rd_u32_end(ph + 0u, big_endian);
			uint32_t ts_sub = rd_u32_end(ph + 4u, big_endian);
			uint32_t incl = rd_u32_end(ph + 8u, big_endian);

			if (incl > 262144u)
				break;
			size_t to_read = incl < sizeof(frame_buf) ? incl : sizeof(frame_buf);

			if (to_read > 0u && read_exact(f, frame_buf, to_read) != 0)
				break;
			if (incl > to_read && fseek(f, (long)(incl - to_read), SEEK_CUR) != 0)
				break;
			uint64_t ts_us = (uint64_t)ts_s * 1000000u + (nano ? (ts_sub / 1000u) : ts_sub);

			tap_parse_frame(inv, iface_label ? iface_label : "replay",
					frame_buf, to_read, ts_us / 1000u);
			if (opt_ring && opt_ring->active)
				tap_ring_write_frame(opt_ring, frame_buf, to_read, ts_us);
			count++;
		}
	} else {
		fclose(f);
		return -1;
	}

	fclose(f);
	return count;
}

/* --------------------------------------------------------------------------
 * AF_PACKET Strictly-Passive Socket Management
 * -------------------------------------------------------------------------- */

static void close_iface_sockets(struct tap_capture *cap)
{
	for (size_t i = 0; i < cap->iface_count; i++) {
		if (cap->ifaces[i].fd >= 0) {
			close(cap->ifaces[i].fd);
			cap->ifaces[i].fd = -1;
		}
	}
}

static void open_iface_socket(struct tap_iface_stat *st, int demo_or_replay)
{
	if (demo_or_replay) {
		st->state = TAP_IF_VIRTUAL;
		st->fd = -1;
		return;
	}
	st->in_bridge = iface_is_in_bridge(st->name);

	unsigned int idx = if_nametoindex(st->name);

	if (idx == 0u) {
		st->state = TAP_IF_MISSING;
		st->ifindex = 0;
		return;
	}
	st->ifindex = (int)idx;

	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
			htons(ETH_P_ALL));

	if (fd < 0) {
		st->state = (errno == EPERM || errno == EACCES) ? TAP_IF_NO_PERM : TAP_IF_DOWN;
		return;
	}

	struct sockaddr_ll sll;

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	sll.sll_ifindex = (int)idx;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) != 0) {
		close(fd);
		st->state = TAP_IF_DOWN;
		return;
	}

	/* Promiscuous membership is scoped to this fd and auto-reverted by kernel on close. */
	struct packet_mreq mreq;

	memset(&mreq, 0, sizeof(mreq));
	mreq.mr_ifindex = (int)idx;
	mreq.mr_type = PACKET_MR_PROMISC;
	(void)setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

	st->fd = fd;
	st->state = TAP_IF_UP;
}

int tap_capture_set_ifaces(struct tap_capture *cap, const char *ifaces_csv)
{
	if (!cap || !ifaces_csv || !ifaces_csv[0])
		return -1;

	char parsed[TAP_MAX_IFACES][TAP_IFNAME_MAX];
	size_t count = 0;
	const char *p = ifaces_csv;

	while (*p && count < TAP_MAX_IFACES) {
		while (*p == ',' || *p == ' ' || *p == '\t')
			p++;
		if (!*p)
			break;
		const char *end = p;

		while (*end && *end != ',' && *end != ' ' && *end != '\t')
			end++;
		size_t n = (size_t)(end - p);

		if (n == 0u || n >= TAP_IFNAME_MAX)
			return -1;
		memcpy(parsed[count], p, n);
		parsed[count][n] = '\0';
		if (!tap_ifname_valid(parsed[count]))
			return -1;
		count++;
		p = end;
	}
	if (count == 0u)
		return -1;

	close_iface_sockets(cap);
	memset(cap->ifaces, 0, sizeof(cap->ifaces));
	cap->iface_count = count;
	for (size_t i = 0; i < count; i++) {
		memcpy(cap->ifaces[i].name, parsed[i], TAP_IFNAME_MAX);
		cap->ifaces[i].name[TAP_IFNAME_MAX - 1u] = '\0';
		cap->ifaces[i].fd = -1;
		open_iface_socket(&cap->ifaces[i], cap->demo_mode || cap->replay_mode);
	}
	return 0;
}

int tap_capture_init(struct tap_capture *cap, const char *ifaces_csv,
		     const char *captures_dir, uint64_t cap_bytes,
		     uint64_t segment_bytes, int demo_mode,
		     const char *replay_path)
{
	if (!cap)
		return -1;
	memset(cap, 0, sizeof(*cap));
	for (size_t i = 0; i < TAP_MAX_IFACES; i++)
		cap->ifaces[i].fd = -1;

	cap->bridge_supported = tap_detect_bridge_support();
	cap->demo_mode = demo_mode ? 1 : 0;
	cap->replay_mode = (replay_path && replay_path[0]) ? 1 : 0;
	if (cap->replay_mode)
		snprintf(cap->replay_path, sizeof(cap->replay_path), "%s", replay_path);

	cap->ring.fd = -1;
	snprintf(cap->ring.dir, sizeof(cap->ring.dir), "%s",
		 (captures_dir && captures_dir[0]) ? captures_dir : TAP_DEFAULT_CAP_DIR);
	cap->ring.cap_bytes = cap_bytes ? cap_bytes : (uint64_t)TAP_DEFAULT_CAP_MB * 1024u * 1024u;
	cap->ring.segment_bytes = segment_bytes ? segment_bytes : (uint64_t)TAP_DEFAULT_SEG_MB * 1024u * 1024u;
	if (cap->ring.segment_bytes > cap->ring.cap_bytes)
		cap->ring.segment_bytes = cap->ring.cap_bytes;
	tap_ring_refresh(&cap->ring);

	const char *iflist = (ifaces_csv && ifaces_csv[0]) ? ifaces_csv : TAP_DEFAULT_IFACES;

	if (tap_capture_set_ifaces(cap, iflist) != 0)
		return -1;

	cap->last_rate_ms = tap_now_ms();
	cap->last_reopen_ms = cap->last_rate_ms;
	return 0;
}

void tap_capture_destroy(struct tap_capture *cap)
{
	if (!cap)
		return;
	close_iface_sockets(cap);
	tap_ring_stop(&cap->ring);
}

/* --------------------------------------------------------------------------
 * Deterministic RFC-Safe --demo Frame Generator (Zero Private Data)
 * Uses RFC 5737 TEST-NET (192.0.2.x / 198.51.100.x) & 02:aa:bb:... MACs
 * -------------------------------------------------------------------------- */

static void demo_feed(struct tap_capture *cap, struct tap_inventory *inv,
		      size_t if_idx, const uint8_t *frame, size_t len,
		      uint64_t now_ms, uint64_t now_us)
{
	size_t idx = (cap->iface_count > 0u) ? (if_idx % cap->iface_count) : 0u;
	const char *ifn = (cap->iface_count > 0u) ? cap->ifaces[idx].name : "eth2";

	if (cap->iface_count > 0u) {
		cap->ifaces[idx].rx_packets++;
		cap->ifaces[idx].rx_bytes += len;
	}
	tap_parse_frame(inv, ifn, frame, len, now_ms);
	if (cap->ring.active)
		tap_ring_write_frame(&cap->ring, frame, len, now_us);
}

static size_t build_eth_hdr(uint8_t *buf, const uint8_t dst[6], const uint8_t src[6],
			    uint16_t vlan_id, uint16_t etype)
{
	memcpy(buf, dst, 6u);
	memcpy(buf + 6u, src, 6u);
	size_t off = 12u;

	if (vlan_id > 0u) {
		buf[off++] = 0x81u;
		buf[off++] = 0x00u;
		buf[off++] = (uint8_t)((vlan_id >> 8) & 0x0fu);
		buf[off++] = (uint8_t)(vlan_id & 0xffu);
	}
	buf[off++] = (uint8_t)(etype >> 8);
	buf[off++] = (uint8_t)(etype & 0xffu);
	return off;
}

static size_t build_demo_lldp(uint8_t *buf)
{
	static const uint8_t dst[6] = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e};
	static const uint8_t src[6] = {0x02, 0xaa, 0xbb, 0x00, 0x01, 0x01};
	size_t o = build_eth_hdr(buf, dst, src, 0u, 0x88ccu);

	/* Chassis ID (MAC) */
	buf[o++] = (1u << 1); buf[o++] = 7u; buf[o++] = 4u;
	memcpy(buf + o, src, 6u); o += 6u;
	/* Port ID ("Gi1/0/24") */
	const char *pid = "Gi1/0/24";
	size_t plen = strlen(pid);

	buf[o++] = (2u << 1); buf[o++] = (uint8_t)(plen + 1u); buf[o++] = 5u;
	memcpy(buf + o, pid, plen); o += plen;
	/* TTL 120 */
	buf[o++] = (3u << 1); buf[o++] = 2u; buf[o++] = 0u; buf[o++] = 120u;
	/* System Name */
	const char *sname = "lab-core-sw01.example";
	size_t slen = strlen(sname);

	buf[o++] = (5u << 1); buf[o++] = (uint8_t)slen;
	memcpy(buf + o, sname, slen); o += slen;
	/* Mgmt IP 192.0.2.1 */
	buf[o++] = (8u << 1); buf[o++] = 12u;
	buf[o++] = 5u; buf[o++] = 1u;
	buf[o++] = 192u; buf[o++] = 0u; buf[o++] = 2u; buf[o++] = 1u;
	buf[o++] = 2u; buf[o++] = 0u; buf[o++] = 0u; buf[o++] = 0u; buf[o++] = 1u; buf[o++] = 0u;
	/* End */
	buf[o++] = 0u; buf[o++] = 0u;
	return o;
}

static size_t build_demo_cdp(uint8_t *buf)
{
	static const uint8_t dst[6] = {0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc};
	static const uint8_t src[6] = {0x02, 0xaa, 0xbb, 0x00, 0x01, 0x02};
	size_t o = 14u;
	size_t snap_start = o;

	/* LLC + SNAP */
	buf[o++] = 0xaau; buf[o++] = 0xaau; buf[o++] = 0x03u;
	buf[o++] = 0x00u; buf[o++] = 0x00u; buf[o++] = 0x0cu;
	buf[o++] = 0x20u; buf[o++] = 0x00u;
	/* CDP header */
	buf[o++] = 2u; buf[o++] = 180u; buf[o++] = 0u; buf[o++] = 0u;
	/* Device ID */
	const char *did = "lab-dist-sw02.example";
	uint16_t dl = (uint16_t)(4u + strlen(did));

	buf[o++] = 0u; buf[o++] = 1u; buf[o++] = (uint8_t)(dl >> 8); buf[o++] = (uint8_t)dl;
	memcpy(buf + o, did, strlen(did)); o += strlen(did);
	/* Port ID */
	const char *pid = "TenGigabitEthernet1/1/1";
	uint16_t pl = (uint16_t)(4u + strlen(pid));

	buf[o++] = 0u; buf[o++] = 3u; buf[o++] = (uint8_t)(pl >> 8); buf[o++] = (uint8_t)pl;
	memcpy(buf + o, pid, strlen(pid)); o += strlen(pid);
	/* Platform */
	const char *plat = "LabSwitch 9300-24UX";
	uint16_t ptl = (uint16_t)(4u + strlen(plat));

	buf[o++] = 0u; buf[o++] = 6u; buf[o++] = (uint8_t)(ptl >> 8); buf[o++] = (uint8_t)ptl;
	memcpy(buf + o, plat, strlen(plat)); o += strlen(plat);
	/* Native VLAN 100 */
	buf[o++] = 0u; buf[o++] = 0x0au; buf[o++] = 0u; buf[o++] = 6u;
	buf[o++] = 0u; buf[o++] = 100u;

	uint16_t l2_len = (uint16_t)(o - snap_start);

	memcpy(buf, dst, 6u);
	memcpy(buf + 6u, src, 6u);
	buf[12] = (uint8_t)(l2_len >> 8);
	buf[13] = (uint8_t)(l2_len & 0xffu);
	return o;
}

static size_t build_demo_arp(uint8_t *buf, uint16_t vlan, const uint8_t sha[6],
			     uint32_t spa, uint32_t tpa, uint16_t oper)
{
	static const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	size_t o = build_eth_hdr(buf, bcast, sha, vlan, 0x0806u);

	buf[o++] = 0u; buf[o++] = 1u;     /* htype Ethernet */
	buf[o++] = 0x08u; buf[o++] = 0u;  /* ptype IPv4 */
	buf[o++] = 6u; buf[o++] = 4u;
	buf[o++] = (uint8_t)(oper >> 8); buf[o++] = (uint8_t)oper;
	memcpy(buf + o, sha, 6u); o += 6u;
	buf[o++] = (uint8_t)(spa >> 24); buf[o++] = (uint8_t)(spa >> 16);
	buf[o++] = (uint8_t)(spa >> 8);  buf[o++] = (uint8_t)spa;
	memset(buf + o, 0, 6u); o += 6u;
	buf[o++] = (uint8_t)(tpa >> 24); buf[o++] = (uint8_t)(tpa >> 16);
	buf[o++] = (uint8_t)(tpa >> 8);  buf[o++] = (uint8_t)tpa;
	return o;
}

static size_t wrap_ipv4_udp(uint8_t *buf, uint16_t vlan, const uint8_t src_mac[6],
			    const uint8_t dst_mac[6], uint32_t sip, uint32_t dip,
			    uint16_t sport, uint16_t dport,
			    const uint8_t *pay, size_t pay_len)
{
	size_t o = build_eth_hdr(buf, dst_mac, src_mac, vlan, 0x0800u);
	uint16_t ip_tot = (uint16_t)(20u + 8u + pay_len);
	uint16_t udp_tot = (uint16_t)(8u + pay_len);

	memset(buf + o, 0, 20u);
	buf[o + 0] = 0x45u;
	buf[o + 2] = (uint8_t)(ip_tot >> 8); buf[o + 3] = (uint8_t)ip_tot;
	buf[o + 8] = 64u;
	buf[o + 9] = 17u; /* UDP */
	buf[o + 12] = (uint8_t)(sip >> 24); buf[o + 13] = (uint8_t)(sip >> 16);
	buf[o + 14] = (uint8_t)(sip >> 8);  buf[o + 15] = (uint8_t)sip;
	buf[o + 16] = (uint8_t)(dip >> 24); buf[o + 17] = (uint8_t)(dip >> 16);
	buf[o + 18] = (uint8_t)(dip >> 8);  buf[o + 19] = (uint8_t)dip;
	o += 20u;

	buf[o + 0] = (uint8_t)(sport >> 8); buf[o + 1] = (uint8_t)sport;
	buf[o + 2] = (uint8_t)(dport >> 8); buf[o + 3] = (uint8_t)dport;
	buf[o + 4] = (uint8_t)(udp_tot >> 8); buf[o + 5] = (uint8_t)udp_tot;
	buf[o + 6] = 0u; buf[o + 7] = 0u;
	o += 8u;

	memcpy(buf + o, pay, pay_len);
	return o + pay_len;
}

static size_t build_demo_dhcp_ack(uint8_t *buf)
{
	static const uint8_t srv_mac[6] = {0x02, 0xaa, 0xbb, 0x00, 0x01, 0x01};
	static const uint8_t cli_mac[6] = {0x02, 0xaa, 0xbb, 0x00, 0x02, 0x10};
	uint8_t dhcp[320];
	size_t o = 0;

	memset(dhcp, 0, sizeof(dhcp));
	dhcp[0] = 2u; /* BOOTREPLY */
	dhcp[1] = 1u; /* Ethernet */
	dhcp[2] = 6u;
	/* yiaddr = 192.0.2.42 */
	dhcp[16] = 192u; dhcp[17] = 0u; dhcp[18] = 2u; dhcp[19] = 42u;
	/* siaddr = 192.0.2.1 */
	dhcp[20] = 192u; dhcp[21] = 0u; dhcp[22] = 2u; dhcp[23] = 1u;
	memcpy(dhcp + 28, cli_mac, 6u);
	dhcp[236] = 0x63u; dhcp[237] = 0x82u; dhcp[238] = 0x53u; dhcp[239] = 0x63u;
	o = 240u;
	/* Opt 53 = ACK (5) */
	dhcp[o++] = 53u; dhcp[o++] = 1u; dhcp[o++] = 5u;
	/* Opt 54 = Server ID 192.0.2.1 */
	dhcp[o++] = 54u; dhcp[o++] = 4u;
	dhcp[o++] = 192u; dhcp[o++] = 0u; dhcp[o++] = 2u; dhcp[o++] = 1u;
	/* Opt 1 = Subnet 255.255.255.0 */
	dhcp[o++] = 1u; dhcp[o++] = 4u;
	dhcp[o++] = 255u; dhcp[o++] = 255u; dhcp[o++] = 255u; dhcp[o++] = 0u;
	/* Opt 12 = Hostname */
	const char *hn = "workstation-01";

	dhcp[o++] = 12u; dhcp[o++] = (uint8_t)strlen(hn);
	memcpy(dhcp + o, hn, strlen(hn)); o += strlen(hn);
	/* Opt 60 = Vendor class */
	const char *vc = "dhcpcd-10.0";

	dhcp[o++] = 60u; dhcp[o++] = (uint8_t)strlen(vc);
	memcpy(dhcp + o, vc, strlen(vc)); o += strlen(vc);
	dhcp[o++] = 255u;

	return wrap_ipv4_udp(buf, 10u, srv_mac, cli_mac,
			     0xc0000201u, 0xc000022au, 67u, 68u, dhcp, o);
}

static size_t build_demo_dns(uint8_t *buf, int is_mdns)
{
	static const uint8_t src_mac[6] = {0x02, 0xaa, 0xbb, 0x00, 0x02, 0x10};
	static const uint8_t dst_mac[6] = {0x02, 0xaa, 0xbb, 0x00, 0x01, 0x01};
	uint8_t dns[96];
	size_t o = 0;

	memset(dns, 0, sizeof(dns));
	dns[0] = 0x12u; dns[1] = 0x34u;
	dns[2] = 0x01u; /* standard query */
	dns[5] = 1u;    /* qdcount = 1 */
	o = 12u;
	if (is_mdns) {
		/* _http._tcp.local */
		static const uint8_t q[] = {
			5, '_', 'h', 't', 't', 'p',
			4, '_', 't', 'c', 'p',
			5, 'l', 'o', 'c', 'a', 'l', 0,
			0, 12, /* PTR */
			0, 1   /* IN */
		};
		memcpy(dns + o, q, sizeof(q));
		o += sizeof(q);
		return wrap_ipv4_udp(buf, 10u, src_mac, dst_mac,
				     0xc000022au, 0xe00000fbu, 5353u, 5353u, dns, o);
	} else {
		/* api.example.com */
		static const uint8_t q[] = {
			3, 'a', 'p', 'i',
			7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
			3, 'c', 'o', 'm', 0,
			0, 1, /* A */
			0, 1  /* IN */
		};
		memcpy(dns + o, q, sizeof(q));
		o += sizeof(q);
		return wrap_ipv4_udp(buf, 10u, src_mac, dst_mac,
				     0xc000022au, 0xc0000201u, 51432u, 53u, dns, o);
	}
}

static size_t build_demo_tls_client_hello(uint8_t *buf, const char *sni, int tls13)
{
	static const uint8_t src_mac[6] = {0x02, 0xaa, 0xbb, 0x00, 0x02, 0x10};
	static const uint8_t dst_mac[6] = {0x02, 0xaa, 0xbb, 0x00, 0x01, 0x01};
	uint8_t tls[256];
	size_t ch = 9u;

	memset(tls, 0, sizeof(tls));
	/* ClientHello legacy version 0x0303 */
	tls[ch++] = 0x03u; tls[ch++] = 0x03u;
	/* 32-byte deterministic random */
	for (size_t i = 0; i < 32u; i++)
		tls[ch++] = (uint8_t)(i + 1u);
	tls[ch++] = 0u; /* session id len */

	/* Cipher suites (with one GREASE 0x1a1a to exercise GREASE filtering) */
	if (tls13) {
		static const uint16_t cs[] = {0x1a1au, 0x1301u, 0x1302u, 0x1303u, 0xc02bu, 0xc02fu};
		uint16_t clen = (uint16_t)(sizeof(cs));

		tls[ch++] = (uint8_t)(clen >> 8); tls[ch++] = (uint8_t)clen;
		for (size_t i = 0; i < sizeof(cs) / sizeof(cs[0]); i++) {
			tls[ch++] = (uint8_t)(cs[i] >> 8);
			tls[ch++] = (uint8_t)cs[i];
		}
	} else {
		static const uint16_t cs[] = {0xc02fu, 0xc030u, 0x009cu};
		uint16_t clen = (uint16_t)(sizeof(cs));

		tls[ch++] = (uint8_t)(clen >> 8); tls[ch++] = (uint8_t)clen;
		for (size_t i = 0; i < sizeof(cs) / sizeof(cs[0]); i++) {
			tls[ch++] = (uint8_t)(cs[i] >> 8);
			tls[ch++] = (uint8_t)cs[i];
		}
	}
	tls[ch++] = 1u; tls[ch++] = 0u; /* compression: null */

	size_t ext_len_pos = ch;

	ch += 2u;
	/* Ext 0x0000 SNI */
	size_t snilen = strlen(sni);
	uint16_t sni_ext_len = (uint16_t)(snilen + 5u);

	tls[ch++] = 0x00u; tls[ch++] = 0x00u;
	tls[ch++] = (uint8_t)(sni_ext_len >> 8); tls[ch++] = (uint8_t)sni_ext_len;
	tls[ch++] = (uint8_t)((snilen + 3u) >> 8); tls[ch++] = (uint8_t)(snilen + 3u);
	tls[ch++] = 0x00u;
	tls[ch++] = (uint8_t)(snilen >> 8); tls[ch++] = (uint8_t)snilen;
	memcpy(tls + ch, sni, snilen); ch += snilen;

	/* Ext 0x0010 ALPN */
	const char *alpn = tls13 ? "h2" : "http/1.1";
	size_t alen = strlen(alpn);
	uint16_t alpn_ext_len = (uint16_t)(alen + 3u);

	tls[ch++] = 0x00u; tls[ch++] = 0x10u;
	tls[ch++] = (uint8_t)(alpn_ext_len >> 8); tls[ch++] = (uint8_t)alpn_ext_len;
	tls[ch++] = (uint8_t)((alen + 1u) >> 8); tls[ch++] = (uint8_t)(alen + 1u);
	tls[ch++] = (uint8_t)alen;
	memcpy(tls + ch, alpn, alen); ch += alen;

	/* Ext 0x000d signature_algorithms */
	tls[ch++] = 0x00u; tls[ch++] = 0x0du;
	tls[ch++] = 0x00u; tls[ch++] = 0x06u;
	tls[ch++] = 0x00u; tls[ch++] = 0x04u;
	tls[ch++] = 0x04u; tls[ch++] = 0x03u;
	tls[ch++] = 0x08u; tls[ch++] = 0x04u;

	if (tls13) {
		/* Ext 0x002b supported_versions (GREASE 0x2a2a, TLS 1.3 0x0304, TLS 1.2 0x0303) */
		tls[ch++] = 0x00u; tls[ch++] = 0x2bu;
		tls[ch++] = 0x00u; tls[ch++] = 0x07u;
		tls[ch++] = 0x06u;
		tls[ch++] = 0x2au; tls[ch++] = 0x2au;
		tls[ch++] = 0x03u; tls[ch++] = 0x04u;
		tls[ch++] = 0x03u; tls[ch++] = 0x03u;
	}

	uint16_t ext_tot = (uint16_t)(ch - ext_len_pos - 2u);

	tls[ext_len_pos] = (uint8_t)(ext_tot >> 8);
	tls[ext_len_pos + 1u] = (uint8_t)ext_tot;

	uint32_t hs_len = (uint32_t)(ch - 9u);
	uint16_t rec_len = (uint16_t)(ch - 5u);

	tls[0] = 0x16u; tls[1] = 0x03u; tls[2] = 0x01u;
	tls[3] = (uint8_t)(rec_len >> 8); tls[4] = (uint8_t)rec_len;
	tls[5] = 0x01u;
	tls[6] = (uint8_t)(hs_len >> 16);
	tls[7] = (uint8_t)(hs_len >> 8);
	tls[8] = (uint8_t)hs_len;

	/* Wrap in Ethernet + VLAN 20 + IPv4 + TCP */
	size_t o = build_eth_hdr(buf, dst_mac, src_mac, 20u, 0x0800u);
	uint16_t ip_tot = (uint16_t)(20u + 20u + ch);

	memset(buf + o, 0, 20u);
	buf[o + 0] = 0x45u;
	buf[o + 2] = (uint8_t)(ip_tot >> 8); buf[o + 3] = (uint8_t)ip_tot;
	buf[o + 8] = 64u;
	buf[o + 9] = 6u; /* TCP */
	/* 192.0.2.42 -> 198.51.100.10 */
	buf[o + 12] = 192u; buf[o + 13] = 0u; buf[o + 14] = 2u; buf[o + 15] = 42u;
	buf[o + 16] = 198u; buf[o + 17] = 51u; buf[o + 18] = 100u; buf[o + 19] = 10u;
	o += 20u;

	memset(buf + o, 0, 20u);
	uint16_t sport = tls13 ? 52100u : 52101u;

	buf[o + 0] = (uint8_t)(sport >> 8); buf[o + 1] = (uint8_t)sport;
	buf[o + 2] = 0x01u; buf[o + 3] = 0xbbu; /* 443 */
	buf[o + 12] = 0x50u; /* data offset = 20 bytes */
	buf[o + 13] = 0x18u; /* PSH+ACK */
	o += 20u;

	memcpy(buf + o, tls, ch);
	return o + ch;
}

void tap_demo_emit_batch(struct tap_capture *cap, struct tap_inventory *inv,
			 uint32_t tick, uint64_t now_ms, uint64_t now_us)
{
	uint8_t frame[512];
	size_t n;

	/* 1. LLDP + CDP switches */
	n = build_demo_lldp(frame);
	demo_feed(cap, inv, 0u, frame, n, now_ms, now_us);

	n = build_demo_cdp(frame);
	demo_feed(cap, inv, 1u, frame, n, now_ms, now_us + 100u);

	/* 2. ARP hosts + gratuitous ARP + simulated ARP spoof on tick == 1 */
	static const uint8_t m_gw[6] = {0x02, 0xaa, 0xbb, 0x00, 0x01, 0x01};
	static const uint8_t m_ws[6] = {0x02, 0xaa, 0xbb, 0x00, 0x02, 0x10};
	static const uint8_t m_spoof[6] = {0x02, 0xaa, 0xbb, 0x00, 0x99, 0xfe};

	n = build_demo_arp(frame, 10u, m_gw, 0xc0000201u, 0xc0000201u, 2u); /* gratuitous */
	demo_feed(cap, inv, 0u, frame, n, now_ms, now_us + 200u);

	n = build_demo_arp(frame, 10u, m_ws, 0xc000022au, 0xc0000201u, 1u);
	demo_feed(cap, inv, 0u, frame, n, now_ms, now_us + 300u);

	if (tick == 0u) {
		/* Seed 192.0.2.50 with normal MAC then trigger spoof anomaly */
		static const uint8_t m_srv[6] = {0x02, 0xaa, 0xbb, 0x00, 0x02, 0x50};

		n = build_demo_arp(frame, 20u, m_srv, 0xc0000232u, 0xc0000201u, 2u);
		demo_feed(cap, inv, 1u, frame, n, now_ms, now_us + 350u);
		n = build_demo_arp(frame, 20u, m_spoof, 0xc0000232u, 0xc0000201u, 2u);
		demo_feed(cap, inv, 1u, frame, n, now_ms, now_us + 360u);
	}

	/* 3. DHCP ACK */
	n = build_demo_dhcp_ack(frame);
	demo_feed(cap, inv, 0u, frame, n, now_ms, now_us + 400u);

	/* 4. DNS + mDNS */
	n = build_demo_dns(frame, 0);
	demo_feed(cap, inv, 0u, frame, n, now_ms, now_us + 500u);
	n = build_demo_dns(frame, 1);
	demo_feed(cap, inv, 1u, frame, n, now_ms, now_us + 600u);

	/* 5. TLS 1.3 + TLS 1.2 ClientHellos -> JA4 */
	n = build_demo_tls_client_hello(frame, "api.example.com", 1);
	demo_feed(cap, inv, 0u, frame, n, now_ms, now_us + 700u);
	n = build_demo_tls_client_hello(frame, "legacy.example.org", 0);
	demo_feed(cap, inv, 1u, frame, n, now_ms, now_us + 800u);
}

/* --------------------------------------------------------------------------
 * Main Capture Loop Step
 * -------------------------------------------------------------------------- */

void tap_capture_step(struct tap_capture *cap, struct tap_inventory *inv, int timeout_ms)
{
	if (!cap || !inv)
		return;

	uint64_t now_ms = tap_now_ms();

	if (cap->demo_mode) {
		if (cap->last_demo_ms == 0u || now_ms - cap->last_demo_ms >= 1000u) {
			tap_demo_emit_batch(cap, inv, cap->demo_tick++, now_ms, tap_now_us());
			cap->last_demo_ms = now_ms;
		}
		if (timeout_ms > 0) {
			struct timespec ts = {0, (long)timeout_ms * 1000000L};

			nanosleep(&ts, NULL);
		}
	} else if (cap->replay_mode) {
		if (timeout_ms > 0) {
			struct timespec ts = {0, (long)timeout_ms * 1000000L};

			nanosleep(&ts, NULL);
		}
	} else {
		/* Periodically retry missing/down sockets every 3 s */
		if (now_ms - cap->last_reopen_ms >= 3000u) {
			cap->last_reopen_ms = now_ms;
			for (size_t i = 0; i < cap->iface_count; i++) {
				if (cap->ifaces[i].fd < 0 && cap->ifaces[i].state != TAP_IF_NO_PERM)
					open_iface_socket(&cap->ifaces[i], 0);
			}
		}

		struct pollfd pfds[TAP_MAX_IFACES];
		size_t map[TAP_MAX_IFACES];
		nfds_t nfds = 0;

		for (size_t i = 0; i < cap->iface_count; i++) {
			if (cap->ifaces[i].fd >= 0) {
				pfds[nfds].fd = cap->ifaces[i].fd;
				pfds[nfds].events = POLLIN;
				pfds[nfds].revents = 0;
				map[nfds] = i;
				nfds++;
			}
		}

		if (nfds == 0u) {
			if (timeout_ms > 0) {
				struct timespec ts = {0, (long)timeout_ms * 1000000L};

				nanosleep(&ts, NULL);
			}
		} else {
			int pr = poll(pfds, nfds, timeout_ms);

			if (pr > 0) {
				uint8_t pkt[TAP_MAX_FRAME_LEN];
				uint64_t ts_ms = tap_now_ms();
				uint64_t ts_us = tap_now_us();

				for (nfds_t k = 0; k < nfds; k++) {
					if (!(pfds[k].revents & (POLLIN | POLLERR | POLLHUP)))
						continue;
					struct tap_iface_stat *st = &cap->ifaces[map[k]];

					/* Drain up to 64 packets per iface per poll step */
					for (int burst = 0; burst < 64; burst++) {
						ssize_t n = recv(st->fd, pkt, sizeof(pkt), MSG_TRUNC | MSG_DONTWAIT);

						if (n < 0) {
							if (errno == EAGAIN || errno == EWOULDBLOCK)
								break;
							if (errno == ENETDOWN || errno == ENXIO || errno == ENODEV) {
								close(st->fd);
								st->fd = -1;
								st->state = (errno == ENODEV) ? TAP_IF_MISSING : TAP_IF_DOWN;
							}
							break;
						}
						if (n == 0)
							break;
						size_t flen = ((size_t)n > sizeof(pkt)) ? sizeof(pkt) : (size_t)n;

						st->rx_packets++;
						st->rx_bytes += flen;
						tap_parse_frame(inv, st->name, pkt, flen, ts_ms);
						if (cap->ring.active)
							tap_ring_write_frame(&cap->ring, pkt, flen, ts_us);
					}
				}
			}
		}
	}

	/* Update rolling 1 s rates */
	now_ms = tap_now_ms();
	uint64_t dt = now_ms - cap->last_rate_ms;

	if (dt >= 1000u) {
		for (size_t i = 0; i < cap->iface_count; i++) {
			struct tap_iface_stat *st = &cap->ifaces[i];
			uint64_t dp = st->rx_packets - st->prev_packets;
			uint64_t db = st->rx_bytes - st->prev_bytes;

			st->pps = (dp * 1000u) / dt;
			st->bps = (db * 1000u) / dt;
			st->prev_packets = st->rx_packets;
			st->prev_bytes = st->rx_bytes;
		}
		cap->last_rate_ms = now_ms;
	}
}
