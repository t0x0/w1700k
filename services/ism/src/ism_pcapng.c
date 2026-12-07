// SPDX-License-Identifier: MIT
/*
 * Dual-LinkType PCAPng Block Builder & Bounded /work/captures/ism/ Ring Recorder.
 */
#define _POSIX_C_SOURCE 200809L
#include "ism_pcapng.h"
#include "ism_ble.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void wr_le64(uint8_t *p, uint64_t v)
{
	wr_le32(p, (uint32_t)(v & 0xffffffffull));
	wr_le32(p + 4, (uint32_t)(v >> 32));
}

static int8_t clamp_dbm_i8(float v)
{
	if (!isfinite(v))
		return -127;
	long x = lroundf(v);

	if (x < -127)
		return -127;
	if (x > 127)
		return 127;
	return (int8_t)x;
}

static size_t pcapng_opt(uint8_t *out, uint16_t code, const void *val, size_t len)
{
	wr_le16(out, code);
	wr_le16(out + 2u, (uint16_t)len);
	if (len > 0 && val)
		memcpy(out + 4u, val, len);
	size_t at = 4u + len;

	while (at & 3u)
		out[at++] = 0u;
	return at;
}

static size_t pcapng_finish_block(uint8_t *blk, uint32_t type, size_t body_end)
{
	uint32_t total = (uint32_t)(body_end + 4u);

	wr_le32(blk, type);
	wr_le32(blk + 4u, total);
	wr_le32(blk + body_end, total);
	return (size_t)total;
}

static size_t build_idb(uint8_t *out, uint16_t linktype, const char *name, const char *desc)
{
	const uint8_t tsresol = 9u; /* 10^-9 s nanoseconds */
	size_t at = 16u;

	wr_le16(out + 8u, linktype);
	wr_le16(out + 10u, 0u);
	wr_le32(out + 12u, 65535u);
	at += pcapng_opt(out + at, 2u, name, strlen(name));  /* if_name */
	at += pcapng_opt(out + at, 3u, desc, strlen(desc));  /* if_description */
	at += pcapng_opt(out + at, 9u, &tsresol, 1u);        /* if_tsresol */
	wr_le32(out + at, 0u);                               /* opt_endofopt */
	at += 4u;
	return pcapng_finish_block(out, 0x00000001u, at);
}

size_t ism_pcapng_build_preamble(uint8_t *out, size_t cap)
{
	if (!out || cap < ISM_PCAPNG_PREAMBLE_MAX)
		return 0;

	static const char app[] = "w1700k-ismd";
	size_t at = 24u;

	/* Section Header Block (SHB = 0x0A0D0D0A) */
	wr_le32(out + 8u, 0x1a2b3c4du);
	wr_le16(out + 12u, 1u);
	wr_le16(out + 14u, 0u);
	wr_le64(out + 16u, ~0ull);
	at += pcapng_opt(out + at, 4u, app, sizeof(app) - 1u); /* shb_userappl */
	wr_le32(out + at, 0u);
	at += 4u;
	size_t pos = pcapng_finish_block(out, 0x0a0d0d0au, at);

	/* IDB 0: DLT_BLUETOOTH_LE_LL_WITH_PHDR (256) */
	pos += build_idb(out + pos, (uint16_t)ISM_DLT_BLE_LL_PHDR,
			 "w1700k-ble", "W1700K 40-ch 2.4 GHz BLE 1M/2M GFSK");

	/* IDB 1: DLT_IEEE802_15_4_WITHFCS (195) */
	pos += build_idb(out + pos, (uint16_t)ISM_DLT_IEEE802_15_4,
			 "w1700k-802154", "W1700K 16-ch 2.4 GHz IEEE 802.15.4 O-QPSK");
	return pos;
}

size_t ism_pcapng_build_ble_epb(uint8_t *out, size_t cap, const struct ism_ble_pkt *pkt)
{
	if (!out || !pkt || pkt->raw_len == 0 || pkt->raw_len > ISM_BLE_MAX_PKT)
		return 0;
	/* 10-byte LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (256) pseudo-header + raw LL bytes */
	size_t pkt_len = 10u + pkt->raw_len;
	size_t padded = (pkt_len + 3u) & ~3u;

	if (28u + padded + 4u > cap)
		return 0;

	wr_le32(out + 8u, 0u); /* interface_id = 0 (BLE) */
	wr_le32(out + 12u, (uint32_t)(pkt->ts_ns >> 32));
	wr_le32(out + 16u, (uint32_t)(pkt->ts_ns & 0xffffffffull));
	wr_le32(out + 20u, (uint32_t)pkt_len);
	wr_le32(out + 24u, (uint32_t)pkt_len);

	uint8_t *ph = out + 28u;
	uint16_t flags = 0x0001u | /* dewhitened */
			 0x0002u | /* signal power valid */
			 0x0004u | /* noise power valid */
			 0x0010u | /* reference AA valid */
			 0x0400u;  /* CRC checked */
	if (pkt->crc_ok)
		flags |= 0x0800u;  /* CRC valid */
	if (pkt->phy == 2u)
		flags |= 0x4000u;  /* LE 2M PHY */

	ph[0] = ism_ble_ch_to_rf_index(pkt->channel);
	ph[1] = (uint8_t)clamp_dbm_i8(pkt->rssi_dbm);
	ph[2] = (uint8_t)clamp_dbm_i8(pkt->noise_dbm);
	ph[3] = 0u; /* AA offenses */
	wr_le32(ph + 4u, pkt->aa);
	wr_le16(ph + 8u, flags);
	memcpy(ph + 10u, pkt->raw, pkt->raw_len);
	for (size_t i = pkt_len; i < padded; i++)
		out[28u + i] = 0u;

	return pcapng_finish_block(out, 0x00000006u, 28u + padded);
}

size_t ism_pcapng_build_zb_epb(uint8_t *out, size_t cap, const struct ism_zb_pkt *pkt)
{
	if (!out || !pkt || pkt->psdu_len < 5u || pkt->psdu_len > ISM_ZB_MAX_PSDU)
		return 0;
	size_t pkt_len = pkt->psdu_len;
	size_t padded = (pkt_len + 3u) & ~3u;
	char comment[48];
	int clen = snprintf(comment, sizeof(comment), "ch=%u rssi=%d dBm",
			    (unsigned)pkt->channel, (int)clamp_dbm_i8(pkt->rssi_dbm));
	size_t opt_need = (clen > 0) ? (4u + (((size_t)clen + 3u) & ~3u) + 4u) : 0u;

	if (28u + padded + opt_need + 4u > cap)
		return 0;

	wr_le32(out + 8u, 1u); /* interface_id = 1 (IEEE 802.15.4) */
	wr_le32(out + 12u, (uint32_t)(pkt->ts_ns >> 32));
	wr_le32(out + 16u, (uint32_t)(pkt->ts_ns & 0xffffffffull));
	wr_le32(out + 20u, (uint32_t)pkt_len);
	wr_le32(out + 24u, (uint32_t)pkt_len);

	memcpy(out + 28u, pkt->psdu, pkt_len);
	for (size_t i = pkt_len; i < padded; i++)
		out[28u + i] = 0u;

	size_t at = 28u + padded;

	if (clen > 0) {
		at += pcapng_opt(out + at, 1u, comment, (size_t)clen); /* opt_comment */
		wr_le32(out + at, 0u); /* opt_endofopt */
		at += 4u;
	}
	return pcapng_finish_block(out, 0x00000006u, at);
}

/* ---- Bounded /work/captures/ism/ Ring Recorder ---------------------------------------------- */

int ism_cap_filename_valid(const char *name)
{
	if (!name || !name[0] || name[0] == '.')
		return 0;
	size_t n = 0;

	for (const char *p = name; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (!isalnum(c) && c != '.' && c != '-' && c != '_')
			return 0;
		if (c == '.' && p[1] == '.')
			return 0;
		if (++n >= 127u)
			return 0;
	}
	/* Must end in .pcapng */
	if (n < 8u || strcmp(name + n - 7u, ".pcapng") != 0)
		return 0;
	return 1;
}

static int mkdir_p(const char *dir)
{
	char tmp[256];

	if (!dir || !dir[0] || strlen(dir) >= sizeof(tmp))
		return -1;
	snprintf(tmp, sizeof(tmp), "%s", dir);
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, 0755);
			*p = '/';
		}
	}
	if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
		return -1;
	return 0;
}

void ism_cap_init(struct ism_cap_recorder *rec, const char *dir, uint64_t max_dir_bytes)
{
	if (!rec)
		return;
	memset(rec, 0, sizeof(*rec));
	snprintf(rec->dir, sizeof(rec->dir), "%s",
		 (dir && dir[0]) ? dir : ISM_DEFAULT_CAP_DIR);
	rec->max_dir_bytes = max_dir_bytes ? max_dir_bytes : (ISM_DEFAULT_CAP_MAX_MB * 1024ull * 1024ull);
	rec->max_file_bytes = 16ull * 1024ull * 1024ull;
	if (rec->max_dir_bytes >= 2ull * 1024ull * 1024ull) {
		uint64_t half = rec->max_dir_bytes / 2ull;

		if (rec->max_file_bytes > half)
			rec->max_file_bytes = half;
	} else if (rec->max_file_bytes > rec->max_dir_bytes) {
		rec->max_file_bytes = rec->max_dir_bytes;
	}
}

void ism_cap_close(struct ism_cap_recorder *rec)
{
	ism_cap_stop(rec);
}

static int cmp_cap_mtime_asc(const void *a, const void *b)
{
	const struct ism_cap_file_info *fa = (const struct ism_cap_file_info *)a;
	const struct ism_cap_file_info *fb = (const struct ism_cap_file_info *)b;

	if (fa->mtime < fb->mtime)
		return -1;
	if (fa->mtime > fb->mtime)
		return 1;
	return strcmp(fa->name, fb->name);
}

static void enforce_dir_cap(struct ism_cap_recorder *rec)
{
	struct ism_cap_file_info files[ISM_CAP_MAX_FILES];
	uint64_t total = 0;
	size_t n = ism_cap_list(rec, files, ISM_CAP_MAX_FILES, &total);
	uint64_t target = (rec->max_dir_bytes > rec->max_file_bytes)
				  ? (rec->max_dir_bytes - rec->max_file_bytes)
				  : 0u;

	if (total <= target || n == 0)
		return;
	qsort(files, n, sizeof(files[0]), cmp_cap_mtime_asc);
	for (size_t i = 0; i < n && total > target; i++) {
		if (rec->active && strcmp(files[i].name, rec->cur_name) == 0)
			continue;
		char full[512];

		if (ism_cap_resolve_path(rec, files[i].name, full, sizeof(full)) == 0) {
			if (unlink(full) == 0)
				total = (total >= files[i].bytes) ? (total - files[i].bytes) : 0;
		}
	}
}

int ism_cap_start(struct ism_cap_recorder *rec, const char *label, char *err, size_t err_cap)
{
	if (!rec)
		return -1;
	if (rec->active && rec->fp)
		ism_cap_stop(rec);
	if (mkdir_p(rec->dir) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "cannot create capture directory");
		return -1;
	}
	enforce_dir_cap(rec);

	/* Sanitize optional label (alnum, '-', '_') */
	char clean_lbl[32] = "";
	size_t lpos = 0;

	if (label && label[0]) {
		for (const char *p = label; *p && lpos + 1u < sizeof(clean_lbl); p++) {
			unsigned char c = (unsigned char)*p;

			if (isalnum(c) || c == '-' || c == '_')
				clean_lbl[lpos++] = (char)c;
		}
		clean_lbl[lpos] = '\0';
	}

	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	struct tm tmv;

	gmtime_r(&ts.tv_sec, &tmv);
	char name[128];

	if (clean_lbl[0]) {
		snprintf(name, sizeof(name), "ism_%04d%02d%02d_%02d%02d%02d_%s.pcapng",
			 tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
			 tmv.tm_hour, tmv.tm_min, tmv.tm_sec, clean_lbl);
	} else {
		snprintf(name, sizeof(name), "ism_%04d%02d%02d_%02d%02d%02d_%03u.pcapng",
			 tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
			 tmv.tm_hour, tmv.tm_min, tmv.tm_sec,
			 (unsigned)((ts.tv_nsec / 1000000L) % 1000L));
	}

	char path[512];

	if (ism_cap_resolve_path(rec, name, path, sizeof(path)) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "invalid capture filename");
		return -1;
	}

	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
	FILE *fp = (fd >= 0) ? fdopen(fd, "wb") : NULL;

	if (!fp) {
		int saved = errno;
		if (fd >= 0)
			close(fd);
		if (err && err_cap)
			snprintf(err, err_cap, "cannot open capture file: %s", strerror(saved));
		return -1;
	}

	uint8_t pre[ISM_PCAPNG_PREAMBLE_MAX];
	size_t pre_len = ism_pcapng_build_preamble(pre, sizeof(pre));

	if (pre_len == 0 || fwrite(pre, 1u, pre_len, fp) != pre_len) {
		fclose(fp);
		unlink(path);
		if (err && err_cap)
			snprintf(err, err_cap, "failed writing PCAPng preamble");
		return -1;
	}
	fflush(fp);

	rec->fp = fp;
	rec->active = 1;
	snprintf(rec->cur_name, sizeof(rec->cur_name), "%s", name);
	rec->cur_bytes = pre_len;
	rec->cur_pkts = 0;
	rec->total_written_bytes += pre_len;
	return 0;
}

void ism_cap_stop(struct ism_cap_recorder *rec)
{
	if (!rec)
		return;
	if (rec->fp) {
		fflush(rec->fp);
		fclose(rec->fp);
		rec->fp = NULL;
	}
	rec->active = 0;
}

void ism_cap_write_block(struct ism_cap_recorder *rec, const uint8_t *blk, size_t len)
{
	if (!rec || !rec->active || !rec->fp || !blk || len == 0)
		return;
	if (rec->cur_bytes + len > rec->max_file_bytes) {
		/* Rotate automatically to stay within bounded tmpfs budget */
		ism_cap_stop(rec);
		if (ism_cap_start(rec, NULL, NULL, 0) != 0)
			return;
	}
	if (fwrite(blk, 1u, len, rec->fp) == len) {
		rec->cur_bytes += len;
		rec->cur_pkts++;
		rec->total_written_bytes += len;
		if ((rec->cur_pkts & 15u) == 0u)
			fflush(rec->fp);
	} else {
		ism_cap_stop(rec);
	}
}

size_t ism_cap_list(const struct ism_cap_recorder *rec,
		    struct ism_cap_file_info *out, size_t max_out, uint64_t *total_bytes_out)
{
	if (total_bytes_out)
		*total_bytes_out = 0;
	if (!rec || !out || max_out == 0)
		return 0;
	DIR *d = opendir(rec->dir);

	if (!d)
		return 0;
	size_t count = 0;
	uint64_t total = 0;
	struct dirent *de;

	while ((de = readdir(d)) != NULL) {
		if (!ism_cap_filename_valid(de->d_name))
			continue;
		char full[512];

		if (ism_cap_resolve_path(rec, de->d_name, full, sizeof(full)) != 0)
			continue;
		struct stat st;

		if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode))
			continue;
		total += (uint64_t)st.st_size;
		if (count < max_out) {
			size_t dlen = strlen(de->d_name);

			if (dlen >= sizeof(out[count].name))
				dlen = sizeof(out[count].name) - 1u;
			memcpy(out[count].name, de->d_name, dlen);
			out[count].name[dlen] = '\0';
			out[count].bytes = (uint64_t)st.st_size;
			out[count].mtime = (int64_t)st.st_mtime;
			count++;
		}
	}
	closedir(d);
	if (total_bytes_out)
		*total_bytes_out = total;
	return count;
}

int ism_cap_resolve_path(const struct ism_cap_recorder *rec, const char *name,
			 char *out_path, size_t out_cap)
{
	if (!rec || !out_path || out_cap == 0 || !ism_cap_filename_valid(name))
		return -1;
	int n = snprintf(out_path, out_cap, "%s/%s", rec->dir, name);

	if (n <= 0 || (size_t)n >= out_cap)
		return -1;
	return 0;
}

int ism_cap_delete(struct ism_cap_recorder *rec, const char *name, char *err, size_t err_cap)
{
	if (!rec || !ism_cap_filename_valid(name)) {
		if (err && err_cap)
			snprintf(err, err_cap, "invalid capture filename");
		return -EINVAL;
	}
	if (rec->active && strcmp(rec->cur_name, name) == 0)
		ism_cap_stop(rec);
	char path[512];

	if (ism_cap_resolve_path(rec, name, path, sizeof(path)) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "invalid capture path");
		return -EINVAL;
	}
	if (unlink(path) != 0) {
		int e = errno;

		if (err && err_cap)
			snprintf(err, err_cap, "delete failed: %s", strerror(e));
		return -e;
	}
	return 0;
}
