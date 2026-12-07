// SPDX-License-Identifier: MIT
/*
 * Single-thread poll() hardened HTTP/1.1 + MJPEG server for w1700k-fpvd (:57030):
 *   GET  /              -> Embedded zero-CDN HTML5 Canvas live viewer SPA
 *   GET  /api/status    -> Live JSON status (channel, lock, RSSI, diversity, FPS, AFC)
 *   GET  /api/scan      -> 64-channel (48 x 5.8 GHz + 16 x 2.4 GHz) scan table
 *   POST /api/control   -> Tune channel/freq, toggle scan, standard, color/mono, diversity
 *   GET  /api/frame.jpg -> Latest decoded Baseline JPEG frame
 *   GET  /api/mjpg      -> Live multipart/x-mixed-replace MJPEG stream
 */
#define _GNU_SOURCE
#include "fpv.h"
#include "fpv_mosaic.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

extern const unsigned char fpv_web_index_html[];
extern const size_t fpv_web_index_html_len;

#define HTTP_REQ_MAX       4096
#define HTTP_BODY_MAX      2048
#define HTTP_TICK_MS       30
#define HTTP_REQ_TIMEOUT   5000
#define HTTP_TX_STALL_MS   15000

static double finite_or(double v, double def)
{
	return isfinite(v) ? v : def;
}

struct sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static void sb_init(struct sb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sb_puts(struct sb *s, const char *str)
{
	if (!str || s->cap == 0)
		return;
	while (*str) {
		if (s->len + 1 >= s->cap) {
			s->truncated = 1;
			break;
		}
		s->buf[s->len++] = *str++;
	}
	s->buf[s->len] = '\0';
}

static void sb_printf(struct sb *s, const char *fmt, ...)
{
	va_list ap;

	if (s->cap == 0 || s->len + 1 >= s->cap) {
		s->truncated = 1;
		return;
	}
	va_start(ap, fmt);
	int r = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);
	va_end(ap);
	if (r < 0) {
		s->truncated = 1;
		return;
	}
	if ((size_t)r >= s->cap - s->len) {
		s->len = s->cap - 1;
		s->buf[s->len] = '\0';
		s->truncated = 1;
	} else {
		s->len += (size_t)r;
	}
}

static void sb_put_json_str(struct sb *s, const char *str)
{
	sb_puts(s, "\"");
	for (const unsigned char *p = (const unsigned char *)(str ? str : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			sb_printf(s, "\\%c", (char)*p);
		else if (*p == '\n')
			sb_puts(s, "\\n");
		else if (*p == '\r')
			sb_puts(s, "\\r");
		else if (*p < 0x20 || *p == 0x7f)
			sb_printf(s, "\\u%04x", (unsigned)*p);
		else if (s->len + 1 < s->cap) {
			s->buf[s->len++] = (char)*p;
			s->buf[s->len] = '\0';
		} else {
			s->truncated = 1;
		}
	}
	sb_puts(s, "\"");
}

static uint64_t http_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* ---- Status & Scan JSON Formatters ----------------------------------------------------------- */

int fpv_build_status_json(struct fpv_app *app, char *buf, size_t cap)
{
	struct sb sb;

	sb_init(&sb, buf, cap);
	pthread_mutex_lock(&app->cfg_lock);
	const char *mode_s = (app->src_mode == FPV_SRC_DEMO) ? "demo" :
			     (app->src_mode == FPV_SRC_FILE ? "replay" : "radio");

	sb_puts(&sb, "{\"state\":");
	sb_put_json_str(&sb, app->state_str);
	sb_puts(&sb, ",\"error\":");
	sb_put_json_str(&sb, app->error_str);
	sb_puts(&sb, ",\"mode\":");
	sb_put_json_str(&sb, mode_s);
	sb_printf(&sb, ",\"demo\":%s,\"band\":%d,\"channel\":",
		  app->src_mode == FPV_SRC_DEMO ? "true" : "false", app->band);
	sb_put_json_str(&sb, app->channel_id);
	sb_printf(&sb, ",\"freq_mhz\":%d,\"standard\":", app->freq_mhz);
	sb_put_json_str(&sb, fpv_std_name(app->req_std));
	sb_puts(&sb, ",\"detected_standard\":");
	sb_put_json_str(&sb, fpv_std_name(app->detected_std));
	sb_printf(&sb,
		  ",\"color\":%s,\"diversity\":%s,\"scan_active\":%s,\"quality\":%d,"
		  "\"hsync_locked\":%s,\"vsync_locked\":%s,\"hsync_score\":%.3f,"
		  "\"rssi_dbm\":%.1f,\"rssi_ch0_dbm\":%.1f,\"rssi_ch1_dbm\":%.1f,"
		  "\"active_rx_ch\":%d,\"afc_khz\":%.1f,\"fps\":%.1f,"
		  "\"frames_decoded\":%llu,\"slices\":%llu,\"slices_lost\":%llu,"
		  "\"width\":%d,\"height\":%d,\"clients\":%d,\"port\":%d",
		  app->color_mode ? "true" : "false",
		  app->diversity ? "true" : "false",
		  app->scan_active ? "true" : "false",
		  app->jpeg_quality,
		  app->hsync_locked ? "true" : "false",
		  app->vsync_locked ? "true" : "false",
		  finite_or((double)app->hsync_score, 0.0),
		  finite_or((double)app->rssi_dbm, -110.0),
		  finite_or((double)app->rssi_ch0_dbm, -110.0),
		  finite_or((double)app->rssi_ch1_dbm, -110.0),
		  app->active_rx_ch,
		  finite_or((double)app->afc_khz, 0.0),
		  finite_or((double)app->fps, 0.0),
		  (unsigned long long)app->frames_decoded,
		  (unsigned long long)app->slices_total,
		  (unsigned long long)app->slices_lost,
		  app->mosaic_enabled ? FPV_MOSAIC_W : FPV_FRAME_W,
		  app->mosaic_enabled ? FPV_MOSAIC_H : FPV_FRAME_H,
		  app->http_clients,
		  app->bound_http_port);

	/* T3-04: 4-Channel Simultaneous 160 Msps Mosaic telemetry */
	sb_printf(&sb, ",\"mosaic\":{\"enabled\":%s,\"preset\":",
		  app->mosaic_enabled ? "true" : "false");
	sb_put_json_str(&sb, app->mosaic_plan.preset[0] ? app->mosaic_plan.preset : "R1-R4");
	sb_printf(&sb, ",\"band\":%d,\"lo_mhz\":%.1f,\"rate_msps\":%d,\"audio_slot\":%d,\"slots\":[",
		  app->mosaic_plan.band,
		  finite_or(app->mosaic_plan.lo_mhz, 5713.5),
		  app->mosaic_plan.rate_msps > 0 ? app->mosaic_plan.rate_msps : 160,
		  app->mosaic_audio_slot);
	for (int i = 0; i < FPV_MOSAIC_SLOTS; i++) {
		const struct fpv_mosaic_slot_stat *st = &app->mosaic_slots[i];
		const char *cid = st->channel[0] ? st->channel : app->mosaic_plan.ch_ids[i];
		int fmhz = st->freq_mhz > 0 ? st->freq_mhz : app->mosaic_plan.freq_mhz[i];
		double omhz = st->freq_mhz > 0 ? st->offset_mhz : app->mosaic_plan.offset_mhz[i];

		if (i > 0)
			sb_puts(&sb, ",");
		sb_printf(&sb, "{\"slot\":%d,\"channel\":", i);
		sb_put_json_str(&sb, cid);
		sb_printf(&sb, ",\"freq_mhz\":%d,\"offset_mhz\":%.1f,\"locked\":%s,"
			  "\"hsync_locked\":%s,\"vsync_locked\":%s,\"std\":",
			  fmhz, finite_or(omhz, 0.0),
			  st->locked ? "true" : "false",
			  st->hsync_locked ? "true" : "false",
			  st->vsync_locked ? "true" : "false");
		sb_put_json_str(&sb, fpv_std_name(st->std));
		sb_printf(&sb, ",\"rssi_dbm\":%.1f,\"snr_db\":%.1f,\"hsync_score\":%.3f,"
			  "\"fps\":%.1f,\"frames\":%llu}",
			  finite_or((double)st->rssi_dbm, -110.0),
			  finite_or((double)st->snr_db, 0.0),
			  finite_or((double)st->hsync_score, 0.0),
			  finite_or((double)st->fps, 0.0),
			  (unsigned long long)st->frames);
	}
	sb_puts(&sb, "]}}\n");
	pthread_mutex_unlock(&app->cfg_lock);
	return sb.truncated ? -1 : (int)sb.len;
}

int fpv_build_scan_json(struct fpv_app *app, char *buf, size_t cap)
{
	struct sb sb;

	sb_init(&sb, buf, cap);
	pthread_mutex_lock(&app->cfg_lock);
	sb_printf(&sb, "{\"scan_active\":%s,\"band\":%d,\"active_channel\":",
		  app->scan_active ? "true" : "false", app->band);
	sb_put_json_str(&sb, app->channel_id);
	sb_puts(&sb, ",\"channels\":[");
	int n = fpv_channel_count();

	for (int i = 0; i < n; i++) {
		const struct fpv_channel *ch = fpv_channel_at(i);
		const struct fpv_scan_entry *se = &app->scan_table[i];

		if (i > 0)
			sb_puts(&sb, ",");
		sb_puts(&sb, "{\"id\":");
		sb_put_json_str(&sb, ch->id);
		sb_puts(&sb, ",\"group\":");
		sb_put_json_str(&sb, ch->group);
		sb_printf(&sb, ",\"band\":%d,\"freq_mhz\":%d,\"rssi_dbm\":%.1f,"
			  "\"hsync_score\":%.3f,\"video\":%s,\"standard\":",
			  ch->band, ch->freq_mhz,
			  finite_or((double)se->rssi_dbm, -110.0),
			  finite_or((double)se->hsync_score, 0.0),
			  se->video_detected ? "true" : "false");
		sb_put_json_str(&sb, fpv_std_name(se->detected_std));
		sb_puts(&sb, "}");
	}
	sb_puts(&sb, "]}\n");
	pthread_mutex_unlock(&app->cfg_lock);
	return sb.truncated ? -1 : (int)sb.len;
}

/* ---- Flat JSON Control Parser ---------------------------------------------------------------- */

static const char *json_find_key(const char *body, const char *key)
{
	if (!body || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = body;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return NULL;
	int depth = 0;

	while (*p) {
		if (*p == '"') {
			const char *s = p + 1;
			const char *e = s;

			while (*e && *e != '"') {
				if (*e == '\\' && e[1])
					e += 2;
				else
					e++;
			}
			if (*e != '"')
				return NULL;
			const char *a = e + 1;

			while (*a && isspace((unsigned char)*a))
				a++;
			if (depth == 1 && *a == ':' && (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
				a++;
				while (*a && isspace((unsigned char)*a))
					a++;
				return a;
			}
			p = e + 1;
			continue;
		}
		if (*p == '{' || *p == '[')
			depth++;
		else if (*p == '}' || *p == ']') {
			depth--;
			if (depth <= 0)
				break;
		}
		p++;
	}
	return NULL;
}

static int json_valid_obj(const char *body)
{
	if (!body)
		return 0;
	const char *p = body;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return 0;
	int depth = 0;
	char stack[32];

	while (*p) {
		unsigned char c = (unsigned char)*p;

		if (c == '"') {
			p++;
			while (*p && *p != '"') {
				if (*p == '\\') {
					if (!p[1])
						return 0;
					p += 2;
				} else {
					p++;
				}
			}
			if (*p != '"')
				return 0;
			p++;
			continue;
		}
		if (c == '{' || c == '[') {
			if (depth >= (int)sizeof(stack))
				return 0;
			stack[depth++] = (char)c;
			p++;
			continue;
		}
		if (c == '}' || c == ']') {
			if (depth <= 0)
				return 0;
			char open = stack[--depth];

			if ((c == '}' && open != '{') || (c == ']' && open != '['))
				return 0;
			p++;
			if (depth == 0)
				break;
			continue;
		}
		p++;
	}
	if (depth != 0)
		return 0;
	while (*p && isspace((unsigned char)*p))
		p++;
	return *p == '\0';
}

static int json_is_delim(char c)
{
	return c == '\0' || c == ',' || c == '}' || c == ']' || isspace((unsigned char)c);
}

static int json_get_str(const char *body, const char *key, char *out, size_t cap)
{
	const char *p = json_find_key(body, key);

	if (!p)
		return 0;
	if (*p != '"' || cap == 0)
		return -1;
	p++;
	size_t i = 0;

	while (*p && *p != '"' && i + 1 < cap) {
		if (*p == '\\')
			return -1;
		out[i++] = *p++;
	}
	out[i] = '\0';
	return (*p == '"' && json_is_delim(p[1])) ? 1 : -1;
}

static int json_get_bool(const char *body, const char *key, int *out)
{
	const char *p = json_find_key(body, key);

	if (!p)
		return 0;
	if (strncmp(p, "true", 4) == 0 && json_is_delim(p[4])) {
		*out = 1;
		return 1;
	}
	if (strncmp(p, "false", 5) == 0 && json_is_delim(p[5])) {
		*out = 0;
		return 1;
	}
	return -1;
}

static int json_get_int(const char *body, const char *key, int *out)
{
	const char *p = json_find_key(body, key);

	if (!p)
		return 0;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return -1;
	char *end = NULL;

	errno = 0;
	long v = strtol(p, &end, 10);

	if (end == p || errno == ERANGE || !json_is_delim(*end))
		return -1;
	if (v < -1000000 || v > 1000000)
		return -1;
	*out = (int)v;
	return 1;
}

static int json_get_str_array4(const char *body, const char *key, char out[FPV_MOSAIC_SLOTS][16])
{
	const char *p = json_find_key(body, key);

	if (!p)
		return 0;
	if (*p != '[')
		return -1;
	p++;
	for (int idx = 0; idx < FPV_MOSAIC_SLOTS; idx++) {
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p != '"')
			return -1;
		p++;
		size_t n = 0;

		while (*p && *p != '"') {
			if (*p == '\\' || n + 1 >= 16)
				return -1;
			out[idx][n++] = *p++;
		}
		if (*p != '"' || n == 0)
			return -1;
		out[idx][n] = '\0';
		p++;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (idx < FPV_MOSAIC_SLOTS - 1) {
			if (*p != ',')
				return -1;
			p++;
		}
	}
	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != ']')
		return -1;
	return 1;
}

int fpv_http_apply_control_json(struct fpv_app *app, const char *body, char *err, size_t err_cap)
{
	if (!app || !body) {
		snprintf(err, err_cap, "empty body");
		return -1;
	}
	if (!json_valid_obj(body)) {
		snprintf(err, err_cap, "expected valid JSON object");
		return -1;
	}

	char ch_str[16] = "", std_str[16] = "";
	char mode_str[16] = "", preset_str[16] = "";
	char custom_chs[FPV_MOSAIC_SLOTS][16];
	int has_ch = json_get_str(body, "channel", ch_str, sizeof(ch_str));
	int has_std = json_get_str(body, "standard", std_str, sizeof(std_str));
	int has_mode = json_get_str(body, "mode", mode_str, sizeof(mode_str));
	int has_preset = json_get_str(body, "preset", preset_str, sizeof(preset_str));
	int has_chs = json_get_str_array4(body, "channels", custom_chs);
	int band = -1, freq = -1, color = -1, div = -1, scan = -1, qual = -1;
	int mosaic_bool = -1, audio_slot = -1, focus_slot = -1;
	int has_band = json_get_int(body, "band", &band);
	int has_freq = json_get_int(body, "freq_mhz", &freq);
	int has_color = json_get_bool(body, "color", &color);
	int has_div = json_get_bool(body, "diversity", &div);
	int has_scan = json_get_bool(body, "scan", &scan);
	int has_qual = json_get_int(body, "quality", &qual);
	int has_mbool = json_get_bool(body, "mosaic", &mosaic_bool);
	int has_aslot = json_get_int(body, "audio_slot", &audio_slot);
	int has_fslot = json_get_int(body, "focus_slot", &focus_slot);

	if (has_ch < 0 || has_std < 0 || has_band < 0 || has_freq < 0 ||
	    has_color < 0 || has_div < 0 || has_scan < 0 || has_qual < 0 ||
	    has_mode < 0 || has_preset < 0 || has_chs < 0 || has_mbool < 0 ||
	    has_aslot < 0 || has_fslot < 0) {
		snprintf(err, err_cap, "malformed control field");
		return -1;
	}

	int req_mosaic = -1;

	if (has_mode == 1) {
		if (strcasecmp(mode_str, "single") == 0)
			req_mosaic = 0;
		else if (strcasecmp(mode_str, "mosaic") == 0)
			req_mosaic = 1;
		else {
			snprintf(err, err_cap, "invalid mode (expected single or mosaic)");
			return -1;
		}
	} else if (has_mbool == 1) {
		req_mosaic = mosaic_bool;
	}

	if (has_aslot == 1 && (audio_slot < 0 || audio_slot >= FPV_MOSAIC_SLOTS)) {
		snprintf(err, err_cap, "audio_slot must be in [0, 3]");
		return -1;
	}
	if (has_fslot == 1 && (focus_slot < 0 || focus_slot >= FPV_MOSAIC_SLOTS)) {
		snprintf(err, err_cap, "focus_slot must be in [0, 3]");
		return -1;
	}

	struct fpv_mosaic_plan new_plan;
	int have_new_plan = 0;

	if (has_preset == 1 || has_chs == 1) {
		const char *ptrs[FPV_MOSAIC_SLOTS] = {
			custom_chs[0], custom_chs[1], custom_chs[2], custom_chs[3]
		};
		const char *use_preset = has_preset == 1 ? preset_str : "custom";

		if (fpv_mosaic_make_plan(use_preset, has_chs == 1 ? ptrs : NULL,
					 &new_plan, err, err_cap) != 0)
			return -1;
		have_new_plan = 1;
		if (req_mosaic < 0 && has_fslot == 0)
			req_mosaic = 1;
	}

	int new_std = -1;

	if (has_std == 1 && fpv_parse_std(std_str, &new_std) != 0) {
		snprintf(err, err_cap, "invalid standard (expected auto|ntsc|pal)");
		return -1;
	}
	if (has_qual == 1 && (qual < 30 || qual > 95)) {
		snprintf(err, err_cap, "quality must be in [30, 95]");
		return -1;
	}

	const struct fpv_channel *ch = NULL;

	if (has_ch == 1) {
		ch = fpv_channel_find(ch_str);
		if (!ch) {
			snprintf(err, err_cap, "unknown channel '%s'", ch_str);
			return -1;
		}
	}

	pthread_mutex_lock(&app->cfg_lock);
	const struct fpv_mosaic_plan *eff_plan = have_new_plan ? &new_plan : &app->mosaic_plan;
	const struct fpv_channel *eff_ch = ch;

	if (has_fslot == 1) {
		/* 1-click Focus Fullscreen: drop cleanly to single-channel mode on slot's channel */
		const struct fpv_channel *fch = fpv_channel_find(eff_plan->ch_ids[focus_slot]);

		if (fch)
			eff_ch = fch;
		req_mosaic = 0;
	}

	int target_band = app->band;
	int target_freq = app->freq_mhz;
	int changed_rf = 0;

	if (eff_ch) {
		target_band = eff_ch->band;
		target_freq = eff_ch->freq_mhz;
		changed_rf = 1;
	} else {
		if (has_band == 1) {
			if (band != 0 && band != 1) {
				pthread_mutex_unlock(&app->cfg_lock);
				snprintf(err, err_cap, "band must be 0 (2.4 GHz) or 1 (5.8 GHz)");
				return -1;
			}
			target_band = band;
			if (has_freq == 0) {
				target_freq = (band == 0) ? 2450 : 5769;
				changed_rf = 1;
			}
		}
		if (has_freq == 1) {
			if (has_band == 0) {
				if (fpv_freq_valid(0, (double)freq))
					target_band = 0;
				else if (fpv_freq_valid(1, (double)freq))
					target_band = 1;
				else {
					pthread_mutex_unlock(&app->cfg_lock);
					snprintf(err, err_cap, "freq_mhz %d out of 2.4/5.8 GHz bounds", freq);
					return -1;
				}
			} else if (!fpv_freq_valid(target_band, (double)freq)) {
				pthread_mutex_unlock(&app->cfg_lock);
				snprintf(err, err_cap, "freq_mhz %d invalid for band %d", freq, target_band);
				return -1;
			}
			target_freq = freq;
			changed_rf = 1;
		}
	}

	/* All fields validated; commit atomically. */
	if (have_new_plan) {
		app->mosaic_plan = new_plan;
		app->mosaic_pending = 1;
		for (int i = 0; i < FPV_MOSAIC_SLOTS; i++) {
			snprintf(app->mosaic_slots[i].channel, sizeof(app->mosaic_slots[i].channel),
				 "%s", new_plan.ch_ids[i]);
			app->mosaic_slots[i].freq_mhz = new_plan.freq_mhz[i];
			app->mosaic_slots[i].offset_mhz = new_plan.offset_mhz[i];
		}
	}
	if (has_aslot == 1)
		app->mosaic_audio_slot = audio_slot;

	if (changed_rf) {
		if (target_band != app->band)
			app->band_pending = 1;
		app->band = target_band;
		app->freq_mhz = target_freq;
		app->tune_pending = 1;
		if (eff_ch) {
			snprintf(app->channel_id, sizeof(app->channel_id), "%s", eff_ch->id);
		} else {
			int idx = fpv_channel_find_by_freq(target_band, target_freq);

			if (idx >= 0)
				snprintf(app->channel_id, sizeof(app->channel_id), "%s", fpv_channel_at(idx)->id);
			else
				snprintf(app->channel_id, sizeof(app->channel_id), "%dM", target_freq);
		}
		if (has_scan == 0)
			app->scan_active = 0;
		if (req_mosaic < 0 && app->mosaic_enabled) {
			/* Explicit single-channel tune returns to single mode */
			app->mosaic_enabled = 0;
			app->mosaic_pending = 1;
		}
	}
	if (req_mosaic >= 0 && req_mosaic != app->mosaic_enabled) {
		app->mosaic_enabled = req_mosaic;
		app->mosaic_pending = 1;
		if (req_mosaic)
			app->scan_active = 0;
	}
	if (has_std == 1)
		app->req_std = new_std;
	if (has_color == 1)
		app->color_mode = color;
	if (has_div == 1)
		app->diversity = div;
	if (has_scan == 1) {
		app->scan_active = scan;
		if (scan && app->mosaic_enabled) {
			app->mosaic_enabled = 0;
			app->mosaic_pending = 1;
		}
	}
	if (has_qual == 1)
		app->jpeg_quality = qual;
	pthread_mutex_unlock(&app->cfg_lock);
	return 0;
}

/* ---- Single-thread poll() HTTP & MJPEG server ------------------------------------------------ */

enum cli_kind {
	CLI_REQ = 0,
	CLI_RESP,
	CLI_MJPG,
};

struct http_client {
	int fd;
	enum cli_kind kind;
	char req[HTTP_REQ_MAX];
	size_t req_len;
	uint64_t start_ms;
	uint64_t last_tx_ms;

	uint8_t *tx_heap;
	const uint8_t *tx_ptr;
	size_t tx_len;
	size_t tx_sent;

	uint64_t mjpg_last_seq;
};

static void close_client(struct http_client *c)
{
	if (c->fd >= 0) {
		if (c->kind == CLI_RESP && c->tx_sent >= c->tx_len) {
			/* Drain immediately queued unread request body so close() sends FIN, not RST */
			char sink[512];

			(void)shutdown(c->fd, SHUT_WR);
			for (int i = 0; i < 8; i++) {
				if (recv(c->fd, sink, sizeof(sink), MSG_DONTWAIT) <= 0)
					break;
			}
		}
		close(c->fd);
	}
	free(c->tx_heap);
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

static void set_resp_ex(struct http_client *c, int code, const char *reason,
			const char *ctype, const uint8_t *body, size_t blen,
			const char *extra_hdrs, int send_body)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-store\r\n"
			    "Connection: close\r\n"
			    "%s\r\n",
			    code, reason, ctype, blen, extra_hdrs ? extra_hdrs : "");

	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
		close_client(c);
		return;
	}
	size_t wire_body = (send_body && body) ? blen : 0;
	uint8_t *buf = malloc((size_t)hlen + wire_body);

	if (!buf) {
		close_client(c);
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (wire_body > 0)
		memcpy(buf + hlen, body, wire_body);
	free(c->tx_heap);
	c->tx_heap = buf;
	c->tx_ptr = buf;
	c->tx_len = (size_t)hlen + wire_body;
	c->tx_sent = 0;
	c->last_tx_ms = http_now_ms();
	c->kind = CLI_RESP;
}

static void set_resp(struct http_client *c, int code, const char *reason,
		     const char *ctype, const uint8_t *body, size_t blen,
		     const char *extra_hdrs)
{
	set_resp_ex(c, code, reason, ctype, body, blen, extra_hdrs, 1);
}

/* Parse & validate headers (reject chunked, negative/duplicate Content-Length, oversized body). */
static int validate_headers(const char *hdr, size_t hlen, size_t *clen_out, int *err_code)
{
	*clen_out = 0;
	*err_code = 0;
	int seen_cl = 0;
	const char *p = hdr;
	const char *end = hdr + hlen;

	/* Skip request line */
	const char *nl = memchr(p, '\n', (size_t)(end - p));

	if (!nl)
		return 0;
	p = nl + 1;
	while (p < end) {
		nl = memchr(p, '\n', (size_t)(end - p));
		const char *le = nl ? nl : end;
		size_t llen = (size_t)(le - p);

		if (llen > 0 && p[llen - 1] == '\r')
			llen--;
		if (llen == 0)
			break;
		const char *colon = memchr(p, ':', llen);

		if (!colon) {
			*err_code = 400;
			return -1;
		}
		size_t nlen = (size_t)(colon - p);
		const char *val = colon + 1;
		const char *vend = p + llen;

		while (val < vend && (*val == ' ' || *val == '\t'))
			val++;
		if (nlen == 17 && strncasecmp(p, "Transfer-Encoding", 17) == 0) {
			*err_code = 501;
			return -1;
		}
		if (nlen == 14 && strncasecmp(p, "Content-Length", 14) == 0) {
			if (seen_cl) {
				*err_code = 400;
				return -1;
			}
			seen_cl = 1;
			while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t'))
				vend--;
			if (val >= vend || !isdigit((unsigned char)*val)) {
				*err_code = 400;
				return -1;
			}
			unsigned long cl = 0;

			for (const char *q = val; q < vend; q++) {
				if (!isdigit((unsigned char)*q)) {
					*err_code = 400;
					return -1;
				}
				cl = cl * 10ul + (unsigned long)(*q - '0');
				if (cl > HTTP_BODY_MAX) {
					*err_code = 413;
					return -1;
				}
			}
			*clen_out = (size_t)cl;
		}
		p = nl ? (nl + 1) : end;
	}
	return 0;
}

static void queue_mjpg_frame(struct fpv_app *app, struct http_client *c)
{
	if (c->tx_sent < c->tx_len)
		return;
	pthread_mutex_lock(&app->frame_lock);
	uint64_t seq = app->jpeg_seq;
	size_t jlen = app->jpeg_len;

	if (!app->jpeg_buf || jlen == 0 || seq == c->mjpg_last_seq) {
		pthread_mutex_unlock(&app->frame_lock);
		return;
	}
	char part[160];
	int plen = snprintf(part, sizeof(part),
			    "--fpvframe\r\nContent-Type: image/jpeg\r\nContent-Length: %zu\r\n\r\n",
			    jlen);

	if (plen <= 0 || (size_t)plen >= sizeof(part)) {
		pthread_mutex_unlock(&app->frame_lock);
		return;
	}
	size_t total = (size_t)plen + jlen + 2;
	uint8_t *buf = malloc(total);

	if (buf) {
		memcpy(buf, part, (size_t)plen);
		memcpy(buf + plen, app->jpeg_buf, jlen);
		buf[plen + jlen] = '\r';
		buf[plen + jlen + 1] = '\n';
	}
	pthread_mutex_unlock(&app->frame_lock);
	if (!buf)
		return;
	free(c->tx_heap);
	c->tx_heap = buf;
	c->tx_ptr = buf;
	c->tx_len = total;
	c->tx_sent = 0;
	c->last_tx_ms = http_now_ms();
	c->mjpg_last_seq = seq;
}

static void handle_request(struct fpv_app *app, struct http_client *c,
			   const char *method, const char *target, const char *body)
{
	char path[128];
	const char *q = strchr(target, '?');
	size_t plen = q ? (size_t)(q - target) : strlen(target);

	if (plen >= sizeof(path)) {
		const char *e = "{\"error\":\"path too long\"}\n";

		set_resp(c, 414, "URI Too Long", "application/json", (const uint8_t *)e, strlen(e), NULL);
		return;
	}
	memcpy(path, target, plen);
	path[plen] = '\0';

	if (strcmp(method, "GET") != 0 && strcmp(method, "POST") != 0 && strcmp(method, "HEAD") != 0) {
		const char *e = "{\"error\":\"method not allowed\"}\n";

		set_resp(c, 405, "Method Not Allowed", "application/json", (const uint8_t *)e, strlen(e), NULL);
		return;
	}

	if ((strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) &&
	    (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)) {
		set_resp_ex(c, 200, "OK", "text/html; charset=utf-8",
			    fpv_web_index_html, fpv_web_index_html_len, NULL,
			    strcmp(method, "HEAD") != 0);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/status") == 0) {
		char *jbuf = malloc(8192);

		if (!jbuf) {
			close_client(c);
			return;
		}
		int n = fpv_build_status_json(app, jbuf, 8192);

		if (n > 0)
			set_resp(c, 200, "OK", "application/json", (const uint8_t *)jbuf, (size_t)n, NULL);
		else
			set_resp(c, 500, "Internal Server Error", "application/json",
				 (const uint8_t *)"{\"error\":\"format\"}\n", 19, NULL);
		free(jbuf);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/scan") == 0) {
		char *jbuf = malloc(16384);

		if (!jbuf) {
			close_client(c);
			return;
		}
		int n = fpv_build_scan_json(app, jbuf, 16384);

		if (n > 0)
			set_resp(c, 200, "OK", "application/json", (const uint8_t *)jbuf, (size_t)n, NULL);
		else
			set_resp(c, 500, "Internal Server Error", "application/json",
				 (const uint8_t *)"{\"error\":\"format\"}\n", 19, NULL);
		free(jbuf);
		return;
	}

	if (strcmp(method, "POST") == 0 &&
	    (strcmp(path, "/api/control") == 0 || strcmp(path, "/api/mosaic") == 0)) {
		char err[160] = "";

		if (fpv_http_apply_control_json(app, body, err, sizeof(err)) != 0) {
			char resp[384];
			struct sb esb;

			sb_init(&esb, resp, sizeof(resp));
			sb_puts(&esb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&esb, err);
			sb_puts(&esb, "}\n");
			set_resp(c, 400, "Bad Request", "application/json",
				 (const uint8_t *)esb.buf, esb.len, NULL);
			return;
		}
		char *jbuf = malloc(8192);

		if (!jbuf) {
			close_client(c);
			return;
		}
		int n = fpv_build_status_json(app, jbuf, 8192);

		if (n > 0)
			set_resp(c, 200, "OK", "application/json", (const uint8_t *)jbuf, (size_t)n, NULL);
		else
			set_resp(c, 500, "Internal Server Error", "application/json",
				 (const uint8_t *)"{\"error\":\"format\"}\n", 19, NULL);
		free(jbuf);
		return;
	}

	if (strcmp(method, "GET") == 0 && strncmp(path, "/api/slot/", 10) == 0 &&
	    plen > 20 && strcmp(path + plen - 10, "/frame.jpg") == 0) {
		size_t slen = plen - 20;
		int sidx = -1;

		if (slen == 1 && path[10] >= '0' && path[10] <= '9')
			sidx = path[10] - '0';
		if (sidx < 0 || sidx >= FPV_MOSAIC_SLOTS) {
			const char *e = "{\"error\":\"invalid slot index (expected 0..3)\"}\n";

			set_resp(c, 400, "Bad Request", "application/json",
				 (const uint8_t *)e, strlen(e), NULL);
			return;
		}
		pthread_mutex_lock(&app->frame_lock);
		size_t jlen = app->slot_jpeg_len[sidx];
		uint8_t *copy = NULL;

		if (app->slot_jpeg[sidx] && jlen > 0) {
			copy = malloc(jlen);
			if (copy)
				memcpy(copy, app->slot_jpeg[sidx], jlen);
		}
		pthread_mutex_unlock(&app->frame_lock);
		if (!copy) {
			const char *e = "{\"error\":\"no mosaic slot frame decoded yet\"}\n";

			set_resp(c, 503, "Service Unavailable", "application/json",
				 (const uint8_t *)e, strlen(e), NULL);
			return;
		}
		set_resp(c, 200, "OK", "image/jpeg", copy, jlen, NULL);
		free(copy);
		return;
	}

	if (strcmp(method, "GET") == 0 &&
	    (strcmp(path, "/api/frame.jpg") == 0 || strcmp(path, "/api/video/frame.jpg") == 0)) {
		pthread_mutex_lock(&app->frame_lock);
		size_t jlen = app->jpeg_len;
		uint8_t *copy = NULL;

		if (app->jpeg_buf && jlen > 0) {
			copy = malloc(jlen);
			if (copy)
				memcpy(copy, app->jpeg_buf, jlen);
		}
		pthread_mutex_unlock(&app->frame_lock);
		if (!copy) {
			const char *e = "{\"error\":\"no frame decoded yet\"}\n";

			set_resp(c, 503, "Service Unavailable", "application/json",
				 (const uint8_t *)e, strlen(e), NULL);
			return;
		}
		set_resp(c, 200, "OK", "image/jpeg", copy, jlen, NULL);
		free(copy);
		return;
	}

	if (strcmp(method, "GET") == 0 &&
	    (strcmp(path, "/api/mjpg") == 0 || strcmp(path, "/api/video/mjpg") == 0)) {
		const char *hdr =
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: multipart/x-mixed-replace; boundary=fpvframe\r\n"
			"Cache-Control: no-store\r\n"
			"Connection: close\r\n\r\n";
		size_t hlen = strlen(hdr);
		uint8_t *buf = malloc(hlen);

		if (!buf) {
			close_client(c);
			return;
		}
		memcpy(buf, hdr, hlen);
		free(c->tx_heap);
		c->tx_heap = buf;
		c->tx_ptr = buf;
		c->tx_len = hlen;
		c->tx_sent = 0;
		c->last_tx_ms = http_now_ms();
		c->mjpg_last_seq = 0;
		c->kind = CLI_MJPG;
		return;
	}

	const char *e = "{\"error\":\"not found\"}\n";

	set_resp(c, 404, "Not Found", "application/json", (const uint8_t *)e, strlen(e), NULL);
}

void *fpv_http_thread_main(void *arg)
{
	struct fpv_app *app = (struct fpv_app *)arg;
	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (lfd < 0)
		return NULL;
	int one = 1;

	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)app->http_port);
	if (inet_pton(AF_INET, app->listen_addr, &sa.sin_addr) != 1)
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 16) != 0) {
		fprintf(stderr, "w1700k-fpvd: http bind/listen %s:%d failed: %s\n",
			app->listen_addr, app->http_port, strerror(errno));
		close(lfd);
		return NULL;
	}
	socklen_t slen = sizeof(sa);

	if (getsockname(lfd, (struct sockaddr *)&sa, &slen) == 0) {
		pthread_mutex_lock(&app->cfg_lock);
		app->bound_http_port = (int)ntohs(sa.sin_port);
		pthread_mutex_unlock(&app->cfg_lock);
	}
	if (app->port_file[0]) {
		char tmp[300];
		int n = snprintf(tmp, sizeof(tmp), "%s.tmp", app->port_file);

		if (n > 0 && (size_t)n < sizeof(tmp)) {
			FILE *f = fopen(tmp, "w");

			if (f) {
				fprintf(f, "%d\n", app->bound_http_port);
				fclose(f);
				(void)rename(tmp, app->port_file);
			}
		}
	}

	struct http_client *clients = calloc(FPV_HTTP_CLIENTS_MAX, sizeof(*clients));

	if (!clients) {
		close(lfd);
		return NULL;
	}
	for (int i = 0; i < FPV_HTTP_CLIENTS_MAX; i++)
		clients[i].fd = -1;

	while (!atomic_load(&app->stopping)) {
		struct pollfd pfds[FPV_HTTP_CLIENTS_MAX + 1];
		int map[FPV_HTTP_CLIENTS_MAX + 1];
		int nfds = 0;
		int active_clients = 0;
		uint64_t now = http_now_ms();

		pfds[nfds] = (struct pollfd){ .fd = lfd, .events = POLLIN };
		map[nfds++] = -1;

		for (int i = 0; i < FPV_HTTP_CLIENTS_MAX; i++) {
			struct http_client *c = &clients[i];

			if (c->fd < 0)
				continue;
			active_clients++;
			if (c->kind == CLI_REQ && now - c->start_ms > HTTP_REQ_TIMEOUT) {
				close_client(c);
				continue;
			}
			if ((c->kind == CLI_RESP || c->kind == CLI_MJPG) &&
			    c->tx_sent < c->tx_len && now - c->last_tx_ms > HTTP_TX_STALL_MS) {
				close_client(c);
				continue;
			}
			if (c->kind == CLI_MJPG)
				queue_mjpg_frame(app, c);

			short ev = 0;

			if (c->kind == CLI_REQ)
				ev = POLLIN;
			else if (c->tx_sent < c->tx_len)
				ev = POLLOUT;
			else if (c->kind == CLI_MJPG)
				ev = POLLIN; /* detect client close while waiting for next frame */

			if (ev) {
				pfds[nfds] = (struct pollfd){ .fd = c->fd, .events = ev };
				map[nfds++] = i;
			}
		}

		pthread_mutex_lock(&app->cfg_lock);
		app->http_clients = active_clients;
		pthread_mutex_unlock(&app->cfg_lock);

		int pr = poll(pfds, (nfds_t)nfds, HTTP_TICK_MS);

		if (pr <= 0)
			continue;

		if (pfds[0].revents & POLLIN) {
			for (;;) {
				int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

				if (cfd < 0)
					break;
				int slot = -1;

				for (int i = 0; i < FPV_HTTP_CLIENTS_MAX; i++) {
					if (clients[i].fd < 0) {
						slot = i;
						break;
					}
				}
				if (slot < 0) {
					close(cfd);
					continue;
				}
				setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
				clients[slot].fd = cfd;
				clients[slot].kind = CLI_REQ;
				clients[slot].start_ms = now;
			}
		}

		for (int k = 1; k < nfds; k++) {
			int idx = map[k];
			struct http_client *c = &clients[idx];

			if (c->fd < 0)
				continue;
			if (pfds[k].revents & (POLLERR | POLLNVAL)) {
				close_client(c);
				continue;
			}
			if ((pfds[k].revents & POLLHUP) && !(pfds[k].revents & POLLIN) &&
			    !((c->kind == CLI_RESP || c->kind == CLI_MJPG) && c->tx_sent < c->tx_len)) {
				close_client(c);
				continue;
			}
			if (c->kind == CLI_REQ && (pfds[k].revents & POLLIN)) {
				ssize_t r = recv(c->fd, c->req + c->req_len,
						 sizeof(c->req) - 1 - c->req_len, 0);

				if (r <= 0) {
					if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
						close_client(c);
					continue;
				}
				c->req_len += (size_t)r;
				c->req[c->req_len] = '\0';
				char *hdr_end = strstr(c->req, "\r\n\r\n");

				if (!hdr_end) {
					if (c->req_len >= sizeof(c->req) - 1) {
						const char *e = "{\"error\":\"headers too large\"}\n";

						set_resp(c, 431, "Request Header Fields Too Large",
							 "application/json", (const uint8_t *)e, strlen(e), NULL);
					}
					continue;
				}
				size_t hlen = (size_t)(hdr_end - c->req) + 4;
				size_t clen = 0;
				int err_code = 0;

				if (validate_headers(c->req, hlen, &clen, &err_code) != 0) {
					const char *reason = (err_code == 501) ? "Not Implemented" :
							     (err_code == 413 ? "Payload Too Large" : "Bad Request");
					const char *e = "{\"error\":\"invalid request headers\"}\n";

					set_resp(c, err_code, reason, "application/json",
						 (const uint8_t *)e, strlen(e), NULL);
					continue;
				}
				if (hlen + clen >= sizeof(c->req)) {
					const char *e = "{\"error\":\"request too large\"}\n";

					set_resp(c, 413, "Payload Too Large", "application/json",
						 (const uint8_t *)e, strlen(e), NULL);
					continue;
				}
				if (c->req_len < hlen + clen)
					continue;
				if (memchr(c->req, '\0', hlen + clen) != NULL) {
					const char *e = "{\"error\":\"nul byte in request\"}\n";

					set_resp(c, 400, "Bad Request", "application/json",
						 (const uint8_t *)e, strlen(e), NULL);
					continue;
				}
				c->req[hlen + clen] = '\0';

				char method[16] = "", target[256] = "", proto[16] = "";

				if (sscanf(c->req, "%15s %255s %15s", method, target, proto) != 3 ||
				    strncmp(proto, "HTTP/1.", 7) != 0) {
					const char *e = "{\"error\":\"bad request line\"}\n";

					set_resp(c, 400, "Bad Request", "application/json",
						 (const uint8_t *)e, strlen(e), NULL);
					continue;
				}
				handle_request(app, c, method, target, c->req + hlen);
			} else if (c->kind == CLI_MJPG && (pfds[k].revents & POLLIN)) {
				char sink[32];
				ssize_t r = recv(c->fd, sink, sizeof(sink), 0);

				if (r <= 0 && (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))) {
					close_client(c);
					continue;
				}
			}

			if (c->fd >= 0 && (c->kind == CLI_RESP || c->kind == CLI_MJPG) &&
			    c->tx_sent < c->tx_len && (pfds[k].revents & (POLLOUT | POLLHUP))) {
				ssize_t w = send(c->fd, c->tx_ptr + c->tx_sent,
						 c->tx_len - c->tx_sent, MSG_NOSIGNAL);

				if (w < 0) {
					if (errno != EAGAIN && errno != EWOULDBLOCK)
						close_client(c);
					continue;
				}
				if (w == 0) {
					close_client(c);
					continue;
				}
				c->tx_sent += (size_t)w;
				c->last_tx_ms = http_now_ms();
				if (c->tx_sent >= c->tx_len && c->kind == CLI_RESP)
					close_client(c);
			}
		}
	}

	for (int i = 0; i < FPV_HTTP_CLIENTS_MAX; i++)
		close_client(&clients[i]);
	free(clients);
	close(lfd);
	return NULL;
}
