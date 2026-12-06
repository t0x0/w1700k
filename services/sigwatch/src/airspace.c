// SPDX-License-Identifier: MIT
/* Live Tri-Band Wi-Fi Airspace Explorer (T2-10, companion to w1700k-sniffd :57012).
 *
 * Zero radio contention: consumes the existing tri-band 2.4 / 5 / 6 GHz 802.11 PCAPng
 * stream already ingested by w1700k-sigwatchd and maintains bounded in-RAM structures:
 *   1. Per-channel tri-band activity & heatmap (mgmt/data/ctrl rates, RSSI, rolling history)
 *   2. Rate-limited scrolling Probe Request / SSID ticker ring (last 64 entries)
 *   3. Client <-> AP association & traffic graph respecting IEEE 802.11 ToDS/FromDS roles
 *
 * All mutations and JSON serialization run under e->lock with bounded memory and stack < 4 KiB.
 */
#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "sigwatch.h"

static int is_wifi_band(uint8_t band)
{
	return band == SW_BAND_2G || band == SW_BAND_5G || band == SW_BAND_6G;
}

static int mac_is_unicast_valid(const uint8_t mac[6])
{
	int all_zero = 1, all_ff = 1;

	/* Multicast / broadcast bit (LSB of first octet) */
	if (mac[0] & 0x01u)
		return 0;
	for (int i = 0; i < 6; i++) {
		if (mac[i] != 0x00u)
			all_zero = 0;
		if (mac[i] != 0xffu)
			all_ff = 0;
	}
	return !all_zero && !all_ff;
}

static uint8_t air_freq_to_chan(uint16_t freq)
{
	if (freq == 2484)
		return 14;
	if (freq >= 2412 && freq <= 2472)
		return (uint8_t)((freq - 2407) / 5);
	if (freq >= 5180 && freq <= 5885)
		return (uint8_t)((freq - 5000) / 5);
	if (freq == 5935)
		return 2;
	if (freq >= 5955 && freq <= 7115)
		return (uint8_t)((freq - 5950) / 5);
	return 0;
}

static uint16_t air_chan_to_freq(uint8_t band, uint8_t ch)
{
	if (ch == 0)
		return 0;
	if (band == SW_BAND_2G) {
		if (ch == 14)
			return 2484;
		if (ch <= 13)
			return (uint16_t)(2407u + 5u * ch);
		return 0;
	}
	if (band == SW_BAND_5G)
		return (uint16_t)(5000u + 5u * ch);
	if (band == SW_BAND_6G) {
		if (ch == 2)
			return 5935;
		return (uint16_t)(5950u + 5u * ch);
	}
	return 0;
}

static void copy_ssid_bounded(char dst[36], const char *src, int ssid_len)
{
	if (!src || ssid_len <= 0) {
		dst[0] = '\0';
		return;
	}
	size_t max_len = ssid_len < 32 ? (size_t)ssid_len : 32u;
	size_t n = 0;

	while (n < max_len && src[n] != '\0') {
		dst[n] = src[n];
		n++;
	}
	dst[n] = '\0';
}

static void chan_advance_hist(struct sw_air_chan *c, uint64_t sec)
{
	if (!c->hist_init) {
		c->hist_init = 1;
		c->hist_sec = sec;
		c->hist_head = 0;
		memset(c->hist_total, 0, sizeof(c->hist_total));
		memset(c->hist_mgmt, 0, sizeof(c->hist_mgmt));
		memset(c->hist_data, 0, sizeof(c->hist_data));
		memset(c->hist_ctrl, 0, sizeof(c->hist_ctrl));
		return;
	}
	if (sec <= c->hist_sec)
		return;

	uint64_t adv = sec - c->hist_sec;

	if (adv >= SW_AIR_HIST_BINS) {
		memset(c->hist_total, 0, sizeof(c->hist_total));
		memset(c->hist_mgmt, 0, sizeof(c->hist_mgmt));
		memset(c->hist_data, 0, sizeof(c->hist_data));
		memset(c->hist_ctrl, 0, sizeof(c->hist_ctrl));
		c->hist_head = 0;
		c->hist_sec = sec;
		return;
	}
	for (uint64_t i = 0; i < adv; i++) {
		c->hist_head = (uint8_t)((c->hist_head + 1u) % SW_AIR_HIST_BINS);
		c->hist_total[c->hist_head] = 0;
		c->hist_mgmt[c->hist_head] = 0;
		c->hist_data[c->hist_head] = 0;
		c->hist_ctrl[c->hist_head] = 0;
	}
	c->hist_sec = sec;
}

static inline void sat_inc_u16(uint16_t *v)
{
	if (*v < 0xffffu)
		(*v)++;
}

static struct sw_air_chan *find_or_alloc_chan_locked(struct sw_airspace *a, uint8_t band,
						     uint8_t ch, uint16_t freq_mhz, uint64_t now_ms)
{
	int free_i = -1;
	int oldest_i = 0;
	uint64_t oldest_ts = ~0ull;

	for (int i = 0; i < SW_AIR_MAX_CHANNELS; i++) {
		struct sw_air_chan *c = &a->channels[i];

		if (!c->used) {
			if (free_i < 0)
				free_i = i;
			continue;
		}
		if (c->band == band && c->channel == ch)
			return c;
		if (c->last_seen_ms < oldest_ts) {
			oldest_ts = c->last_seen_ms;
			oldest_i = i;
		}
	}

	int idx = free_i >= 0 ? free_i : oldest_i;
	struct sw_air_chan *c = &a->channels[idx];

	memset(c, 0, sizeof(*c));
	c->used = 1;
	c->band = band;
	c->channel = ch;
	c->freq_mhz = freq_mhz ? freq_mhz : air_chan_to_freq(band, ch);
	c->first_seen_ms = now_ms;
	c->last_seen_ms = now_ms;
	c->rssi_peak = -128;
	c->rssi_last = -128;
	return c;
}

static struct sw_air_ap *find_or_alloc_ap_locked(struct sw_airspace *a, const uint8_t bssid[6], uint64_t now_ms)
{
	int free_i = -1;
	int oldest_i = 0;
	uint64_t oldest_ts = ~0ull;

	for (int i = 0; i < SW_AIR_MAX_APS; i++) {
		struct sw_air_ap *ap = &a->aps[i];

		if (!ap->used) {
			if (free_i < 0)
				free_i = i;
			continue;
		}
		if (memcmp(ap->bssid, bssid, 6) == 0)
			return ap;
		if (ap->last_seen_ms < oldest_ts) {
			oldest_ts = ap->last_seen_ms;
			oldest_i = i;
		}
	}

	int idx = free_i >= 0 ? free_i : oldest_i;
	struct sw_air_ap *ap = &a->aps[idx];

	if (ap->used)
		a->evicted_aps++;
	memset(ap, 0, sizeof(*ap));
	ap->used = 1;
	memcpy(ap->bssid, bssid, 6);
	ap->first_seen_ms = now_ms;
	ap->last_seen_ms = now_ms;
	ap->rssi_last = -128;
	ap->rssi_max = -128;
	return ap;
}

static struct sw_air_client *find_or_alloc_client_locked(struct sw_airspace *a, const uint8_t mac[6], uint64_t now_ms)
{
	int free_i = -1;
	int oldest_i = 0;
	uint64_t oldest_ts = ~0ull;

	for (int i = 0; i < SW_AIR_MAX_CLIENTS; i++) {
		struct sw_air_client *cl = &a->clients[i];

		if (!cl->used) {
			if (free_i < 0)
				free_i = i;
			continue;
		}
		if (memcmp(cl->mac, mac, 6) == 0)
			return cl;
		if (cl->last_seen_ms < oldest_ts) {
			oldest_ts = cl->last_seen_ms;
			oldest_i = i;
		}
	}

	int idx = free_i >= 0 ? free_i : oldest_i;
	struct sw_air_client *cl = &a->clients[idx];

	if (cl->used)
		a->evicted_clients++;
	memset(cl, 0, sizeof(*cl));
	cl->used = 1;
	memcpy(cl->mac, mac, 6);
	cl->first_seen_ms = now_ms;
	cl->last_seen_ms = now_ms;
	cl->rssi_last = -128;
	cl->rssi_max = -128;
	return cl;
}

static struct sw_air_link *find_or_alloc_link_locked(struct sw_airspace *a, const uint8_t client_mac[6],
						     const uint8_t ap_bssid[6], uint64_t now_ms)
{
	int free_i = -1;
	int oldest_i = 0;
	uint64_t oldest_ts = ~0ull;

	for (int i = 0; i < SW_AIR_MAX_LINKS; i++) {
		struct sw_air_link *lk = &a->links[i];

		if (!lk->used) {
			if (free_i < 0)
				free_i = i;
			continue;
		}
		if (memcmp(lk->client_mac, client_mac, 6) == 0 &&
		    memcmp(lk->ap_bssid, ap_bssid, 6) == 0)
			return lk;
		if (lk->last_seen_ms < oldest_ts) {
			oldest_ts = lk->last_seen_ms;
			oldest_i = i;
		}
	}

	int idx = free_i >= 0 ? free_i : oldest_i;
	struct sw_air_link *lk = &a->links[idx];

	if (lk->used)
		a->evicted_links++;
	memset(lk, 0, sizeof(*lk));
	lk->used = 1;
	memcpy(lk->client_mac, client_mac, 6);
	memcpy(lk->ap_bssid, ap_bssid, 6);
	lk->first_seen_ms = now_ms;
	lk->last_seen_ms = now_ms;
	lk->rssi_last = -128;
	lk->rssi_client = -128;
	lk->rssi_ap = -128;
	return lk;
}

static void record_probe_locked(struct sw_airspace *a, const struct sw_wifi_frame *f,
				uint8_t ch, uint16_t freq_mhz)
{
	if (!mac_is_unicast_valid(f->sa))
		return;

	char ssid[36];

	copy_ssid_bounded(ssid, f->ssid, f->ssid_len);
	uint8_t is_wildcard = (f->ssid_len <= 0 || ssid[0] == '\0') ? 1u : 0u;

	a->probes_total++;
	if (!is_wildcard)
		a->probes_directed++;

	/* Update client entry for probing STA */
	struct sw_air_client *cl = find_or_alloc_client_locked(a, f->sa, f->ts_ms);

	cl->last_seen_ms = f->ts_ms;
	cl->band = (uint8_t)f->band;
	if (ch > 0)
		cl->channel = ch;
	if (freq_mhz > 0)
		cl->freq_mhz = freq_mhz;
	if (f->rssi_dbm != -128) {
		cl->rssi_last = f->rssi_dbm;
		if (cl->rssi_max == -128 || f->rssi_dbm > cl->rssi_max)
			cl->rssi_max = f->rssi_dbm;
	}
	cl->frames++;
	cl->probe_frames++;
	if (!is_wildcard)
		snprintf(cl->last_probe_ssid, sizeof(cl->last_probe_ssid), "%s", ssid);

	uint64_t wall = sw_wall_ms();

	/* Rate-limit / deduplicate matching (client_mac, wildcard, ssid) within 5s */
	for (int k = 0; k < a->probe_count; k++) {
		int idx = (a->probe_head - 1 - k + SW_AIR_MAX_PROBES) % SW_AIR_MAX_PROBES;
		struct sw_air_probe *p = &a->probes[idx];

		if (p->wildcard == is_wildcard &&
		    memcmp(p->client_mac, f->sa, 6) == 0 &&
		    strcmp(p->ssid, ssid) == 0 &&
		    f->ts_ms >= p->ts_ms &&
		    (f->ts_ms - p->ts_ms) < SW_AIR_PROBE_DEDUP_MS) {
			p->ts_ms = f->ts_ms;
			p->wall_ms = wall;
			p->band = (uint8_t)f->band;
			if (ch > 0)
				p->channel = ch;
			if (freq_mhz > 0)
				p->freq_mhz = freq_mhz;
			if (f->rssi_dbm != -128)
				p->rssi_dbm = f->rssi_dbm;
			p->count++;
			a->probes_deduped++;
			return;
		}
	}

	struct sw_air_probe *p = &a->probes[a->probe_head];

	memset(p, 0, sizeof(*p));
	p->seq = ++a->probe_seq;
	p->ts_ms = f->ts_ms;
	p->wall_ms = wall;
	p->band = (uint8_t)f->band;
	p->freq_mhz = freq_mhz;
	p->channel = ch;
	p->rssi_dbm = f->rssi_dbm;
	memcpy(p->client_mac, f->sa, 6);
	p->wildcard = is_wildcard;
	p->count = 1;
	snprintf(p->ssid, sizeof(p->ssid), "%s", ssid);

	a->probe_head = (a->probe_head + 1) % SW_AIR_MAX_PROBES;
	if (a->probe_count < SW_AIR_MAX_PROBES)
		a->probe_count++;
}

static void record_link_locked(struct sw_airspace *a, const struct sw_wifi_frame *f,
			       const uint8_t client_mac[6], const uint8_t ap_bssid[6],
			       uint8_t ch, uint16_t freq_mhz, int is_from_client, int is_data)
{
	if (!mac_is_unicast_valid(client_mac) || !mac_is_unicast_valid(ap_bssid))
		return;
	if (memcmp(client_mac, ap_bssid, 6) == 0)
		return;

	struct sw_air_ap *ap = find_or_alloc_ap_locked(a, ap_bssid, f->ts_ms);

	ap->last_seen_ms = f->ts_ms;
	ap->band = (uint8_t)f->band;
	if (ch > 0)
		ap->channel = ch;
	if (freq_mhz > 0)
		ap->freq_mhz = freq_mhz;
	ap->frames++;
	if (is_data)
		ap->data_frames++;
	/* Only update AP's RF RSSI when the AP itself is the transmitter */
	if (!is_from_client && f->rssi_dbm != -128) {
		ap->rssi_last = f->rssi_dbm;
		if (ap->rssi_max == -128 || f->rssi_dbm > ap->rssi_max)
			ap->rssi_max = f->rssi_dbm;
	}

	struct sw_air_client *cl = find_or_alloc_client_locked(a, client_mac, f->ts_ms);

	cl->last_seen_ms = f->ts_ms;
	cl->has_bssid = 1;
	memcpy(cl->last_bssid, ap_bssid, 6);
	cl->band = (uint8_t)f->band;
	if (ch > 0)
		cl->channel = ch;
	if (freq_mhz > 0)
		cl->freq_mhz = freq_mhz;
	cl->frames++;
	if (is_data)
		cl->data_frames++;
	/* Only update Client's RF RSSI when the Client itself is the transmitter */
	if (is_from_client && f->rssi_dbm != -128) {
		cl->rssi_last = f->rssi_dbm;
		if (cl->rssi_max == -128 || f->rssi_dbm > cl->rssi_max)
			cl->rssi_max = f->rssi_dbm;
	}

	struct sw_air_link *lk = find_or_alloc_link_locked(a, client_mac, ap_bssid, f->ts_ms);

	lk->last_seen_ms = f->ts_ms;
	lk->band = (uint8_t)f->band;
	if (ch > 0)
		lk->channel = ch;
	if (freq_mhz > 0)
		lk->freq_mhz = freq_mhz;
	if (is_from_client) {
		lk->tx_frames++;
		if (f->rssi_dbm != -128) {
			lk->rssi_client = f->rssi_dbm;
			lk->rssi_last = f->rssi_dbm;
		}
	} else {
		lk->rx_frames++;
		if (f->rssi_dbm != -128) {
			lk->rssi_ap = f->rssi_dbm;
			if (lk->rssi_client == -128)
				lk->rssi_last = f->rssi_dbm;
		}
	}
	if (is_data) {
		lk->data_frames++;
		lk->data_seen = 1;
	} else {
		lk->mgmt_frames++;
		lk->assoc_seen = 1;
	}
}

void sw_airspace_init_locked(struct sw_engine *e)
{
	if (!e)
		return;
	memset(&e->airspace, 0, sizeof(e->airspace));
	e->airspace.stale_ms = SW_AIR_DEFAULT_STALE_MS;
}

void sw_airspace_clear_locked(struct sw_engine *e)
{
	if (!e)
		return;
	uint64_t stale = e->airspace.stale_ms ? e->airspace.stale_ms : SW_AIR_DEFAULT_STALE_MS;

	memset(&e->airspace, 0, sizeof(e->airspace));
	e->airspace.stale_ms = stale;
}

void sw_airspace_set_stale_ms(struct sw_engine *e, uint64_t stale_ms)
{
	if (!e)
		return;
	pthread_mutex_lock(&e->lock);
	e->airspace.stale_ms = stale_ms ? stale_ms : SW_AIR_DEFAULT_STALE_MS;
	pthread_mutex_unlock(&e->lock);
}

void sw_airspace_tick_locked(struct sw_engine *e, uint64_t now_ms)
{
	if (!e)
		return;
	struct sw_airspace *a = &e->airspace;
	uint64_t stale = a->stale_ms ? a->stale_ms : SW_AIR_DEFAULT_STALE_MS;

	for (int i = 0; i < SW_AIR_MAX_LINKS; i++) {
		struct sw_air_link *lk = &a->links[i];

		if (lk->used && now_ms > lk->last_seen_ms && (now_ms - lk->last_seen_ms) >= stale) {
			lk->used = 0;
			a->evicted_links++;
		}
	}
	for (int i = 0; i < SW_AIR_MAX_CLIENTS; i++) {
		struct sw_air_client *cl = &a->clients[i];

		if (cl->used && now_ms > cl->last_seen_ms && (now_ms - cl->last_seen_ms) >= stale) {
			cl->used = 0;
			a->evicted_clients++;
		}
	}
	for (int i = 0; i < SW_AIR_MAX_APS; i++) {
		struct sw_air_ap *ap = &a->aps[i];

		if (ap->used && now_ms > ap->last_seen_ms && (now_ms - ap->last_seen_ms) >= stale) {
			ap->used = 0;
			a->evicted_aps++;
		}
	}
	for (int i = 0; i < SW_AIR_MAX_CHANNELS; i++) {
		struct sw_air_chan *c = &a->channels[i];

		if (c->used && now_ms > c->last_seen_ms && (now_ms - c->last_seen_ms) >= stale)
			c->used = 0;
	}
}

void sw_airspace_on_wifi_locked(struct sw_engine *e, const struct sw_wifi_frame *f)
{
	if (!e || !f || !is_wifi_band((uint8_t)f->band))
		return;

	struct sw_airspace *a = &e->airspace;
	uint8_t ch = f->channel ? f->channel : air_freq_to_chan(f->freq_mhz);
	uint16_t freq_mhz = f->freq_mhz ? f->freq_mhz : air_chan_to_freq((uint8_t)f->band, ch);

	a->total_frames++;
	if (f->frame_type == 0)
		a->mgmt_frames++;
	else if (f->frame_type == 2)
		a->data_frames++;
	else if (f->frame_type == 1)
		a->ctrl_frames++;

	/* 1. Per-channel tri-band activity & heatmap accounting */
	if (ch > 0) {
		struct sw_air_chan *c = find_or_alloc_chan_locked(a, (uint8_t)f->band, ch, freq_mhz, f->ts_ms);

		c->last_seen_ms = f->ts_ms;
		if (freq_mhz > 0)
			c->freq_mhz = freq_mhz;
		chan_advance_hist(c, f->ts_ms / 1000ull);
		sat_inc_u16(&c->hist_total[c->hist_head]);
		if (f->frame_type == 0) {
			c->mgmt_frames++;
			sat_inc_u16(&c->hist_mgmt[c->hist_head]);
		} else if (f->frame_type == 2) {
			c->data_frames++;
			sat_inc_u16(&c->hist_data[c->hist_head]);
		} else if (f->frame_type == 1) {
			c->ctrl_frames++;
			sat_inc_u16(&c->hist_ctrl[c->hist_head]);
		}
		if (f->rssi_dbm != -128) {
			c->rssi_last = f->rssi_dbm;
			if (c->rssi_peak == -128 || f->rssi_dbm > c->rssi_peak)
				c->rssi_peak = f->rssi_dbm;
			c->rssi_sum += f->rssi_dbm;
			c->rssi_count++;
		}
	}

	/* 2. Frame-type specific extraction (Probes, APs, Client<->AP Links) */
	if (f->frame_type == 0) {
		switch (f->subtype) {
		case 0x08: /* Beacon */
		case 0x05: { /* Probe Response */
			const uint8_t *ap_mac = mac_is_unicast_valid(f->bssid) ? f->bssid : f->sa;

			if (mac_is_unicast_valid(ap_mac)) {
				struct sw_air_ap *ap = find_or_alloc_ap_locked(a, ap_mac, f->ts_ms);

				ap->last_seen_ms = f->ts_ms;
				ap->band = (uint8_t)f->band;
				if (ch > 0)
					ap->channel = ch;
				if (freq_mhz > 0)
					ap->freq_mhz = freq_mhz;
				if (f->rssi_dbm != -128) {
					ap->rssi_last = f->rssi_dbm;
					if (ap->rssi_max == -128 || f->rssi_dbm > ap->rssi_max)
						ap->rssi_max = f->rssi_dbm;
				}
				if (f->ssid_len > 0 && f->ssid[0])
					copy_ssid_bounded(ap->ssid, f->ssid, f->ssid_len);
				if (f->sec_class != SW_SEC_UNKNOWN)
					ap->sec_class = (uint8_t)f->sec_class;
				ap->frames++;
				if (f->subtype == 0x08)
					ap->beacons++;
			}
			break;
		}
		case 0x04: /* Probe Request */
			record_probe_locked(a, f, ch, freq_mhz);
			break;
		case 0x00: /* Association Request: Client(SA) -> AP(BSSID/DA) */
		case 0x02: { /* Reassociation Request */
			const uint8_t *ap_mac = mac_is_unicast_valid(f->bssid) ? f->bssid : f->da;

			record_link_locked(a, f, f->sa, ap_mac, ch, freq_mhz, 1, 0);
			break;
		}
		case 0x01: /* Association Response: AP(BSSID/SA) -> Client(DA) */
		case 0x03: { /* Reassociation Response */
			const uint8_t *ap_mac = mac_is_unicast_valid(f->bssid) ? f->bssid : f->sa;

			record_link_locked(a, f, f->da, ap_mac, ch, freq_mhz, 0, 0);
			break;
		}
		case 0x0b: /* Authentication */
			if (mac_is_unicast_valid(f->bssid)) {
				if (memcmp(f->sa, f->bssid, 6) == 0)
					record_link_locked(a, f, f->da, f->bssid, ch, freq_mhz, 0, 0);
				else if (memcmp(f->da, f->bssid, 6) == 0)
					record_link_locked(a, f, f->sa, f->bssid, ch, freq_mhz, 1, 0);
			}
			break;
		default:
			break;
		}
	} else if (f->frame_type == 2) {
		/* IEEE 802.11 Data / QoS Data frames: respect ToDS / FromDS address roles strictly */
		int to_ds = (f->ds_flags & 0x01u) != 0;
		int from_ds = (f->ds_flags & 0x02u) != 0;

		if (to_ds && !from_ds) {
			/* Uplink (Client -> AP): Addr1(da)=BSSID, Addr2(sa)=Client */
			record_link_locked(a, f, f->sa, f->da, ch, freq_mhz, 1, 1);
		} else if (!to_ds && from_ds) {
			/* Downlink (AP -> Client): Addr1(da)=Client(DA), Addr2(sa)=BSSID */
			if (mac_is_unicast_valid(f->sa)) {
				if (mac_is_unicast_valid(f->da) && memcmp(f->da, f->sa, 6) != 0) {
					record_link_locked(a, f, f->da, f->sa, ch, freq_mhz, 0, 1);
				} else {
					/* Broadcast/multicast downlink from AP: update AP only, never create fake client */
					struct sw_air_ap *ap = find_or_alloc_ap_locked(a, f->sa, f->ts_ms);

					ap->last_seen_ms = f->ts_ms;
					ap->band = (uint8_t)f->band;
					if (ch > 0)
						ap->channel = ch;
					if (freq_mhz > 0)
						ap->freq_mhz = freq_mhz;
					ap->frames++;
					ap->data_frames++;
					if (f->rssi_dbm != -128) {
						ap->rssi_last = f->rssi_dbm;
						if (ap->rssi_max == -128 || f->rssi_dbm > ap->rssi_max)
							ap->rssi_max = f->rssi_dbm;
					}
				}
			}
		}
	}
}

void sw_airspace_summary_locked(const struct sw_engine *e, struct sw_air_summary *out)
{
	memset(out, 0, sizeof(*out));
	if (!e)
		return;
	const struct sw_airspace *a = &e->airspace;

	out->total_frames = a->total_frames;
	out->mgmt_frames = a->mgmt_frames;
	out->data_frames = a->data_frames;
	out->ctrl_frames = a->ctrl_frames;
	out->probes_total = a->probes_total;
	out->probes_directed = a->probes_directed;
	out->probes_ring = a->probe_count;
	out->evicted_aps = a->evicted_aps;
	out->evicted_clients = a->evicted_clients;
	out->evicted_links = a->evicted_links;

	for (int i = 0; i < SW_AIR_MAX_CHANNELS; i++) {
		if (!a->channels[i].used)
			continue;
		if (a->channels[i].band == SW_BAND_2G)
			out->channels_2g4++;
		else if (a->channels[i].band == SW_BAND_5G)
			out->channels_5g++;
		else if (a->channels[i].band == SW_BAND_6G)
			out->channels_6g++;
	}
	for (int i = 0; i < SW_AIR_MAX_APS; i++)
		if (a->aps[i].used)
			out->aps++;
	for (int i = 0; i < SW_AIR_MAX_CLIENTS; i++)
		if (a->clients[i].used)
			out->clients++;
	for (int i = 0; i < SW_AIR_MAX_LINKS; i++)
		if (a->links[i].used)
			out->links++;
}

/* ---- Airspace JSON Serializer ----------------------------------------------------------------- */

static const struct sw_air_ap *lookup_ap_locked(const struct sw_airspace *a, const uint8_t bssid[6])
{
	for (int i = 0; i < SW_AIR_MAX_APS; i++) {
		if (a->aps[i].used && memcmp(a->aps[i].bssid, bssid, 6) == 0)
			return &a->aps[i];
	}
	return NULL;
}

/* Roll back a partially-emitted JSON element if it would exhaust the reserved tail space
 * needed to close all remaining arrays and top-level object cleanly. */
static int sb_try_commit(struct sw_sb *sb, size_t mark, size_t tail_reserve, int *any_trunc)
{
	if (sb->truncated || sb->len + tail_reserve >= sb->cap) {
		sb->len = mark;
		if (sb->cap > 0 && mark < sb->cap)
			sb->buf[mark] = '\0';
		sb->truncated = 0;
		*any_trunc = 1;
		return 0;
	}
	return 1;
}

static void emit_band_channels_locked(struct sw_airspace *a, struct sw_sb *sb,
				      uint8_t band, uint64_t now_ms,
				      size_t tail_reserve, int *any_trunc)
{
	uint16_t idxs[SW_AIR_MAX_CHANNELS];
	int n = 0;

	for (int i = 0; i < SW_AIR_MAX_CHANNELS; i++) {
		if (a->channels[i].used && a->channels[i].band == band)
			idxs[n++] = (uint16_t)i;
	}
	/* Insertion sort ascending by channel number */
	for (int i = 1; i < n; i++) {
		uint16_t key = idxs[i];
		uint8_t kch = a->channels[key].channel;
		int j = i - 1;

		while (j >= 0 && a->channels[idxs[j]].channel > kch) {
			idxs[j + 1] = idxs[j];
			j--;
		}
		idxs[j + 1] = key;
	}

	uint64_t now_sec = now_ms / 1000ull;

	sw_sb_puts(sb, "[");
	for (int k = 0; k < n; k++) {
		size_t mark = sb->len;
		struct sw_air_chan *c = &a->channels[idxs[k]];

		if (now_sec > c->hist_sec)
			chan_advance_hist(c, now_sec);

		/* Count live APs and Clients currently on this (band, channel) */
		int ap_cnt = 0, cl_cnt = 0;

		for (int i = 0; i < SW_AIR_MAX_APS; i++) {
			if (a->aps[i].used && a->aps[i].band == band && a->aps[i].channel == c->channel)
				ap_cnt++;
		}
		for (int i = 0; i < SW_AIR_MAX_CLIENTS; i++) {
			if (a->clients[i].used && a->clients[i].band == band && a->clients[i].channel == c->channel)
				cl_cnt++;
		}

		/* Rolling 5-second frame rate window */
		uint32_t win_tot = 0, win_mgmt = 0, win_data = 0, win_ctrl = 0;

		for (unsigned w = 0; w < SW_AIR_RATE_WIN_S; w++) {
			int b = ((int)c->hist_head - (int)w + SW_AIR_HIST_BINS) % SW_AIR_HIST_BINS;

			win_tot += c->hist_total[b];
			win_mgmt += c->hist_mgmt[b];
			win_data += c->hist_data[b];
			win_ctrl += c->hist_ctrl[b];
		}
		uint64_t span_s = 1;

		if (now_ms > c->first_seen_ms)
			span_s = ((now_ms - c->first_seen_ms) / 1000ull) + 1ull;
		if (span_s > SW_AIR_RATE_WIN_S)
			span_s = SW_AIR_RATE_WIN_S;

		double denom = (double)span_s;
		double fps = (double)win_tot / denom;
		double mgmt_fps = (double)win_mgmt / denom;
		double data_fps = (double)win_data / denom;
		double ctrl_fps = (double)win_ctrl / denom;
		int rssi_avg = c->rssi_count > 0 ? (int)lround((double)c->rssi_sum / (double)c->rssi_count) : -128;
		double age_s = now_ms >= c->last_seen_ms ? (double)(now_ms - c->last_seen_ms) / 1000.0 : 0.0;
		uint64_t total_f = c->mgmt_frames + c->data_frames + c->ctrl_frames;

		if (k > 0)
			sw_sb_puts(sb, ",");
		sw_sb_printf(sb,
			     "{\"channel\":%u,\"freq_mhz\":%u,\"band\":\"%s\","
			     "\"frames\":%llu,\"mgmt\":%llu,\"data\":%llu,\"ctrl\":%llu,"
			     "\"fps\":%.1f,\"mgmt_fps\":%.1f,\"data_fps\":%.1f,\"ctrl_fps\":%.1f,"
			     "\"ap_count\":%d,\"client_count\":%d,"
			     "\"rssi_peak\":%d,\"rssi_avg\":%d,\"rssi_last\":%d,\"age_s\":%.1f,\"history\":[",
			     c->channel, c->freq_mhz, sw_band_name((enum sw_band)c->band),
			     (unsigned long long)total_f,
			     (unsigned long long)c->mgmt_frames,
			     (unsigned long long)c->data_frames,
			     (unsigned long long)c->ctrl_frames,
			     fps, mgmt_fps, data_fps, ctrl_fps,
			     ap_cnt, cl_cnt,
			     (int)c->rssi_peak, rssi_avg, (int)c->rssi_last, age_s);
		for (int h = 0; h < SW_AIR_HIST_BINS; h++) {
			int b = ((int)c->hist_head + 1 + h) % SW_AIR_HIST_BINS;

			if (h > 0)
				sw_sb_puts(sb, ",");
			sw_sb_printf(sb, "%u", (unsigned)c->hist_total[b]);
		}
		sw_sb_puts(sb, "]}");
		if (!sb_try_commit(sb, mark, tail_reserve, any_trunc))
			break;
	}
	sw_sb_puts(sb, "]");
}

void sw_json_airspace_at(struct sw_engine *e, struct sw_sb *sb, uint64_t now_ms)
{
	pthread_mutex_lock(&e->lock);
	sw_airspace_tick_locked(e, now_ms);

	struct sw_airspace *a = &e->airspace;
	struct sw_air_summary sum;

	sw_airspace_summary_locked(e, &sum);
	int wc = atomic_load(&e->wifi_connected);
	int any_trunc = 0;

	sw_sb_printf(sb,
		     "{\"wifi_connected\":%s,\"stale_timeout_s\":%llu,"
		     "\"summary\":{"
		     "\"total_frames\":%llu,\"mgmt_frames\":%llu,\"data_frames\":%llu,\"ctrl_frames\":%llu,"
		     "\"channels_2g4\":%d,\"channels_5g\":%d,\"channels_6g\":%d,"
		     "\"aps\":%d,\"clients\":%d,\"links\":%d,"
		     "\"probes_total\":%llu,\"probes_directed\":%llu,\"probes_ring\":%d,"
		     "\"evicted_aps\":%llu,\"evicted_clients\":%llu,\"evicted_links\":%llu},"
		     "\"channels\":{\"2g4\":",
		     wc ? "true" : "false",
		     (unsigned long long)(a->stale_ms / 1000ull),
		     (unsigned long long)sum.total_frames,
		     (unsigned long long)sum.mgmt_frames,
		     (unsigned long long)sum.data_frames,
		     (unsigned long long)sum.ctrl_frames,
		     sum.channels_2g4, sum.channels_5g, sum.channels_6g,
		     sum.aps, sum.clients, sum.links,
		     (unsigned long long)sum.probes_total,
		     (unsigned long long)sum.probes_directed,
		     sum.probes_ring,
		     (unsigned long long)sum.evicted_aps,
		     (unsigned long long)sum.evicted_clients,
		     (unsigned long long)sum.evicted_links);

	emit_band_channels_locked(a, sb, SW_BAND_2G, now_ms, 160u, &any_trunc);
	sw_sb_puts(sb, ",\"5g\":");
	emit_band_channels_locked(a, sb, SW_BAND_5G, now_ms, 144u, &any_trunc);
	sw_sb_puts(sb, ",\"6g\":");
	emit_band_channels_locked(a, sb, SW_BAND_6G, now_ms, 128u, &any_trunc);

	/* Probes ticker ring (newest first) */
	sw_sb_puts(sb, "},\"probes\":[");
	for (int k = 0; k < a->probe_count; k++) {
		size_t mark = sb->len;
		int idx = (a->probe_head - 1 - k + SW_AIR_MAX_PROBES) % SW_AIR_MAX_PROBES;
		const struct sw_air_probe *p = &a->probes[idx];
		char mac[18];

		sw_mac_str(p->client_mac, mac);
		double age_s = now_ms >= p->ts_ms ? (double)(now_ms - p->ts_ms) / 1000.0 : 0.0;

		if (k > 0)
			sw_sb_puts(sb, ",");
		sw_sb_printf(sb,
			     "{\"seq\":%llu,\"ts_ms\":%llu,\"age_s\":%.1f,"
			     "\"band\":\"%s\",\"freq_mhz\":%u,\"channel\":%u,"
			     "\"client_mac\":\"%s\",\"ssid\":",
			     (unsigned long long)p->seq,
			     (unsigned long long)p->wall_ms,
			     age_s,
			     sw_band_name((enum sw_band)p->band),
			     p->freq_mhz, p->channel, mac);
		sw_sb_put_json_str(sb, p->ssid);
		sw_sb_printf(sb, ",\"wildcard\":%s,\"rssi\":%d,\"count\":%u}",
			     p->wildcard ? "true" : "false", (int)p->rssi_dbm, p->count);
		if (!sb_try_commit(sb, mark, 112u, &any_trunc))
			break;
	}

	/* APs sorted by frame count descending */
	uint16_t ap_idx[SW_AIR_MAX_APS];
	int n_aps = 0;

	for (int i = 0; i < SW_AIR_MAX_APS; i++)
		if (a->aps[i].used)
			ap_idx[n_aps++] = (uint16_t)i;
	for (int i = 1; i < n_aps; i++) {
		uint16_t key = ap_idx[i];
		uint64_t kf = a->aps[key].frames;
		int j = i - 1;

		while (j >= 0 && a->aps[ap_idx[j]].frames < kf) {
			ap_idx[j + 1] = ap_idx[j];
			j--;
		}
		ap_idx[j + 1] = key;
	}

	sw_sb_puts(sb, "],\"aps\":[");
	for (int k = 0; k < n_aps; k++) {
		size_t mark = sb->len;
		const struct sw_air_ap *ap = &a->aps[ap_idx[k]];
		char bssid_s[18];
		int cl_cnt = 0;

		sw_mac_str(ap->bssid, bssid_s);
		for (int i = 0; i < SW_AIR_MAX_LINKS; i++) {
			if (a->links[i].used && memcmp(a->links[i].ap_bssid, ap->bssid, 6) == 0)
				cl_cnt++;
		}
		double age_s = now_ms >= ap->last_seen_ms ? (double)(now_ms - ap->last_seen_ms) / 1000.0 : 0.0;

		if (k > 0)
			sw_sb_puts(sb, ",");
		sw_sb_printf(sb, "{\"bssid\":\"%s\",\"ssid\":", bssid_s);
		sw_sb_put_json_str(sb, ap->ssid);
		sw_sb_printf(sb,
			     ",\"band\":\"%s\",\"freq_mhz\":%u,\"channel\":%u,"
			     "\"rssi\":%d,\"rssi_max\":%d,\"security\":\"%s\","
			     "\"frames\":%llu,\"beacons\":%llu,\"data_frames\":%llu,"
			     "\"client_count\":%d,\"age_s\":%.1f}",
			     sw_band_name((enum sw_band)ap->band), ap->freq_mhz, ap->channel,
			     (int)ap->rssi_last, (int)ap->rssi_max,
			     sw_sec_name((enum sw_sec_class)ap->sec_class),
			     (unsigned long long)ap->frames,
			     (unsigned long long)ap->beacons,
			     (unsigned long long)ap->data_frames,
			     cl_cnt, age_s);
		if (!sb_try_commit(sb, mark, 96u, &any_trunc))
			break;
	}

	/* Clients sorted by frame count descending */
	uint16_t cl_idx[SW_AIR_MAX_CLIENTS];
	int n_cls = 0;

	for (int i = 0; i < SW_AIR_MAX_CLIENTS; i++)
		if (a->clients[i].used)
			cl_idx[n_cls++] = (uint16_t)i;
	for (int i = 1; i < n_cls; i++) {
		uint16_t key = cl_idx[i];
		uint64_t kf = a->clients[key].frames;
		int j = i - 1;

		while (j >= 0 && a->clients[cl_idx[j]].frames < kf) {
			cl_idx[j + 1] = cl_idx[j];
			j--;
		}
		cl_idx[j + 1] = key;
	}

	sw_sb_puts(sb, "],\"clients\":[");
	for (int k = 0; k < n_cls; k++) {
		size_t mark = sb->len;
		const struct sw_air_client *cl = &a->clients[cl_idx[k]];
		char mac_s[18], bssid_s[18];

		sw_mac_str(cl->mac, mac_s);
		if (cl->has_bssid)
			sw_mac_str(cl->last_bssid, bssid_s);
		else
			bssid_s[0] = '\0';
		double age_s = now_ms >= cl->last_seen_ms ? (double)(now_ms - cl->last_seen_ms) / 1000.0 : 0.0;

		if (k > 0)
			sw_sb_puts(sb, ",");
		sw_sb_printf(sb,
			     "{\"mac\":\"%s\",\"bssid\":\"%s\",\"band\":\"%s\","
			     "\"freq_mhz\":%u,\"channel\":%u,\"rssi\":%d,\"rssi_max\":%d,"
			     "\"last_probe_ssid\":",
			     mac_s, bssid_s, sw_band_name((enum sw_band)cl->band),
			     cl->freq_mhz, cl->channel, (int)cl->rssi_last, (int)cl->rssi_max);
		sw_sb_put_json_str(sb, cl->last_probe_ssid);
		sw_sb_printf(sb,
			     ",\"frames\":%llu,\"probe_frames\":%llu,\"data_frames\":%llu,\"age_s\":%.1f}",
			     (unsigned long long)cl->frames,
			     (unsigned long long)cl->probe_frames,
			     (unsigned long long)cl->data_frames, age_s);
		if (!sb_try_commit(sb, mark, 80u, &any_trunc))
			break;
	}

	/* Client <-> AP links sorted by total_frames descending */
	uint16_t lk_idx[SW_AIR_MAX_LINKS];
	int n_lks = 0;

	for (int i = 0; i < SW_AIR_MAX_LINKS; i++)
		if (a->links[i].used)
			lk_idx[n_lks++] = (uint16_t)i;
	for (int i = 1; i < n_lks; i++) {
		uint16_t key = lk_idx[i];
		uint64_t kf = a->links[key].tx_frames + a->links[key].rx_frames;
		int j = i - 1;

		while (j >= 0 && (a->links[lk_idx[j]].tx_frames + a->links[lk_idx[j]].rx_frames) < kf) {
			lk_idx[j + 1] = lk_idx[j];
			j--;
		}
		lk_idx[j + 1] = key;
	}

	sw_sb_puts(sb, "],\"links\":[");
	for (int k = 0; k < n_lks; k++) {
		size_t mark = sb->len;
		const struct sw_air_link *lk = &a->links[lk_idx[k]];
		const struct sw_air_ap *ap = lookup_ap_locked(a, lk->ap_bssid);
		char cmac[18], amac[18];

		sw_mac_str(lk->client_mac, cmac);
		sw_mac_str(lk->ap_bssid, amac);
		uint64_t total_f = lk->tx_frames + lk->rx_frames;
		double age_s = now_ms >= lk->last_seen_ms ? (double)(now_ms - lk->last_seen_ms) / 1000.0 : 0.0;

		if (k > 0)
			sw_sb_puts(sb, ",");
		sw_sb_printf(sb, "{\"client_mac\":\"%s\",\"ap_bssid\":\"%s\",\"ap_ssid\":", cmac, amac);
		sw_sb_put_json_str(sb, ap ? ap->ssid : "");
		sw_sb_printf(sb,
			     ",\"band\":\"%s\",\"freq_mhz\":%u,\"channel\":%u,"
			     "\"tx_frames\":%llu,\"rx_frames\":%llu,\"total_frames\":%llu,"
			     "\"data_frames\":%llu,\"mgmt_frames\":%llu,"
			     "\"assoc_seen\":%s,\"data_seen\":%s,"
			     "\"rssi\":%d,\"rssi_client\":%d,\"rssi_ap\":%d,\"age_s\":%.1f}",
			     sw_band_name((enum sw_band)lk->band), lk->freq_mhz, lk->channel,
			     (unsigned long long)lk->tx_frames,
			     (unsigned long long)lk->rx_frames,
			     (unsigned long long)total_f,
			     (unsigned long long)lk->data_frames,
			     (unsigned long long)lk->mgmt_frames,
			     lk->assoc_seen ? "true" : "false",
			     lk->data_seen ? "true" : "false",
			     (int)lk->rssi_last, (int)lk->rssi_client, (int)lk->rssi_ap, age_s);
		if (!sb_try_commit(sb, mark, 48u, &any_trunc))
			break;
	}
	sw_sb_printf(sb, "],\"truncated\":%s}", any_trunc ? "true" : "false");
	if (any_trunc)
		sb->truncated = 1;
	pthread_mutex_unlock(&e->lock);
}

void sw_json_airspace(struct sw_engine *e, struct sw_sb *sb)
{
	sw_json_airspace_at(e, sb, sw_now_ms());
}
