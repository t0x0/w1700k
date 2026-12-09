// SPDX-License-Identifier: MIT
/*
 * Strict WireGuard configuration parser, validator, atomic 0600 writer,
 * JSON apply-config parser, and JSON status formatter.
 */
#define _GNU_SOURCE
#include "wg.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void wg_config_defaults(struct wg_config *cfg)
{
	if (!cfg)
		return;
	memset(cfg, 0, sizeof(*cfg));
	snprintf(cfg->ifname, sizeof(cfg->ifname), "wg0");
	cfg->mtu = 1420;
	cfg->persistent_keepalive = 25;
	cfg->forward_lan = 0;
	cfg->nat_lan = 1;
}

int wg_ifname_valid(const char *s)
{
	if (!s || !*s)
		return 0;
	size_t len = strlen(s);

	if (len >= WG_IFNAME_MAX)
		return 0;
	if (!isalpha((unsigned char)s[0]))
		return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char ch = (unsigned char)s[i];

		if (!isalnum(ch) && ch != '_' && ch != '-')
			return 0;
	}
	return 1;
}

int wg_parse_cidr(const char *s, struct wg_cidr *out)
{
	if (!s || !out)
		return -1;
	memset(out, 0, sizeof(*out));
	const char *slash = strchr(s, '/');

	if (!slash || slash == s || !isdigit((unsigned char)slash[1]))
		return -1;
	char ipbuf[64];
	size_t iplen = (size_t)(slash - s);

	if (iplen >= sizeof(ipbuf))
		return -1;
	memcpy(ipbuf, s, iplen);
	ipbuf[iplen] = '\0';

	char *end = NULL;
	long pfx = strtol(slash + 1, &end, 10);

	if (!end || *end != '\0' || pfx < 0)
		return -1;

	if (inet_pton(AF_INET, ipbuf, out->ip) == 1) {
		if (pfx > 32)
			return -1;
		out->family = AF_INET;
		out->prefix = (uint8_t)pfx;
		return 0;
	}
	if (inet_pton(AF_INET6, ipbuf, out->ip) == 1) {
		if (pfx > 128)
			return -1;
		out->family = AF_INET6;
		out->prefix = (uint8_t)pfx;
		return 0;
	}
	return -1;
}

int wg_parse_allowed_ips(const char *csv, struct wg_cidr *out, size_t max_out, size_t *count_out)
{
	if (count_out)
		*count_out = 0;
	if (!csv || !*csv)
		return 0;
	size_t cnt = 0;
	const char *p = csv;

	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == ',')
			p++;
		if (!*p)
			break;
		const char *st = p;

		while (*p && *p != ',' && *p != ' ' && *p != '\t')
			p++;
		size_t len = (size_t)(p - st);

		if (len == 0 || len >= 64)
			return -1;
		char tok[64];

		memcpy(tok, st, len);
		tok[len] = '\0';
		struct wg_cidr c;

		if (wg_parse_cidr(tok, &c) != 0)
			return -1;
		if (out && cnt < max_out)
			out[cnt] = c;
		cnt++;
		if (cnt > WG_ALLOWED_MAX)
			return -1;
	}
	if (count_out)
		*count_out = cnt;
	return 0;
}

int wg_parse_endpoint(const char *ep, char *host_out, size_t host_cap, uint16_t *port_out)
{
	if (!ep || !*ep || !host_out || host_cap < 2 || !port_out)
		return -1;
	const char *colon = NULL;
	const char *hs = ep;
	size_t hlen = 0;

	if (ep[0] == '[') {
		const char *rb = strchr(ep + 1, ']');

		if (!rb || rb[1] != ':')
			return -1;
		hs = ep + 1;
		hlen = (size_t)(rb - hs);
		colon = rb + 1;
	} else {
		colon = strrchr(ep, ':');
		if (!colon || colon == ep)
			return -1;
		/* Unbracketed IPv6 is invalid */
		if (strchr(ep, ':') != colon)
			return -1;
		hlen = (size_t)(colon - ep);
	}
	if (hlen == 0 || hlen >= host_cap)
		return -1;
	for (size_t i = 0; i < hlen; i++) {
		unsigned char c = (unsigned char)hs[i];

		if (!isalnum(c) && c != '.' && c != '-' && c != ':')
			return -1;
	}
	if (!isdigit((unsigned char)colon[1]))
		return -1;
	char *end = NULL;
	long port = strtol(colon + 1, &end, 10);

	if (!end || *end != '\0' || port < 1 || port > 65535)
		return -1;
	memcpy(host_out, hs, hlen);
	host_out[hlen] = '\0';
	*port_out = (uint16_t)port;
	return 0;
}

int wg_config_validate(const struct wg_config *cfg, int require_complete,
		       char *err, size_t err_cap)
{
	if (err && err_cap)
		err[0] = '\0';
	if (!cfg) {
		if (err && err_cap)
			snprintf(err, err_cap, "null config");
		return -1;
	}
	if (!wg_ifname_valid(cfg->ifname)) {
		if (err && err_cap)
			snprintf(err, err_cap, "invalid interface name");
		return -1;
	}
	if (cfg->listen_port < 0 || cfg->listen_port > 65535) {
		if (err && err_cap)
			snprintf(err, err_cap, "listen_port must be 0..65535");
		return -1;
	}
	if (cfg->mtu != 0 && (cfg->mtu < 1280 || cfg->mtu > 9000)) {
		if (err && err_cap)
			snprintf(err, err_cap, "mtu must be 0 or 1280..9000");
		return -1;
	}
	if (cfg->persistent_keepalive < 0 || cfg->persistent_keepalive > 65535) {
		if (err && err_cap)
			snprintf(err, err_cap, "persistent_keepalive must be 0..65535");
		return -1;
	}
	if (cfg->address[0]) {
		struct wg_cidr c;

		if (wg_parse_cidr(cfg->address, &c) != 0) {
			if (err && err_cap)
				snprintf(err, err_cap, "address must be valid IP/CIDR (e.g. 10.99.0.2/24)");
			return -1;
		}
	} else if (require_complete) {
		if (err && err_cap)
			snprintf(err, err_cap, "tunnel address (CIDR) is required");
		return -1;
	}
	uint8_t ktmp[WG_KEY_LEN];

	if (cfg->private_key[0]) {
		if (wg_b64_decode(cfg->private_key, ktmp) != 0) {
			if (err && err_cap)
				snprintf(err, err_cap, "private_key must be valid 44-char base64");
			return -1;
		}
		wg_secure_zero(ktmp, sizeof(ktmp));
	} else if (require_complete) {
		if (err && err_cap)
			snprintf(err, err_cap, "private_key is required");
		return -1;
	}
	if (cfg->peer_public_key[0]) {
		if (wg_b64_decode(cfg->peer_public_key, ktmp) != 0) {
			if (err && err_cap)
				snprintf(err, err_cap, "peer_public_key must be valid 44-char base64");
			return -1;
		}
		wg_secure_zero(ktmp, sizeof(ktmp));
	} else if (require_complete) {
		if (err && err_cap)
			snprintf(err, err_cap, "peer_public_key is required");
		return -1;
	}
	if (cfg->preshared_key[0]) {
		if (wg_b64_decode(cfg->preshared_key, ktmp) != 0) {
			if (err && err_cap)
				snprintf(err, err_cap, "preshared_key must be valid 44-char base64");
			return -1;
		}
		wg_secure_zero(ktmp, sizeof(ktmp));
	}
	if (cfg->endpoint[0]) {
		char host[128];
		uint16_t port = 0;

		if (wg_parse_endpoint(cfg->endpoint, host, sizeof(host), &port) != 0) {
			if (err && err_cap)
				snprintf(err, err_cap, "endpoint must be host:port or [ipv6]:port");
			return -1;
		}
	}
	size_t acnt = 0;

	if (wg_parse_allowed_ips(cfg->allowed_ips, NULL, 0, &acnt) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "allowed_ips must be comma-separated CIDRs");
		return -1;
	}
	if (require_complete && acnt == 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "at least one allowed_ips CIDR is required");
		return -1;
	}
	return 0;
}

static char *trim_ws(char *s)
{
	while (*s && isspace((unsigned char)*s))
		s++;
	size_t n = strlen(s);

	while (n > 0 && isspace((unsigned char)s[n - 1]))
		s[--n] = '\0';
	return s;
}

static void unquote(char *s)
{
	size_t n = strlen(s);

	if (n >= 2 && ((s[0] == '"' && s[n - 1] == '"') || (s[0] == '\'' && s[n - 1] == '\''))) {
		memmove(s, s + 1, n - 2);
		s[n - 2] = '\0';
	}
}

int wg_config_load(const char *path, struct wg_config *cfg, char *err, size_t err_cap)
{
	wg_config_defaults(cfg);
	if (err && err_cap)
		err[0] = '\0';
	if (!path || !*path)
		return 0;
	FILE *fp = fopen(path, "r");

	if (!fp) {
		if (errno == ENOENT)
			return 0;
		if (err && err_cap)
			snprintf(err, err_cap, "cannot open %s: %s", path, strerror(errno));
		return -1;
	}
	char line[1024];

	while (fgets(line, sizeof(line), fp)) {
		char *s = trim_ws(line);

		if (!*s || *s == '#')
			continue;
		char *eq = strchr(s, '=');

		if (!eq)
			continue;
		*eq = '\0';
		char *k = trim_ws(s);
		char *v = trim_ws(eq + 1);

		unquote(v);
		if (!strcmp(k, "WIREGUARD_ENABLE"))
			cfg->enabled = (atoi(v) != 0);
		else if (!strcmp(k, "WIREGUARD_IFACE") && *v)
			snprintf(cfg->ifname, sizeof(cfg->ifname), "%s", v);
		else if (!strcmp(k, "WIREGUARD_ADDRESS"))
			snprintf(cfg->address, sizeof(cfg->address), "%s", v);
		else if (!strcmp(k, "WIREGUARD_LISTEN_PORT"))
			cfg->listen_port = atoi(v);
		else if (!strcmp(k, "WIREGUARD_MTU"))
			cfg->mtu = atoi(v);
		else if (!strcmp(k, "WIREGUARD_PRIVATE_KEY"))
			snprintf(cfg->private_key, sizeof(cfg->private_key), "%s", v);
		else if (!strcmp(k, "WIREGUARD_PEER_PUBLIC_KEY"))
			snprintf(cfg->peer_public_key, sizeof(cfg->peer_public_key), "%s", v);
		else if (!strcmp(k, "WIREGUARD_PRESHARED_KEY"))
			snprintf(cfg->preshared_key, sizeof(cfg->preshared_key), "%s", v);
		else if (!strcmp(k, "WIREGUARD_ENDPOINT"))
			snprintf(cfg->endpoint, sizeof(cfg->endpoint), "%s", v);
		else if (!strcmp(k, "WIREGUARD_ALLOWED_IPS"))
			snprintf(cfg->allowed_ips, sizeof(cfg->allowed_ips), "%s", v);
		else if (!strcmp(k, "WIREGUARD_KEEPALIVE"))
			cfg->persistent_keepalive = atoi(v);
		else if (!strcmp(k, "WIREGUARD_FORWARD_LAN"))
			cfg->forward_lan = (atoi(v) != 0);
		else if (!strcmp(k, "WIREGUARD_NAT_LAN"))
			cfg->nat_lan = (atoi(v) != 0);
	}
	fclose(fp);
	wg_secure_zero(line, sizeof(line));
	return 0;
}

static int ensure_parent_dir(const char *path)
{
	char tmp[512];

	if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp))
		return -1;
	char *slash = strrchr(tmp, '/');

	if (!slash || slash == tmp)
		return 0;
	*slash = '\0';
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

int wg_config_save(const char *path, const struct wg_config *cfg, char *err, size_t err_cap)
{
	if (wg_config_validate(cfg, 0, err, err_cap) != 0)
		return -1;
	if (ensure_parent_dir(path) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "cannot create config directory");
		return -1;
	}
	char tmp[544];

	if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid()) >= (int)sizeof(tmp))
		return -1;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

	if (fd < 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "open %s failed: %s", tmp, strerror(errno));
		return -1;
	}
	(void)fchmod(fd, 0600);
	FILE *fp = fdopen(fd, "w");

	if (!fp) {
		close(fd);
		unlink(tmp);
		return -1;
	}
	fprintf(fp,
		"# SPDX-License-Identifier: MIT\n"
		"# W1700K WireGuard VPN configuration (managed by w1700k-wgd / Control Hub).\n"
		"WIREGUARD_ENABLE=%d\n"
		"WIREGUARD_IFACE='%s'\n"
		"WIREGUARD_ADDRESS='%s'\n"
		"WIREGUARD_LISTEN_PORT=%d\n"
		"WIREGUARD_MTU=%d\n"
		"WIREGUARD_PRIVATE_KEY='%s'\n"
		"WIREGUARD_PEER_PUBLIC_KEY='%s'\n"
		"WIREGUARD_PRESHARED_KEY='%s'\n"
		"WIREGUARD_ENDPOINT='%s'\n"
		"WIREGUARD_ALLOWED_IPS='%s'\n"
		"WIREGUARD_KEEPALIVE=%d\n"
		"WIREGUARD_FORWARD_LAN=%d\n"
		"WIREGUARD_NAT_LAN=%d\n",
		cfg->enabled ? 1 : 0,
		cfg->ifname,
		cfg->address,
		cfg->listen_port,
		cfg->mtu,
		cfg->private_key,
		cfg->peer_public_key,
		cfg->preshared_key,
		cfg->endpoint,
		cfg->allowed_ips,
		cfg->persistent_keepalive,
		cfg->forward_lan ? 1 : 0,
		cfg->nat_lan ? 1 : 0);
	int werr = (fflush(fp) != 0 || ferror(fp));
	int serr = (fsync(fileno(fp)) != 0 && errno != EINVAL && errno != EROFS);

	fclose(fp);
	if (werr || serr || rename(tmp, path) != 0) {
		unlink(tmp);
		if (err && err_cap)
			snprintf(err, err_cap, "failed writing %s", path);
		return -1;
	}
	return 0;
}

/* ---- Minimal strict JSON parser for POST /api/wireguard -------------------------------------- */

static const char *skip_ws(const char *p)
{
	while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
		p++;
	return p;
}

static const char *parse_json_str(const char *p, char *out, size_t cap)
{
	if (*p != '"')
		return NULL;
	p++;
	size_t n = 0;

	while (*p && *p != '"') {
		unsigned char ch = (unsigned char)*p++;

		if (ch < 0x20)
			return NULL;
		if (ch == '\\') {
			unsigned char e = (unsigned char)*p++;

			if (!e)
				return NULL;
			switch (e) {
			case '"': ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/': ch = '/'; break;
			default: return NULL;
			}
		}
		if (n + 1 >= cap)
			return NULL;
		out[n++] = (char)ch;
	}
	if (*p != '"')
		return NULL;
	out[n] = '\0';
	return p + 1;
}

static const char *parse_json_bool(const char *p, int *out)
{
	if (!strncmp(p, "true", 4) && !isalnum((unsigned char)p[4])) {
		*out = 1;
		return p + 4;
	}
	if (!strncmp(p, "false", 5) && !isalnum((unsigned char)p[5])) {
		*out = 0;
		return p + 5;
	}
	return NULL;
}

static const char *parse_json_int(const char *p, int *out)
{
	const char *st = p;

	if (*p == '-')
		p++;
	if (!isdigit((unsigned char)*p))
		return NULL;
	while (isdigit((unsigned char)*p))
		p++;
	char *end = NULL;
	long v = strtol(st, &end, 10);

	if (end != p || v < INT_MIN || v > INT_MAX)
		return NULL;
	*out = (int)v;
	return p;
}

int wg_config_apply_json(const char *json, size_t len, struct wg_config *cfg,
			 int *want_apply_out, int *want_persist_out,
			 char *err, size_t err_cap)
{
	if (want_apply_out)
		*want_apply_out = 0;
	if (want_persist_out)
		*want_persist_out = 1;
	if (err && err_cap)
		err[0] = '\0';
	if (!json || len == 0 || !cfg || memchr(json, '\0', len) != NULL) {
		if (err && err_cap)
			snprintf(err, err_cap, "invalid JSON body");
		return -1;
	}
	char *buf = malloc(len + 1);

	if (!buf)
		return -1;
	memcpy(buf, json, len);
	buf[len] = '\0';

	struct wg_config next = *cfg;
	const char *p = skip_ws(buf);
	int rc = -1;

	if (*p != '{') {
		if (err && err_cap)
			snprintf(err, err_cap, "expected JSON object");
		goto out;
	}
	p = skip_ws(p + 1);
	if (*p == '}') {
		p = skip_ws(p + 1);
		if (*p == '\0')
			rc = 0;
		goto out;
	}

	for (;;) {
		char key[64];

		p = parse_json_str(p, key, sizeof(key));
		if (!p) {
			if (err && err_cap)
				snprintf(err, err_cap, "invalid JSON key");
			goto out;
		}
		p = skip_ws(p);
		if (*p != ':') {
			if (err && err_cap)
				snprintf(err, err_cap, "expected ':'");
			goto out;
		}
		p = skip_ws(p + 1);

		if (!strcmp(key, "enabled")) {
			p = parse_json_bool(p, &next.enabled);
		} else if (!strcmp(key, "forward_lan")) {
			p = parse_json_bool(p, &next.forward_lan);
		} else if (!strcmp(key, "nat_lan")) {
			p = parse_json_bool(p, &next.nat_lan);
		} else if (!strcmp(key, "apply")) {
			int b = 0;

			p = parse_json_bool(p, &b);
			if (p && want_apply_out)
				*want_apply_out = b;
		} else if (!strcmp(key, "persist")) {
			int b = 1;

			p = parse_json_bool(p, &b);
			if (p && want_persist_out)
				*want_persist_out = b;
		} else if (!strcmp(key, "clear_preshared_key")) {
			int b = 0;

			p = parse_json_bool(p, &b);
			if (p && b)
				wg_secure_zero(next.preshared_key, sizeof(next.preshared_key));
		} else if (!strcmp(key, "clear_private_key")) {
			int b = 0;

			p = parse_json_bool(p, &b);
			if (p && b)
				wg_secure_zero(next.private_key, sizeof(next.private_key));
		} else if (!strcmp(key, "listen_port")) {
			p = parse_json_int(p, &next.listen_port);
		} else if (!strcmp(key, "mtu")) {
			p = parse_json_int(p, &next.mtu);
		} else if (!strcmp(key, "persistent_keepalive")) {
			p = parse_json_int(p, &next.persistent_keepalive);
		} else if (!strcmp(key, "interface")) {
			char v[WG_IFNAME_MAX];

			p = parse_json_str(p, v, sizeof(v));
			if (p && v[0])
				snprintf(next.ifname, sizeof(next.ifname), "%s", v);
		} else if (!strcmp(key, "address")) {
			p = parse_json_str(p, next.address, sizeof(next.address));
		} else if (!strcmp(key, "private_key")) {
			char v[WG_KEY_B64_LEN];

			p = parse_json_str(p, v, sizeof(v));
			/* Blank string keeps existing private key (unless clear_private_key=true) */
			if (p && v[0])
				snprintf(next.private_key, sizeof(next.private_key), "%s", v);
			wg_secure_zero(v, sizeof(v));
		} else if (!strcmp(key, "peer_public_key")) {
			p = parse_json_str(p, next.peer_public_key, sizeof(next.peer_public_key));
		} else if (!strcmp(key, "preshared_key")) {
			char v[WG_KEY_B64_LEN];

			p = parse_json_str(p, v, sizeof(v));
			if (p && v[0])
				snprintf(next.preshared_key, sizeof(next.preshared_key), "%s", v);
			wg_secure_zero(v, sizeof(v));
		} else if (!strcmp(key, "endpoint")) {
			p = parse_json_str(p, next.endpoint, sizeof(next.endpoint));
		} else if (!strcmp(key, "allowed_ips")) {
			p = parse_json_str(p, next.allowed_ips, sizeof(next.allowed_ips));
		} else {
			if (err && err_cap)
				snprintf(err, err_cap, "unknown key '%s'", key);
			goto out;
		}
		if (!p) {
			if (err && err_cap && !err[0])
				snprintf(err, err_cap, "invalid value for '%s'", key);
			goto out;
		}
		p = skip_ws(p);
		if (*p == '}') {
			p = skip_ws(p + 1);
			if (*p != '\0') {
				if (err && err_cap)
					snprintf(err, err_cap, "trailing data after JSON");
				goto out;
			}
			break;
		}
		if (*p != ',') {
			if (err && err_cap)
				snprintf(err, err_cap, "expected ',' or '}'");
			goto out;
		}
		p = skip_ws(p + 1);
	}

	if (wg_config_validate(&next, 0, err, err_cap) != 0)
		goto out;
	*cfg = next;
	rc = 0;

out:
	wg_secure_zero(&next, sizeof(next));
	wg_secure_zero(buf, len);
	free(buf);
	return rc;
}

/* ---- JSON status formatter ------------------------------------------------------------------- */

struct jsb {
	char *buf;
	size_t cap;
	size_t len;
};

static void jsb_puts(struct jsb *s, const char *str)
{
	size_t n = strlen(str);

	if (s->len + n >= s->cap)
		return;
	memcpy(s->buf + s->len, str, n);
	s->len += n;
	s->buf[s->len] = '\0';
}

static void jsb_printf(struct jsb *s, const char *fmt, ...)
{
	if (s->len + 1 >= s->cap)
		return;
	va_list ap;

	va_start(ap, fmt);
	int n = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);

	va_end(ap);
	if (n > 0) {
		size_t avail = s->cap - s->len - 1;

		s->len += ((size_t)n < avail) ? (size_t)n : avail;
	}
}

static void jsb_str(struct jsb *s, const char *v)
{
	jsb_puts(s, "\"");
	for (const unsigned char *p = (const unsigned char *)(v ? v : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			jsb_printf(s, "\\%c", *p);
		else if (*p >= 0x20 && *p < 0x7f)
			jsb_printf(s, "%c", *p);
	}
	jsb_puts(s, "\"");
}

size_t wg_format_status_json(const struct wg_config *cfg, const struct wg_live_status *live,
			     char *buf, size_t cap)
{
	struct jsb s = { .buf = buf, .cap = cap, .len = 0 };

	if (!buf || cap < 2)
		return 0;
	buf[0] = '\0';

	char pub[WG_KEY_B64_LEN] = "";

	if (cfg && cfg->private_key[0])
		(void)wg_derive_pubkey_b64(cfg->private_key, pub);

	char v_err[WG_ERR_MAX] = "";
	int configured = (cfg && wg_config_validate(cfg, 1, v_err, sizeof(v_err)) == 0);

	jsb_puts(&s, "{\"ok\":true,\"installed\":true");
	jsb_printf(&s, ",\"kernel_supported\":%s,\"active\":%s,\"configured\":%s",
		   (live && live->kernel_supported) ? "true" : "false",
		   (live && live->active) ? "true" : "false",
		   configured ? "true" : "false");
	jsb_printf(&s, ",\"enabled\":%s,\"interface\":", (cfg && cfg->enabled) ? "true" : "false");
	jsb_str(&s, cfg ? cfg->ifname : "wg0");
	jsb_puts(&s, ",\"address\":");
	jsb_str(&s, cfg ? cfg->address : "");
	jsb_printf(&s, ",\"listen_port\":%d,\"mtu\":%d",
		   cfg ? cfg->listen_port : 0, cfg ? cfg->mtu : 1420);
	jsb_printf(&s, ",\"has_private_key\":%s,\"public_key\":",
		   (cfg && cfg->private_key[0]) ? "true" : "false");
	jsb_str(&s, pub);
	jsb_puts(&s, ",\"peer_public_key\":");
	jsb_str(&s, cfg ? cfg->peer_public_key : "");
	jsb_printf(&s, ",\"has_preshared_key\":%s,\"endpoint\":",
		   (cfg && cfg->preshared_key[0]) ? "true" : "false");
	jsb_str(&s, cfg ? cfg->endpoint : "");
	jsb_puts(&s, ",\"allowed_ips\":");
	jsb_str(&s, cfg ? cfg->allowed_ips : "");
	jsb_printf(&s, ",\"persistent_keepalive\":%d,\"forward_lan\":%s,\"nat_lan\":%s",
		   cfg ? cfg->persistent_keepalive : 0,
		   (cfg && cfg->forward_lan) ? "true" : "false",
		   (cfg && cfg->nat_lan) ? "true" : "false");
	jsb_printf(&s, ",\"ip_forward_active\":%s,\"nat_supported\":%s,\"nat_active\":%s",
		   (live && live->ip_forward_active) ? "true" : "false",
		   (live && live->nat_supported) ? "true" : "false",
		   (live && live->nat_active) ? "true" : "false");

	jsb_puts(&s, ",\"live\":{");
	jsb_printf(&s, "\"listen_port\":%d,\"last_handshake_sec\":%llu,"
		       "\"rx_bytes\":%llu,\"tx_bytes\":%llu,\"endpoint\":",
		   live ? live->listen_port : 0,
		   (unsigned long long)(live ? live->last_handshake_sec : 0),
		   (unsigned long long)(live ? live->rx_bytes : 0),
		   (unsigned long long)(live ? live->tx_bytes : 0));
	jsb_str(&s, (live && live->endpoint[0]) ? live->endpoint : "");
	jsb_puts(&s, ",\"error\":");
	jsb_str(&s, (live && live->error[0]) ? live->error : "");
	jsb_puts(&s, "}}\n");
	return s.len;
}
