// SPDX-License-Identifier: MIT
/*
 * w1700k-meshd — Single-thread poll() Multi-Unit Mesh Coordination Daemon (T3-01).
 *
 * - Zero-config LAN UDP multicast + optional unicast static-peer discovery & gossip
 * - HMAC-SHA256 authenticated pairing & control with sliding-window replay defense
 * - Deterministic leader election & failover writing /run/w1700k-mesh/leader.state
 *   for w1700k-netd floating w1700k.local / w1700k ownership
 * - Leader-coordinated RF role partitioning respecting single /dev/w1700k-sdr owner
 * - Local HTTP/1.1 JSON API (127.0.0.1:57024) + /run/w1700k-mesh/state.json
 */
#define _GNU_SOURCE
#include "mesh.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HTTP_CLIENTS_MAX 16
#define HTTP_REQ_MAX 4096
#define STATE_JSON_CAP 32768
#define NET_STATE_BUF_CAP 8192
#define ROLE_TIMEOUT_MS 15000u

struct mesh_lan_iface {
	int ifindex;
	uint32_t ip_be;		/* network byte order */
	uint32_t mask_be;	/* network byte order */
	uint32_t bcast_be;	/* network byte order; 0 for /31 or /32 */
	unsigned flags;
	int mcast_joined;
};

struct static_peer {
	uint32_t ip;
	uint16_t port;
};

struct http_cli {
	int fd;
	char req[HTTP_REQ_MAX];
	size_t req_len;
	uint64_t start_ms;
	uint8_t *resp;
	size_t resp_len;
	size_t resp_sent;
	int sending;
};

struct role_job {
	int active;
	pid_t pid;
	uint64_t deadline_ms;
	char role[MESH_ROLE_MAX];
};

struct mesh_daemon {
	struct mesh_cluster cl;

	/* Paths & config */
	char conf_path[256];
	char run_dir[256];
	char override_file[320];
	char leader_file[320];
	char state_file[320];
	char key_file[320];
	char fallback_key_file[256];
	char net_state_file[256];
	char radio_state_file[256];
	char role_script[256];
	char http_port_file[256];
	char serial_file[256];

	char udp_bind[32];
	uint16_t udp_port;
	char mcast_addr[32];
	uint32_t mcast_ip;
	int use_mcast;
	int use_bcast;
	struct mesh_lan_iface lan_ifaces[MESH_MAX_LAN_IFACES];
	int lan_iface_count;
	int mcast_err_logged;

	char http_listen[32];
	uint16_t http_port;
	uint16_t http_bound_port;

	int explicit_node_id;
	int explicit_mac;
	int explicit_adv_ip;
	int explicit_trust;

	struct static_peer static_peers[MESH_MAX_STATIC_PEERS];
	int static_peer_count;

	/* Runtime handles */
	int udp_fd;
	int http_fd;
	struct http_cli clients[HTTP_CLIENTS_MAX];
	struct role_job rjob;

	uint64_t last_beacon_ms;
	uint64_t last_telemetry_ms;
	uint64_t last_state_write_ms;

	char state_buf[STATE_JSON_CAP];
	char net_buf[NET_STATE_BUF_CAP];
};

static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
	(void)sig;
	stopping = 1;
}

static uint64_t now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000ull + (uint64_t)t.tv_nsec / 1000000ull;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-meshd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static void ensure_dir(const char *path)
{
	if (!path || !path[0])
		return;
	if (mkdir(path, 0755) == 0 || errno == EEXIST)
		return;
	char tmp[320];

	snprintf(tmp, sizeof(tmp), "%s", path);
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, 0755);
			*p = '/';
		}
	}
	(void)mkdir(tmp, 0755);
}

/* ---- Minimal strict JSON field extractors ---------------------------------------------------- */

static const char *json_find_val(const char *body, const char *key)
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
			const char *after = e + 1;

			while (*after && isspace((unsigned char)*after))
				after++;
			if (depth == 1 && *after == ':' && (size_t)(e - s) == klen &&
			    memcmp(s, key, klen) == 0) {
				after++;
				while (*after && isspace((unsigned char)*after))
					after++;
				return after;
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

static int json_get_str(const char *body, const char *key, char *out, size_t cap)
{
	const char *p = json_find_val(body, key);

	if (!p || *p != '"' || cap == 0)
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"' && i + 1 < cap) {
		if (*p == '\\')
			return 0;
		out[i++] = *p++;
	}
	out[i] = '\0';
	return *p == '"';
}

static int json_get_bool(const char *body, const char *key, int *out)
{
	const char *p = json_find_val(body, key);

	if (!p || !out)
		return 0;
	if (strncmp(p, "true", 4) == 0 &&
	    (!p[4] || isspace((unsigned char)p[4]) || p[4] == ',' || p[4] == '}')) {
		*out = 1;
		return 1;
	}
	if (strncmp(p, "false", 5) == 0 &&
	    (!p[5] || isspace((unsigned char)p[5]) || p[5] == ',' || p[5] == '}')) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int json_get_i64(const char *body, const char *key, int64_t *out)
{
	const char *p = json_find_val(body, key);

	if (!p || !out)
		return 0;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
		return 0;
	*out = (int64_t)v;
	return 1;
}

/* ---- Key file loading & saving --------------------------------------------------------------- */

static int load_key_file(const char *path, uint8_t out[MESH_KEY_LEN])
{
	if (!path || !path[0])
		return -1;
	FILE *f = fopen(path, "rb");

	if (!f)
		return -1;
	char buf[128];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);

	fclose(f);
	buf[n] = '\0';
	while (n > 0 && isspace((unsigned char)buf[n - 1]))
		buf[--n] = '\0';
	char *p = buf;

	while (*p && isspace((unsigned char)*p))
		p++;
	return mesh_hex_decode(p, out, MESH_KEY_LEN);
}

static int save_key_file(const char *path, const uint8_t key[MESH_KEY_LEN])
{
	char hex[MESH_KEY_LEN * 2 + 2];

	mesh_hex_encode(key, MESH_KEY_LEN, hex, sizeof(hex));
	size_t l = strlen(hex);

	if (l + 2 <= sizeof(hex)) {
		hex[l] = '\n';
		hex[l + 1] = '\0';
	}
	int rc = mesh_write_file_atomic(path, hex, 0600);

	memset(hex, 0, sizeof(hex));
	return rc;
}

static void init_cluster_key(struct mesh_daemon *d)
{
	uint8_t key[MESH_KEY_LEN];

	if (load_key_file(d->key_file, key) == 0) {
		mesh_cluster_set_key(&d->cl, key);
		memset(key, 0, sizeof(key));
		return;
	}
	if (load_key_file("/durable/w1700k/mesh.key", key) == 0 ||
	    load_key_file(d->fallback_key_file, key) == 0) {
		mesh_cluster_set_key(&d->cl, key);
		(void)save_key_file(d->key_file, key);
		memset(key, 0, sizeof(key));
		return;
	}
	/* Standalone auto-generated 256-bit key so unpaired LAN traffic cannot inject commands */
	if (mesh_random_bytes(key, sizeof(key)) != 0) {
		/* Deterministic fallback only if /dev/urandom unavailable */
		uint64_t seed = now_ms() ^ ((uint64_t)getpid() << 32);

		mesh_sha256((const uint8_t *)&seed, sizeof(seed), key);
	}
	mesh_cluster_set_key(&d->cl, key);
	(void)save_key_file(d->key_file, key);
	memset(key, 0, sizeof(key));
}

/* ---- Local MAC, IP, uptime & active radio service telemetry ---------------------------------- */

static int parse_mac_str(const char *s, uint8_t out[6])
{
	unsigned b[6];

	if (!s || sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x",
			 &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
		return -1;
	for (int i = 0; i < 6; i++)
		out[i] = (uint8_t)b[i];
	return 0;
}

static int mac_is_valid_local(const uint8_t mac[6])
{
	if (mac[0] & 0x01u)
		return 0;
	return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
}

static int read_iface_mac_file(const char *ifname, uint8_t out[6])
{
	if (!ifname || !ifname[0] || strlen(ifname) > 64)
		return -1;
	char path[128], buf[32];
	int pn = snprintf(path, sizeof(path), "/sys/class/net/%.64s/address", ifname);

	if (pn < 0 || (size_t)pn >= sizeof(path))
		return -1;
	FILE *f = fopen(path, "r");

	if (!f)
		return -1;
	int ok = (fgets(buf, sizeof(buf), f) != NULL &&
		  parse_mac_str(buf, out) == 0 &&
		  mac_is_valid_local(out));

	fclose(f);
	return ok ? 0 : -1;
}

static int read_sysfs_mac(uint8_t out[6])
{
	static const char *const ifaces[] = { "eth1", "lan3", "eth2", "lan4", "eth0" };

	for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
		if (read_iface_mac_file(ifaces[i], out) == 0)
			return 0;
	}

	/* Fall back to scanning /sys/class/net for any non-loopback NIC */
	DIR *dir = opendir("/sys/class/net");

	if (dir) {
		struct dirent *de;

		while ((de = readdir(dir)) != NULL) {
			if (de->d_name[0] == '.' || strcmp(de->d_name, "lo") == 0)
				continue;
			if (read_iface_mac_file(de->d_name, out) == 0) {
				closedir(dir);
				return 0;
			}
		}
		closedir(dir);
	}

	/* Final fallback: random locally-administered unicast MAC (never static collision) */
	if (mesh_random_bytes(out, 6) != 0) {
		uint64_t seed[2] = { now_ms(), (uint64_t)getpid() };
		uint8_t hash[32];

		mesh_sha256((const uint8_t *)seed, sizeof(seed), hash);
		memcpy(out, hash, 6);
	}
	out[0] = (uint8_t)((out[0] & 0xfeu) | 0x02u);
	if (!mac_is_valid_local(out))
		out[5] = 0x01u;
	return 0;
}

/* Fallback for physical W1700K units: scan /proc/mtd for "calibration", open /dev/mtdXro
 * strictly O_RDONLY (zero NAND writes), read up to 2048 B (0x800), and parse serial_number=. */
static void read_mtd_calibration_serial(char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	const char *env_proc = getenv("W1700K_PROC_MTD");
	const char *env_dir = getenv("W1700K_MTD_DIR");
	const char *proc_mtd = (env_proc && env_proc[0]) ? env_proc : "/proc/mtd";
	const char *mtd_dir = (env_dir && env_dir[0]) ? env_dir : "/dev";
	FILE *f = fopen(proc_mtd, "r");

	if (!f)
		return;
	char line[256];
	char mtd_name[16] = "";

	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "mtd", 3) != 0 || !isdigit((unsigned char)line[3]))
			continue;
		const char *p = line + 3;

		while (isdigit((unsigned char)*p))
			p++;
		if (*p != ':' || (size_t)(p - line) >= sizeof(mtd_name))
			continue;
		const char *q = strchr(p, '"');

		if (!q)
			continue;
		size_t qlen = strlen(q);

		while (qlen > 0 && (q[qlen - 1] == '\n' || q[qlen - 1] == '\r' || q[qlen - 1] == ' '))
			qlen--;
		if (qlen == 13 && memcmp(q, "\"calibration\"", 13) == 0) {
			size_t nlen = (size_t)(p - line);

			memcpy(mtd_name, line, nlen);
			mtd_name[nlen] = '\0';
			break;
		}
	}
	fclose(f);
	if (!mtd_name[0])
		return;

	char dev_path[512];
	int dn = snprintf(dev_path, sizeof(dev_path), "%s/%sro", mtd_dir, mtd_name);

	if (dn <= 0 || (size_t)dn >= sizeof(dev_path))
		return;
	int fd = open(dev_path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return;
	uint8_t buf[2049];
	size_t total = 0;

	while (total < 2048u) {
		ssize_t r = read(fd, buf + total, 2048u - total);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (r == 0)
			break;
		total += (size_t)r;
	}
	close(fd);
	buf[total] = '\0';

	size_t i = 0;

	while (i < total) {
		while (i < total && (buf[i] == '\r' || buf[i] == '\n' || buf[i] == '\0' ||
				     buf[i] == ' ' || buf[i] == '\t' || buf[i] == 0xffu))
			i++;
		size_t ls = i;

		while (i < total && buf[i] != '\r' && buf[i] != '\n' &&
		       buf[i] != '\0' && buf[i] != 0xffu)
			i++;
		size_t llen = i - ls;

		if (llen > 14u && memcmp(buf + ls, "serial_number=", 14u) == 0) {
			char tmp[64];
			size_t vlen = llen - 14u;

			if (vlen >= sizeof(tmp))
				vlen = sizeof(tmp) - 1u;
			memcpy(tmp, buf + ls + 14u, vlen);
			tmp[vlen] = '\0';
			mesh_sanitize_serial(tmp, out, cap);
			if (out[0])
				return;
		}
	}
}

static void read_unit_serial(const char *path, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	if (path && path[0]) {
		FILE *f = fopen(path, "rb");

		if (f) {
			char raw[64];
			size_t n = fread(raw, 1, sizeof(raw) - 1, f);

			fclose(f);
			raw[n] = '\0';
			/* Device-tree string properties are NUL-terminated; mesh_sanitize_serial trims/sanitizes. */
			mesh_sanitize_serial(raw, out, cap);
			if (out[0])
				return;
		}
	}
	read_mtd_calibration_serial(out, cap);
}

static int ip_shares_online_peer_subnet(const struct mesh_daemon *d,
					uint32_t ip_ho, uint32_t mask_ho)
{
	if (!d || ip_ho == 0 || mask_ho == 0 || mask_ho == 0xffffffffu)
		return 0;
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->online || p->ip == 0)
			continue;
		if ((p->ip & mask_ho) == (ip_ho & mask_ho))
			return 1;
	}
	return 0;
}

static uint32_t prefix_to_mask_ho(int64_t prefix)
{
	if (prefix <= 0)
		return 0u;
	if (prefix >= 32)
		return 0xffffffffu;
	return ~((1u << (32u - (unsigned)prefix)) - 1u);
}

static int state_rank_for_own_ip(const char *st)
{
	if (!st || !st[0])
		return 5;
	if (strcmp(st, "dhcp") == 0)
		return 30;
	if (strcmp(st, "static") == 0)
		return 20;
	if (strcmp(st, "fallback") == 0)
		return 10;
	return 5;
}

/* Parse /run/w1700k-net/state.json "interfaces":[...] cleanly into best own_ip.
 * Returns 1 if a complete "interfaces" array was parsed (*best_ip_out may be 0 if all null),
 * or 0 if the file was unavailable or malformed. */
static int select_ip_from_net_state(struct mesh_daemon *d, uint32_t *best_ip_out)
{
	*best_ip_out = 0;
	if (!d->net_state_file[0])
		return 0;
	FILE *nf = fopen(d->net_state_file, "rb");

	if (!nf)
		return 0;
	size_t n = fread(d->net_buf, 1, sizeof(d->net_buf) - 1, nf);

	fclose(nf);
	d->net_buf[n] = '\0';

	const char *arr = json_find_val(d->net_buf, "interfaces");

	if (!arr || *arr != '[')
		return 0;

	const char *p = arr + 1;
	int best_score = -1;
	uint32_t best_ip = 0;
	int closed = 0;

	while (*p) {
		while (*p && (isspace((unsigned char)*p) || *p == ','))
			p++;
		if (*p == ']') {
			closed = 1;
			break;
		}
		if (*p != '{')
			break;

		/* Find matching '}' of this interface object respecting quoted strings */
		const char *obj_start = p;
		int depth = 0;
		int in_str = 0;

		while (*p) {
			if (in_str) {
				if (*p == '\\' && p[1])
					p += 2;
				else {
					if (*p == '"')
						in_str = 0;
					p++;
				}
				continue;
			}
			if (*p == '"') {
				in_str = 1;
			} else if (*p == '{') {
				depth++;
			} else if (*p == '}') {
				depth--;
				if (depth == 0) {
					p++;
					break;
				}
			}
			p++;
		}
		if (depth != 0)
			break;

		size_t obj_len = (size_t)(p - obj_start);

		if (obj_len >= 1024)
			continue;

		char obj[1024];

		memcpy(obj, obj_start, obj_len);
		obj[obj_len] = '\0';

		char ip_s[24] = "";
		char st_s[24] = "";
		int64_t prefix = 24;
		uint32_t ip = 0;

		if (!json_get_str(obj, "ip", ip_s, sizeof(ip_s)) ||
		    mesh_parse_ipv4(ip_s, &ip) != 0 ||
		    !mesh_ipv4_is_valid_unicast(ip))
			continue;

		(void)json_get_str(obj, "state", st_s, sizeof(st_s));
		(void)json_get_i64(obj, "prefix", &prefix);
		if (prefix < 1 || prefix > 32)
			prefix = 24;

		uint32_t mask_ho = prefix_to_mask_ho(prefix);
		int score = state_rank_for_own_ip(st_s);

		if (ip_shares_online_peer_subnet(d, ip, mask_ho))
			score += 100;
		if (score > best_score) {
			best_score = score;
			best_ip = ip;
		}
	}

	if (!closed)
		return 0;
	*best_ip_out = best_ip;
	return 1;
}

static uint32_t select_ip_from_lan_ifaces(const struct mesh_daemon *d)
{
	int best_score = -1;
	uint32_t best_ip = 0;

	for (int i = 0; i < d->lan_iface_count; i++) {
		uint32_t ip_ho = ntohl(d->lan_ifaces[i].ip_be);
		uint32_t mask_ho = ntohl(d->lan_ifaces[i].mask_be);

		if (!mesh_ipv4_is_valid_unicast(ip_ho))
			continue;
		int score = 0;

		if (ip_shares_online_peer_subnet(d, ip_ho, mask_ho))
			score += 100;
		if (!mesh_ipv4_is_fallback_lan(ip_ho) && (ip_ho & 0xffff0000u) != 0xa9fe0000u)
			score += 30;
		if (mesh_ipv4_is_private_lan(ip_ho))
			score += 10;
		if (score > best_score) {
			best_score = score;
			best_ip = ip_ho;
		}
	}
	return best_ip;
}

static int refresh_local_telemetry(struct mesh_daemon *d)
{
	int ip_changed = 0;

	/* Uptime */
	FILE *uf = fopen("/proc/uptime", "r");

	if (uf) {
		double up = 0.0;

		if (fscanf(uf, "%lf", &up) == 1 && up >= 0.0)
			d->cl.uptime_s = (uint32_t)up;
		fclose(uf);
	}

	/* Own IPv4 from /run/w1700k-net/state.json (falling back to lan_ifaces[])
	 * unless pinned via --advertise-ip */
	if (!d->explicit_adv_ip) {
		uint32_t best_ip = 0;
		int parsed = select_ip_from_net_state(d, &best_ip);

		if (!parsed)
			best_ip = select_ip_from_lan_ifaces(d);

		if (best_ip != d->cl.own_ip) {
			d->cl.own_ip = best_ip;
			if (d->cl.is_leader)
				d->cl.leader_ip = best_ip;
			d->cl.state_json_dirty = 1;
			ip_changed = 1;
		} else if (d->cl.is_leader && d->cl.leader_ip != d->cl.own_ip) {
			d->cl.leader_ip = d->cl.own_ip;
			d->cl.state_json_dirty = 1;
		}
	}

	/* Active radio service from /tmp/w1700k-state.json */
	if (d->radio_state_file[0]) {
		FILE *rf = fopen(d->radio_state_file, "rb");

		if (rf) {
			char rbuf[1024];
			size_t n = fread(rbuf, 1, sizeof(rbuf) - 1, rf);

			fclose(rf);
			rbuf[n] = '\0';
			char sess[MESH_ROLE_MAX] = "";

			if (json_get_str(rbuf, "session", sess, sizeof(sess)) && sess[0])
				snprintf(d->cl.active_svc, sizeof(d->cl.active_svc), "%s", sess);
		}
	}
	return ip_changed;
}

/* ---- Config & static peers parser ------------------------------------------------------------ */

static int add_static_peer_str(struct mesh_daemon *d, const char *spec)
{
	if (!spec || !spec[0] || d->static_peer_count >= MESH_MAX_STATIC_PEERS)
		return -1;
	char buf[64];

	snprintf(buf, sizeof(buf), "%s", spec);
	char *colon = strchr(buf, ':');
	uint16_t port = d->udp_port ? d->udp_port : MESH_UDP_PORT_DEFAULT;

	if (colon) {
		*colon = '\0';
		long p = strtol(colon + 1, NULL, 10);

		if (p <= 0 || p > 65535)
			return -1;
		port = (uint16_t)p;
	}
	uint32_t ip = 0;

	if (mesh_parse_ipv4(buf, &ip) != 0)
		return -1;
	d->static_peers[d->static_peer_count].ip = ip;
	d->static_peers[d->static_peer_count].port = port;
	d->static_peer_count++;
	return 0;
}

static void parse_peers_csv(struct mesh_daemon *d, const char *csv)
{
	if (!csv || !csv[0])
		return;
	char copy[512];

	snprintf(copy, sizeof(copy), "%s", csv);
	char *save = NULL;

	for (char *tok = strtok_r(copy, ", \t", &save); tok; tok = strtok_r(NULL, ", \t", &save))
		(void)add_static_peer_str(d, tok);
}

static void load_mesh_conf(struct mesh_daemon *d, const char *path)
{
	FILE *f = fopen(path, "r");

	if (!f)
		return;
	char line[256];

	while (fgets(line, sizeof(line), f)) {
		size_t n = strlen(line);

		while (n > 0 && isspace((unsigned char)line[n - 1]))
			line[--n] = '\0';
		char *p = line;

		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p || *p == '#')
			continue;
		char *eq = strchr(p, '=');

		if (!eq)
			continue;
		*eq = '\0';
		char *k = p;
		char *v = eq + 1;

		/* Strip optional quotes */
		size_t vn = strlen(v);

		if (vn >= 2 && ((v[0] == '"' && v[vn - 1] == '"') ||
				(v[0] == '\'' && v[vn - 1] == '\''))) {
			v[vn - 1] = '\0';
			v++;
		}
		if (strcmp(k, "MESH_TRUST") == 0) {
			if (strcmp(v, "open") == 0)
				d->cl.trust_mode = MESH_TRUST_OPEN;
			else if (strcmp(v, "paired") == 0)
				d->cl.trust_mode = MESH_TRUST_PAIRED;
		} else if (strcmp(k, "MESH_UDP_PORT") == 0) {
			long pv = strtol(v, NULL, 10);

			if (pv > 0 && pv <= 65535)
				d->udp_port = (uint16_t)pv;
		} else if (strcmp(k, "MESH_HTTP_PORT") == 0) {
			long pv = strtol(v, NULL, 10);

			if (pv >= 0 && pv <= 65535)
				d->http_port = (uint16_t)pv;
		} else if (strcmp(k, "MESH_MCAST_ADDR") == 0 && v[0]) {
			snprintf(d->mcast_addr, sizeof(d->mcast_addr), "%s", v);
		} else if (strcmp(k, "MESH_PEERS") == 0 && v[0]) {
			parse_peers_csv(d, v);
		} else if (strcmp(k, "MESH_PRIO") == 0) {
			long pr = strtol(v, NULL, 10);

			if (pr >= 1 && pr <= 65535)
				d->cl.base_prio = (uint16_t)pr;
		} else if (strcmp(k, "MESH_ALIAS") == 0 && v[0]) {
			snprintf(d->cl.floating_alias, sizeof(d->cl.floating_alias), "%.32s", v);
		} else if (strcmp(k, "MESH_BEACON_MS") == 0) {
			long ms = strtol(v, NULL, 10);

			if (ms >= 100 && ms <= 60000)
				d->cl.beacon_ms = (uint32_t)ms;
		} else if (strcmp(k, "MESH_LEASE_MS") == 0) {
			long ms = strtol(v, NULL, 10);

			if (ms >= 300 && ms <= 300000)
				d->cl.lease_ms = (uint32_t)ms;
		}
	}
	fclose(f);
}

/* ---- UDP networking -------------------------------------------------------------------------- */

static int is_loopback_bind(const struct mesh_daemon *d)
{
	uint32_t ip = 0;

	if (!d || !d->udp_bind[0])
		return 0;
	if (mesh_parse_ipv4(d->udp_bind, &ip) != 0)
		return 0;
	return (ip & 0xff000000u) == 0x7f000000u;
}

static void log_mcast_error_once(struct mesh_daemon *d, const char *op, int err)
{
	if (!d || err == ENOPROTOOPT || d->mcast_err_logged)
		return;
	say("warning: multicast %s failed (%s); continuing with broadcast/unicast",
	    op, strerror(err));
	d->mcast_err_logged = 1;
}

static int open_udp_socket(struct mesh_daemon *d)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
	setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
	if (d->use_bcast)
		setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
	setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(d->udp_port);
	if (inet_pton(AF_INET, d->udp_bind, &sa.sin_addr) != 1)
		sa.sin_addr.s_addr = htonl(INADDR_ANY);

	if (bind(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
		close(fd);
		return -1;
	}

	/* Read back bound port if ephemeral */
	socklen_t slen = sizeof(sa);

	if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0) {
		d->udp_port = ntohs(sa.sin_port);
		d->cl.mesh_port = d->udp_port;
	}

	if (d->use_mcast && d->mcast_ip != 0 && !is_loopback_bind(d)) {
		unsigned char ttl = 1;
		unsigned char loop = 1;

		if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) != 0)
			log_mcast_error_once(d, "IP_MULTICAST_TTL", errno);
		if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) != 0)
			log_mcast_error_once(d, "IP_MULTICAST_LOOP", errno);
	}
	return fd;
}

static void send_udp_to(struct mesh_daemon *d, uint32_t ip, uint16_t port,
			const uint8_t raw[MESH_PACKET_SIZE])
{
	if (d->udp_fd < 0 || ip == 0 || port == 0)
		return;
	struct sockaddr_in dst;

	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons(port);
	dst.sin_addr.s_addr = htonl(ip);
	(void)sendto(d->udp_fd, raw, MESH_PACKET_SIZE, MSG_NOSIGNAL,
		     (const struct sockaddr *)&dst, sizeof(dst));
}

static int send_udp_if(struct mesh_daemon *d, int ifindex, uint32_t src_ip_be,
		       uint32_t dst_ip_ho, uint16_t port,
		       const uint8_t *raw, size_t raw_len)
{
	if (!d || d->udp_fd < 0 || ifindex <= 0 || dst_ip_ho == 0 || port == 0 ||
	    !raw || raw_len == 0)
		return -1;

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(dst_ip_ho);

	struct iovec iov = { .iov_base = (void *)raw, .iov_len = raw_len };
	union {
		struct cmsghdr align;
		uint8_t buf[CMSG_SPACE(sizeof(struct in_pktinfo))];
	} ctrl;
	struct msghdr msg;

	memset(&msg, 0, sizeof(msg));
	memset(&ctrl, 0, sizeof(ctrl));
	msg.msg_name = &sa;
	msg.msg_namelen = sizeof(sa);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = ctrl.buf;
	msg.msg_controllen = sizeof(ctrl.buf);

	struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);

	cm->cmsg_level = IPPROTO_IP;
	cm->cmsg_type = IP_PKTINFO;
	cm->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));

	struct in_pktinfo pi;

	memset(&pi, 0, sizeof(pi));
	pi.ipi_ifindex = ifindex;
	pi.ipi_spec_dst.s_addr = src_ip_be;
	memcpy(CMSG_DATA(cm), &pi, sizeof(pi));

	ssize_t n = sendmsg(d->udp_fd, &msg, MSG_NOSIGNAL);

	return (n == (ssize_t)raw_len) ? 0 : -1;
}

static int lan_ifaces_has_mcast_ifindex(const struct mesh_lan_iface *arr, int n, int ifindex)
{
	for (int i = 0; i < n; i++) {
		if (arr[i].ifindex == ifindex && (arr[i].flags & IFF_MULTICAST))
			return 1;
	}
	return 0;
}

static int lan_ifaces_was_mcast_joined(const struct mesh_lan_iface *arr, int n, int ifindex)
{
	for (int i = 0; i < n; i++) {
		if (arr[i].ifindex == ifindex && arr[i].mcast_joined)
			return 1;
	}
	return 0;
}

/* Enumerate all active non-loopback AF_INET interfaces (eth1, eth2, lan3, lan4, br-lan, ...),
 * maintain leak-free per-ifindex multicast memberships via struct ip_mreqn, sync local subnets
 * into d->cl for same-subnet open-trust checks, and return 1 if any new interface/IP appeared. */
static int refresh_lan_ifaces(struct mesh_daemon *d)
{
	if (!d || is_loopback_bind(d))
		return 0;

	struct ifaddrs *ifaddr = NULL;

	if (getifaddrs(&ifaddr) != 0 || !ifaddr)
		return 0;

	struct mesh_lan_iface next[MESH_MAX_LAN_IFACES];
	int next_count = 0;

	for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
		if (!ifa->ifa_name || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
			continue;
		if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
			continue;

		const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
		uint32_t ip_be = sin->sin_addr.s_addr;
		uint32_t ip_ho = ntohl(ip_be);

		if (!mesh_ipv4_is_valid_unicast(ip_ho) || (ip_ho & 0xff000000u) == 0x7f000000u)
			continue;

		int ifindex = (int)if_nametoindex(ifa->ifa_name);

		if (ifindex <= 0)
			continue;

		uint32_t mask_be = 0;

		if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET)
			mask_be = ((const struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr;
		uint32_t mask_ho = ntohl(mask_be);

		/* Compute subnet directed broadcast; skip /31, /32, and P2P links */
		uint32_t bcast_be = 0;

		if (!(ifa->ifa_flags & IFF_POINTOPOINT) &&
		    mask_ho != 0xfffffffeu && mask_ho != 0xffffffffu) {
			if ((ifa->ifa_flags & IFF_BROADCAST) &&
			    ifa->ifa_broadaddr && ifa->ifa_broadaddr->sa_family == AF_INET) {
				uint32_t b_be = ((const struct sockaddr_in *)ifa->ifa_broadaddr)->sin_addr.s_addr;
				uint32_t b_ho = ntohl(b_be);

				if (b_ho != 0 && b_ho != 0xffffffffu && b_ho != ip_ho)
					bcast_be = b_be;
			}
			if (bcast_be == 0 && mask_ho != 0)
				bcast_be = ip_be | ~mask_be;
		}

		int dup = 0;

		for (int j = 0; j < next_count; j++) {
			if (next[j].ifindex == ifindex && next[j].ip_be == ip_be) {
				dup = 1;
				break;
			}
		}
		if (dup || next_count >= MESH_MAX_LAN_IFACES)
			continue;

		struct mesh_lan_iface entry;

		memset(&entry, 0, sizeof(entry));
		entry.ifindex = ifindex;
		entry.ip_be = ip_be;
		entry.mask_be = mask_be;
		entry.bcast_be = bcast_be;
		entry.flags = ifa->ifa_flags;
		entry.mcast_joined = 0;

		/* Keep non-link-local primary IPs ahead of 169.254/16 aliases for the same ifindex */
		int is_ll = ((ip_ho & 0xffff0000u) == 0xa9fe0000u);
		int insert_at = next_count;

		if (!is_ll) {
			for (int j = 0; j < next_count; j++) {
				if (next[j].ifindex == ifindex &&
				    ((ntohl(next[j].ip_be) & 0xffff0000u) == 0xa9fe0000u)) {
					insert_at = j;
					break;
				}
			}
		}
		if (insert_at < next_count)
			memmove(&next[insert_at + 1], &next[insert_at],
				(size_t)(next_count - insert_at) * sizeof(next[0]));
		next[insert_at] = entry;
		next_count++;
	}
	freeifaddrs(ifaddr);

	/* Drop multicast memberships for removed ifindexes (deduplicated per ifindex) */
	if (d->udp_fd >= 0 && d->use_mcast && d->mcast_ip != 0) {
		int dropped[MESH_MAX_LAN_IFACES];
		int dropped_n = 0;

		for (int i = 0; i < d->lan_iface_count; i++) {
			const struct mesh_lan_iface *old = &d->lan_ifaces[i];

			if (!old->mcast_joined)
				continue;
			if (lan_ifaces_has_mcast_ifindex(next, next_count, old->ifindex))
				continue;
			int already = 0;

			for (int j = 0; j < dropped_n; j++) {
				if (dropped[j] == old->ifindex) {
					already = 1;
					break;
				}
			}
			if (already)
				continue;
			struct ip_mreqn mreq;

			memset(&mreq, 0, sizeof(mreq));
			mreq.imr_multiaddr.s_addr = htonl(d->mcast_ip);
			mreq.imr_address.s_addr = htonl(INADDR_ANY);
			mreq.imr_ifindex = old->ifindex;
			(void)setsockopt(d->udp_fd, IPPROTO_IP, IP_DROP_MEMBERSHIP,
					 &mreq, sizeof(mreq));
			if (dropped_n < MESH_MAX_LAN_IFACES)
				dropped[dropped_n++] = old->ifindex;
		}

		/* Join multicast only for newly appearing ifindexes via struct ip_mreqn */
		for (int i = 0; i < next_count; i++) {
			struct mesh_lan_iface *cur = &next[i];

			if (!(cur->flags & IFF_MULTICAST))
				continue;
			if (lan_ifaces_was_mcast_joined(d->lan_ifaces, d->lan_iface_count, cur->ifindex) ||
			    lan_ifaces_was_mcast_joined(next, i, cur->ifindex)) {
				cur->mcast_joined = 1;
				continue;
			}
			struct ip_mreqn mreq;

			memset(&mreq, 0, sizeof(mreq));
			mreq.imr_multiaddr.s_addr = htonl(d->mcast_ip);
			mreq.imr_address.s_addr = htonl(INADDR_ANY);
			mreq.imr_ifindex = cur->ifindex;
			if (setsockopt(d->udp_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP,
				       &mreq, sizeof(mreq)) == 0 ||
			    errno == EADDRINUSE) {
				cur->mcast_joined = 1;
			} else {
				log_mcast_error_once(d, "IP_ADD_MEMBERSHIP", errno);
			}
		}
	}

	/* Detect whether any new (ifindex, ip_be) appeared (e.g., DHCP lease after slow PHY link-up) */
	int new_iface_or_ip = 0;

	for (int i = 0; i < next_count; i++) {
		int seen = 0;

		for (int j = 0; j < d->lan_iface_count; j++) {
			if (d->lan_ifaces[j].ifindex == next[i].ifindex &&
			    d->lan_ifaces[j].ip_be == next[i].ip_be) {
				seen = 1;
				break;
			}
		}
		if (!seen) {
			new_iface_or_ip = 1;
			break;
		}
	}

	if (next_count > 0)
		memcpy(d->lan_ifaces, next, (size_t)next_count * sizeof(next[0]));
	d->lan_iface_count = next_count;

	/* Sync active local LAN subnets into cluster state for open-trust same-subnet check */
	struct mesh_local_subnet subs[MESH_MAX_LAN_IFACES];
	int sub_count = 0;

	for (int i = 0; i < next_count; i++) {
		uint32_t mask_ho = ntohl(next[i].mask_be);

		if (mask_ho == 0 || mask_ho == 0xffffffffu)
			continue;
		subs[sub_count].ip = ntohl(next[i].ip_be);
		subs[sub_count].mask = mask_ho;
		sub_count++;
	}
	mesh_cluster_set_local_subnets(&d->cl, subs, sub_count);

	return new_iface_or_ip;
}

static void broadcast_packet(struct mesh_daemon *d, const struct mesh_packet *pkt)
{
	uint8_t raw[MESH_PACKET_SIZE];

	if (mesh_packet_encode(pkt, d->cl.has_key ? d->cl.key : NULL,
			       d->cl.has_key, raw) != 0)
		return;

	int mcast_sent_if[MESH_MAX_LAN_IFACES];
	int mcast_sent_n = 0;
	int lim_bcast_sent_if[MESH_MAX_LAN_IFACES];
	int lim_bcast_sent_n = 0;

	if (d->lan_iface_count > 0) {
		for (int i = 0; i < d->lan_iface_count; i++) {
			const struct mesh_lan_iface *lif = &d->lan_ifaces[i];

			/* 1. Per-interface Multicast via struct ip_mreqn (quiet on CONFIG_IP_MULTICAST=n) */
			if (d->use_mcast && d->mcast_ip != 0 && (lif->flags & IFF_MULTICAST)) {
				int already = 0;

				for (int j = 0; j < mcast_sent_n; j++) {
					if (mcast_sent_if[j] == lif->ifindex) {
						already = 1;
						break;
					}
				}
				if (!already) {
					struct ip_mreqn mreq;

					memset(&mreq, 0, sizeof(mreq));
					mreq.imr_ifindex = lif->ifindex;
					mreq.imr_address.s_addr = lif->ip_be;
					if (setsockopt(d->udp_fd, IPPROTO_IP, IP_MULTICAST_IF,
						       &mreq, sizeof(mreq)) == 0) {
						send_udp_to(d, d->mcast_ip, d->udp_port, raw);
					} else {
						log_mcast_error_once(d, "IP_MULTICAST_IF", errno);
					}
					if (mcast_sent_n < MESH_MAX_LAN_IFACES)
						mcast_sent_if[mcast_sent_n++] = lif->ifindex;
				}
			}

			/* 2. Per-interface Subnet Directed Broadcast via IP_PKTINFO */
			if (d->use_bcast && lif->bcast_be != 0) {
				(void)send_udp_if(d, lif->ifindex, lif->ip_be,
						  ntohl(lif->bcast_be), d->udp_port,
						  raw, sizeof(raw));
			}

			/* 3. Per-interface Limited Broadcast (255.255.255.255) via IP_PKTINFO */
			if (d->use_bcast && (lif->flags & IFF_BROADCAST)) {
				int already = 0;

				for (int j = 0; j < lim_bcast_sent_n; j++) {
					if (lim_bcast_sent_if[j] == lif->ifindex) {
						already = 1;
						break;
					}
				}
				if (!already) {
					(void)send_udp_if(d, lif->ifindex, lif->ip_be,
							  0xffffffffu, d->udp_port,
							  raw, sizeof(raw));
					if (lim_bcast_sent_n < MESH_MAX_LAN_IFACES)
						lim_bcast_sent_if[lim_bcast_sent_n++] = lif->ifindex;
				}
			}
		}
	} else if (d->use_mcast && d->mcast_ip != 0 && !is_loopback_bind(d)) {
		send_udp_to(d, d->mcast_ip, d->udp_port, raw);
	}

	for (int i = 0; i < d->static_peer_count; i++)
		send_udp_to(d, d->static_peers[i].ip, d->static_peers[i].port, raw);

	/* Also unicast to any discovered peer whose ip:port isn't already in static_peers */
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->online || p->ip == 0 || p->mesh_port == 0)
			continue;
		int dup = 0;

		for (int j = 0; j < d->static_peer_count; j++) {
			if (d->static_peers[j].ip == p->ip &&
			    d->static_peers[j].port == p->mesh_port) {
				dup = 1;
				break;
			}
		}
		if (!dup)
			send_udp_to(d, p->ip, p->mesh_port, raw);
	}
}

static void send_beacon(struct mesh_daemon *d, uint64_t now)
{
	struct mesh_packet pkt;

	mesh_cluster_build_beacon(&d->cl, now, &pkt);
	broadcast_packet(d, &pkt);
	d->last_beacon_ms = now;
}

static void dispatch_pending_peer_roles(struct mesh_daemon *d, uint64_t now)
{
	if (!d->cl.is_leader || (!d->cl.has_key && d->cl.trust_mode != MESH_TRUST_OPEN))
		return;
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->paired || !p->online || !p->desired_role[0])
			continue;
		if (strcmp(p->assigned_role, p->desired_role) == 0) {
			p->desired_role[0] = '\0';
			continue;
		}
		if (p->desired_role_sent_ms == 0 || now >= p->desired_role_sent_ms + 1000u) {
			struct mesh_packet pkt;
			uint8_t raw[MESH_PACKET_SIZE];

			if (mesh_cluster_build_role_assign(&d->cl, p->node_id, p->desired_role, &pkt) == 0 &&
			    mesh_packet_encode(&pkt, d->cl.has_key ? d->cl.key : NULL,
					       d->cl.has_key, raw) == 0) {
				send_udp_to(d, p->ip, p->mesh_port ? p->mesh_port : d->udp_port, raw);
				p->desired_role_sent_ms = now;
			}
		}
	}
}

static void handle_udp_rx(struct mesh_daemon *d, uint64_t now)
{
	uint8_t buf[256];

	for (;;) {
		struct sockaddr_in src;
		socklen_t slen = sizeof(src);
		ssize_t n = recvfrom(d->udp_fd, buf, sizeof(buf), 0,
				     (struct sockaddr *)&src, &slen);

		if (n <= 0)
			break;
		if ((size_t)n != MESH_PACKET_SIZE && (size_t)n != MESH_PACKET_V1_SIZE)
			continue;
		uint32_t src_ip = ntohl(src.sin_addr.s_addr);
		uint16_t src_port = ntohs(src.sin_port);
		int was_leader = d->cl.is_leader;
		int want_ack = 0;
		struct mesh_packet ack;

		(void)mesh_cluster_on_packet(&d->cl, buf, (size_t)n, src_ip, src_port,
					     now, &want_ack, &ack);
		if (!was_leader && d->cl.is_leader)
			send_beacon(d, now);
		if (want_ack && (d->cl.has_key || d->cl.trust_mode == MESH_TRUST_OPEN)) {
			uint8_t raw_ack[MESH_PACKET_SIZE];

			if (mesh_packet_encode(&ack, d->cl.has_key ? d->cl.key : NULL,
					       d->cl.has_key, raw_ack) == 0)
				send_udp_to(d, src_ip, src_port, raw_ack);
		}
	}
}

/* ---- Non-blocking local role apply job (fork/execv) ------------------------------------------ */

static void start_role_job(struct mesh_daemon *d, const char *role, uint64_t now)
{
	if (!role || !mesh_role_valid(role))
		return;
	snprintf(d->cl.active_svc, sizeof(d->cl.active_svc), "%s", role);
	d->cl.state_json_dirty = 1;

	if (!d->role_script[0] || access(d->role_script, X_OK) != 0)
		return;
	if (d->rjob.active)
		return;

	pid_t pid = fork();

	if (pid < 0)
		return;
	if (pid == 0) {
		setpgid(0, 0);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		int dn = open("/dev/null", O_RDWR);

		if (dn >= 0) {
			dup2(dn, STDIN_FILENO);
			dup2(dn, STDOUT_FILENO);
			dup2(dn, STDERR_FILENO);
			if (dn > 2)
				close(dn);
		}
		char *argv[4] = { d->role_script, "apply-role", (char *)role, NULL };

		execv(d->role_script, argv);
		_exit(127);
	}
	(void)setpgid(pid, pid);
	d->rjob.active = 1;
	d->rjob.pid = pid;
	d->rjob.deadline_ms = now + ROLE_TIMEOUT_MS;
	snprintf(d->rjob.role, sizeof(d->rjob.role), "%s", role);
}

static void step_role_job(struct mesh_daemon *d, uint64_t now)
{
	if (!d->rjob.active) {
		if (d->cl.pending_role_apply) {
			char role[MESH_ROLE_MAX];

			snprintf(role, sizeof(role), "%s", d->cl.pending_role);
			d->cl.pending_role_apply = 0;
			start_role_job(d, role, now);
		}
		return;
	}
	int st = 0;
	pid_t w = waitpid(d->rjob.pid, &st, WNOHANG);

	if (w == d->rjob.pid) {
		d->rjob.active = 0;
		d->rjob.pid = -1;
	} else if (now >= d->rjob.deadline_ms) {
		kill(-d->rjob.pid, SIGKILL);
		while (waitpid(d->rjob.pid, &st, 0) < 0 && errno == EINTR)
			;
		d->rjob.active = 0;
		d->rjob.pid = -1;
	}
}

/* ---- Local HTTP/1.1 JSON API ----------------------------------------------------------------- */

static int open_http_listener(struct mesh_daemon *d)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(d->http_port);
	if (inet_pton(AF_INET, d->http_listen, &sa.sin_addr) != 1)
		sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (bind(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 16) != 0) {
		close(fd);
		return -1;
	}
	socklen_t slen = sizeof(sa);

	if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0)
		d->http_bound_port = ntohs(sa.sin_port);
	if (d->http_port_file[0]) {
		char pbuf[32];

		snprintf(pbuf, sizeof(pbuf), "%u\n", (unsigned)d->http_bound_port);
		(void)mesh_write_file_atomic(d->http_port_file, pbuf, 0644);
	}
	return fd;
}

static void close_http_cli(struct http_cli *c)
{
	if (c->fd >= 0)
		close(c->fd);
	free(c->resp);
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

static void send_http_json(struct http_cli *c, int code, const char *status,
			   const char *body, size_t blen)
{
	char hdr[384];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: application/json\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-cache\r\n"
			    "Connection: close\r\n\r\n",
			    code, status, blen);

	if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) {
		c->sending = 1;
		return;
	}
	uint8_t *buf = malloc((size_t)hlen + blen);

	if (!buf) {
		c->sending = 1;
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (blen > 0)
		memcpy(buf + hlen, body, blen);
	free(c->resp);
	c->resp = buf;
	c->resp_len = (size_t)hlen + blen;
	c->resp_sent = 0;
	c->sending = 1;
}

static void save_override_conf(struct mesh_daemon *d)
{
	if (!d || !d->override_file[0])
		return;
	char buf[64];
	int n = snprintf(buf, sizeof(buf), "MESH_TRUST=%s\n",
			 d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired");

	if (n > 0 && (size_t)n < sizeof(buf))
		(void)mesh_write_file_atomic(d->override_file, buf, 0644);
}

static void flush_runtime_files(struct mesh_daemon *d, uint64_t now)
{
	if (d->cl.leader_file_dirty) {
		(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
		d->cl.leader_file_dirty = 0;
	}
	if (mesh_cluster_format_state_json(&d->cl, now, d->state_buf,
					   sizeof(d->state_buf)) > 0)
		(void)mesh_write_file_atomic(d->state_file, d->state_buf, 0644);
	d->cl.state_json_dirty = 0;
	d->last_state_write_ms = now;
}

static void handle_http_req(struct mesh_daemon *d, struct http_cli *c,
			    const char *method, const char *path,
			    const char *body, uint64_t now)
{
	if (strcmp(method, "GET") == 0 &&
	    (strcmp(path, "/api/state") == 0 || strcmp(path, "/api/status") == 0 ||
	     strcmp(path, "/api/fleet") == 0 || strcmp(path, "/api/peers") == 0)) {
		int len = mesh_cluster_format_state_json(&d->cl, now, d->state_buf, sizeof(d->state_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->state_buf, (size_t)len);
		else
			send_http_json(c, 500, "Internal Server Error",
				       "{\"ok\":false,\"error\":\"state overflow\"}\n", 39);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/trust") == 0) {
		const char *tm = d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired";
		char out[128];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"trust\":\"%s\",\"trust_mode\":\"%s\"}\n",
				 tm, tm);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/trust") == 0) {
		static const char bad_trust[] = "{\"ok\":false,\"error\":\"trust must be open or paired\"}\n";
		char trust[16] = "";

		if (!json_get_str(body, "trust", trust, sizeof(trust)) &&
		    !json_get_str(body, "trust_mode", trust, sizeof(trust))) {
			send_http_json(c, 400, "Bad Request", bad_trust, sizeof(bad_trust) - 1);
			return;
		}
		enum mesh_trust_mode new_mode;

		if (strcmp(trust, "open") == 0)
			new_mode = MESH_TRUST_OPEN;
		else if (strcmp(trust, "paired") == 0)
			new_mode = MESH_TRUST_PAIRED;
		else {
			send_http_json(c, 400, "Bad Request", bad_trust, sizeof(bad_trust) - 1);
			return;
		}
		(void)mesh_cluster_set_trust_mode(&d->cl, new_mode, now);
		save_override_conf(d);
		flush_runtime_files(d, now);
		send_beacon(d, now);

		int paired_online = 0;

		for (int i = 0; i < MESH_MAX_PEERS; i++) {
			if (d->cl.peers[i].in_use && d->cl.peers[i].paired && d->cl.peers[i].online)
				paired_online++;
		}
		const char *tm = d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired";
		char out[160];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"trust\":\"%s\",\"trust_mode\":\"%s\","
				 "\"is_leader\":%s,\"cluster_size\":%d}\n",
				 tm, tm, d->cl.is_leader ? "true" : "false", 1 + paired_online);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/pair/clear") == 0) {
		uint8_t key[MESH_KEY_LEN];

		if (mesh_random_bytes(key, sizeof(key)) != 0) {
			send_http_json(c, 500, "Internal Server Error",
				       "{\"ok\":false,\"error\":\"entropy unavailable\"}\n", 44);
			return;
		}
		mesh_cluster_set_key(&d->cl, key);
		(void)save_key_file(d->key_file, key);
		memset(key, 0, sizeof(key));
		mesh_cluster_elect(&d->cl, now);
		flush_runtime_files(d, now);
		send_beacon(d, now);
		char out[192];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"fingerprint\":\"%s\",\"node_id\":\"%s\"}\n",
				 d->cl.key_fingerprint, d->cl.node_id);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/pair/token") == 0) {
		int rotate = 0;

		json_get_bool(body, "rotate", &rotate);
		if (rotate || !d->cl.has_key) {
			uint8_t key[MESH_KEY_LEN];

			if (mesh_random_bytes(key, sizeof(key)) != 0) {
				send_http_json(c, 500, "Internal Server Error",
					       "{\"ok\":false,\"error\":\"entropy unavailable\"}\n", 44);
				return;
			}
			mesh_cluster_set_key(&d->cl, key);
			(void)save_key_file(d->key_file, key);
			memset(key, 0, sizeof(key));
			send_beacon(d, now);
		}
		char token[MESH_KEY_LEN * 2 + 1];
		char out[256];

		mesh_hex_encode(d->cl.key, MESH_KEY_LEN, token, sizeof(token));
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"token\":\"%s\",\"fingerprint\":\"%s\",\"node_id\":\"%s\"}\n",
				 token, d->cl.key_fingerprint, d->cl.node_id);

		memset(token, 0, sizeof(token));
		if (n > 0 && (size_t)n < sizeof(out))
			send_http_json(c, 200, "OK", out, (size_t)n);
		else
			send_http_json(c, 500, "Internal Server Error", "{\"ok\":false}\n", 13);
		memset(out, 0, sizeof(out));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/pair/join") == 0) {
		char token[96] = "";

		if (!json_get_str(body, "token", token, sizeof(token)) &&
		    !json_get_str(body, "key", token, sizeof(token))) {
			send_http_json(c, 400, "Bad Request",
				       "{\"ok\":false,\"error\":\"expected 64-hex token\"}\n", 46);
			return;
		}
		uint8_t key[MESH_KEY_LEN];

		if (mesh_hex_decode(token, key, MESH_KEY_LEN) != 0) {
			memset(token, 0, sizeof(token));
			send_http_json(c, 400, "Bad Request",
				       "{\"ok\":false,\"error\":\"invalid 64-hex pairing token\"}\n", 53);
			return;
		}
		memset(token, 0, sizeof(token));
		mesh_cluster_set_key(&d->cl, key);
		(void)save_key_file(d->key_file, key);
		memset(key, 0, sizeof(key));
		send_beacon(d, now);
		char out[192];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"fingerprint\":\"%s\",\"node_id\":\"%s\"}\n",
				 d->cl.key_fingerprint, d->cl.node_id);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/role") == 0) {
		char target[MESH_NODE_ID_MAX] = "";
		char role[MESH_ROLE_MAX] = "";

		if (!json_get_str(body, "node_id", target, sizeof(target)))
			snprintf(target, sizeof(target), "%s", d->cl.node_id);
		if (!json_get_str(body, "role", role, sizeof(role)) || !mesh_role_valid(role)) {
			send_http_json(c, 400, "Bad Request",
				       "{\"ok\":false,\"error\":\"invalid or missing role\"}\n", 48);
			return;
		}
		struct mesh_packet pkt;
		uint32_t dst_ip = 0;
		uint16_t dst_port = 0;
		int rc = mesh_cluster_assign_role(&d->cl, target, role, now,
						  &pkt, &dst_ip, &dst_port);

		if (rc < 0) {
			send_http_json(c, 404, "Not Found",
				       "{\"ok\":false,\"error\":\"unknown or unpaired peer\"}\n", 49);
			return;
		}
		if (rc == 1 && (d->cl.has_key || d->cl.trust_mode == MESH_TRUST_OPEN)) {
			uint8_t raw[MESH_PACKET_SIZE];

			if (mesh_packet_encode(&pkt, d->cl.has_key ? d->cl.key : NULL,
					       d->cl.has_key, raw) == 0)
				send_udp_to(d, dst_ip, dst_port, raw);
		}
		char out[160];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"node_id\":\"%s\",\"role\":\"%s\"}\n",
				 target, role);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/partition") == 0) {
		char preset[32] = "";

		if (!json_get_str(body, "preset", preset, sizeof(preset))) {
			send_http_json(c, 400, "Bad Request",
				       "{\"ok\":false,\"error\":\"expected preset (counter-uas, dual-watch, survey, idle)\"}\n", 80);
			return;
		}
		int count = mesh_cluster_partition_preset(&d->cl, preset, now);

		if (count < 0) {
			send_http_json(c, 400, "Bad Request",
				       "{\"ok\":false,\"error\":\"unknown preset\"}\n", 39);
			return;
		}
		dispatch_pending_peer_roles(d, now);
		char out[128];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"preset\":\"%s\",\"assigned\":%d}\n",
				 preset, count);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/stepdown") == 0) {
		struct mesh_packet sd;

		mesh_cluster_build_stepdown(&d->cl, &sd);
		mesh_cluster_stepdown(&d->cl, now);
		if (d->cl.leader_file_dirty) {
			(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
			d->cl.leader_file_dirty = 0;
		}
		broadcast_packet(d, &sd);
		char out[128];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"is_leader\":%s,\"epoch\":%llu}\n",
				 d->cl.is_leader ? "true" : "false",
				 (unsigned long long)d->cl.epoch);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/config") == 0) {
		int64_t prio = 0;
		char trust[16] = "";
		int changed = 0;

		if (json_get_i64(body, "leader_prio", &prio)) {
			if (prio < 1 || prio > 65535) {
				send_http_json(c, 400, "Bad Request",
					       "{\"ok\":false,\"error\":\"leader_prio must be 1..65535\"}\n", 53);
				return;
			}
			d->cl.base_prio = (uint16_t)prio;
			d->cl.stepdown_until_ms = 0;
			changed = 1;
		}
		int trust_changed = 0;

		if (json_get_str(body, "trust_mode", trust, sizeof(trust)) ||
		    json_get_str(body, "trust", trust, sizeof(trust))) {
			enum mesh_trust_mode new_mode;

			if (strcmp(trust, "paired") == 0)
				new_mode = MESH_TRUST_PAIRED;
			else if (strcmp(trust, "open") == 0)
				new_mode = MESH_TRUST_OPEN;
			else {
				send_http_json(c, 400, "Bad Request",
					       "{\"ok\":false,\"error\":\"trust_mode must be paired or open\"}\n", 58);
				return;
			}
			(void)mesh_cluster_set_trust_mode(&d->cl, new_mode, now);
			trust_changed = 1;
			changed = 1;
		}
		if (changed) {
			if (trust_changed)
				save_override_conf(d);
			mesh_cluster_elect(&d->cl, now);
			flush_runtime_files(d, now);
			send_beacon(d, now);
		}
		char out[128];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"leader_prio\":%u,\"trust_mode\":\"%s\"}\n",
				 (unsigned)d->cl.base_prio,
				 d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired");

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	send_http_json(c, 404, "Not Found", "{\"ok\":false,\"error\":\"not found\"}\n", 34);
}

static int parse_content_length(const char *req, const char *hdr_end, size_t *out_len)
{
	*out_len = 0;
	int seen = 0;
	const char *line = strstr(req, "\r\n");

	while (line && line < hdr_end) {
		line += 2;
		if (line >= hdr_end)
			break;
		const char *eol = strstr(line, "\r\n");

		if (!eol || eol > hdr_end)
			eol = hdr_end;
		size_t llen = (size_t)(eol - line);

		if (llen >= 18 && strncasecmp(line, "Transfer-Encoding:", 18) == 0)
			return -2;
		if (llen >= 15 && strncasecmp(line, "Content-Length:", 15) == 0) {
			if (seen)
				return -1;
			const char *v = line + 15;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v >= eol || !isdigit((unsigned char)*v))
				return -1;
			size_t val = 0;

			while (v < eol && isdigit((unsigned char)*v)) {
				if (val <= HTTP_REQ_MAX)
					val = val * 10u + (size_t)(*v - '0');
				v++;
			}
			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v != eol)
				return -1;
			*out_len = val;
			seen = 1;
		}
		line = eol;
	}
	return 0;
}

static void step_http_cli(struct mesh_daemon *d, struct http_cli *c, uint64_t now)
{
	if (now >= c->start_ms + 5000u) {
		close_http_cli(c);
		return;
	}
	if (!c->sending) {
		ssize_t n = recv(c->fd, c->req + c->req_len, sizeof(c->req) - 1 - c->req_len, 0);

		if (n > 0) {
			c->req_len += (size_t)n;
			c->req[c->req_len] = '\0';
			const char *hdr_end = strstr(c->req, "\r\n\r\n");

			if (hdr_end) {
				size_t clen = 0;
				size_t hlen = (size_t)((hdr_end + 4) - c->req);
				int rc = parse_content_length(c->req, hdr_end, &clen);

				if (rc == -2) {
					send_http_json(c, 501, "Not Implemented",
						       "{\"ok\":false,\"error\":\"chunked unsupported\"}\n", 44);
				} else if (rc < 0) {
					send_http_json(c, 400, "Bad Request",
						       "{\"ok\":false,\"error\":\"bad content-length\"}\n", 43);
				} else if (clen > sizeof(c->req) - 1 - hlen) {
					send_http_json(c, 413, "Payload Too Large",
						       "{\"ok\":false,\"error\":\"payload too large\"}\n", 42);
				} else if (c->req_len - hlen >= clen) {
					c->req[hlen + clen] = '\0';
					char method[16] = "", path[128] = "";

					if (sscanf(c->req, "%15s %127s", method, path) == 2) {
						char *q = strchr(path, '?');

						if (q)
							*q = '\0';
						handle_http_req(d, c, method, path, c->req + hlen, now);
					} else {
						send_http_json(c, 400, "Bad Request",
							       "{\"ok\":false,\"error\":\"bad request\"}\n", 36);
					}
				}
			} else if (c->req_len >= sizeof(c->req) - 1) {
				send_http_json(c, 413, "Payload Too Large",
					       "{\"ok\":false,\"error\":\"headers too large\"}\n", 42);
			}
		} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
			close_http_cli(c);
			return;
		}
	}
	if (c->sending) {
		while (c->resp_sent < c->resp_len) {
			ssize_t n = send(c->fd, c->resp + c->resp_sent,
					 c->resp_len - c->resp_sent, MSG_NOSIGNAL);

			if (n <= 0) {
				if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
					return;
				close_http_cli(c);
				return;
			}
			c->resp_sent += (size_t)n;
		}
		close_http_cli(c);
	}
}

static void accept_http_clients(struct mesh_daemon *d, uint64_t now)
{
	for (;;) {
		int fd = accept4(d->http_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (fd < 0)
			return;
		int slot = -1;

		for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
			if (d->clients[i].fd < 0) {
				slot = i;
				break;
			}
		}
		if (slot < 0) {
			close(fd);
			continue;
		}
		int one = 1;

		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		memset(&d->clients[slot], 0, sizeof(d->clients[slot]));
		d->clients[slot].fd = fd;
		d->clients[slot].start_ms = now;
	}
}

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-meshd [--conf FILE] [--run-dir DIR] [--leader-file FILE]\n"
		"       [--state-file FILE] [--key-file FILE] [--fallback-key-file FILE]\n"
		"       [--net-state FILE] [--radio-state FILE] [--role-script PATH] [--serial-file FILE]\n"
		"       [--node-id ID] [--mac AA:BB:CC:DD:EE:FF] [--alias NAME]\n"
		"       [--advertise-ip IP] [--hub-port PORT]\n"
		"       [--udp-bind IP] [--udp-port PORT] [--mcast-addr IP] [--no-mcast] [--no-bcast] [--peers CSV]\n"
		"       [--http-listen IP] [--http-port PORT] [--http-port-file FILE]\n"
		"       [--trust open|paired] [--prio N] [--beacon-ms N] [--lease-ms N] [--stepdown-ms N]\n"
		"       [--allow-open-loopback] [--dry-run]\n");
	return 2;
}

static int dry_run_dump(const struct mesh_daemon *d)
{
	char adv_ip[20];

	mesh_format_ipv4(d->cl.own_ip, adv_ip, sizeof(adv_ip));
	printf("{\"node_id\":\"%s\",\"serial\":\"%s\",\"perm_host\":\"%s\",\"floating_alias\":\"%s\","
	       "\"advertise_ip\":\"%s\",\"hub_port\":%u,\"udp_bind\":\"%s\",\"udp_port\":%u,"
	       "\"mcast_addr\":\"%s\",\"use_mcast\":%s,\"use_bcast\":%s,\"http_listen\":\"%s\",\"http_port\":%u,"
	       "\"trust_mode\":\"%s\",\"leader_prio\":%u,\"beacon_ms\":%u,\"lease_ms\":%u,"
	       "\"leader_file\":\"%s\",\"state_file\":\"%s\",\"key_file\":\"%s\","
	       "\"static_peers\":%d}\n",
	       d->cl.node_id, d->cl.serial, d->cl.perm_host, d->cl.floating_alias,
	       d->cl.own_ip ? adv_ip : "", (unsigned)d->cl.hub_port,
	       d->udp_bind, (unsigned)d->udp_port,
	       d->mcast_addr, d->use_mcast ? "true" : "false",
	       d->use_bcast ? "true" : "false",
	       d->http_listen, (unsigned)d->http_port,
	       d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired",
	       (unsigned)d->cl.base_prio, (unsigned)d->cl.beacon_ms,
	       (unsigned)d->cl.lease_ms, d->leader_file, d->state_file, d->key_file,
	       d->static_peer_count);
	return 0;
}

int main(int argc, char **argv)
{
	struct mesh_daemon *d = calloc(1, sizeof(*d));

	if (!d)
		return 1;

	d->udp_fd = -1;
	d->http_fd = -1;
	d->rjob.pid = -1;
	for (int i = 0; i < HTTP_CLIENTS_MAX; i++)
		d->clients[i].fd = -1;

	snprintf(d->conf_path, sizeof(d->conf_path), "/etc/w1700k/mesh.conf");
	snprintf(d->run_dir, sizeof(d->run_dir), "/run/w1700k-mesh");
	snprintf(d->fallback_key_file, sizeof(d->fallback_key_file), "/etc/w1700k/mesh.key");
	snprintf(d->net_state_file, sizeof(d->net_state_file), "/run/w1700k-net/state.json");
	snprintf(d->radio_state_file, sizeof(d->radio_state_file), "/tmp/w1700k-state.json");
	snprintf(d->role_script, sizeof(d->role_script), "/usr/sbin/w1700k-mesh");
	const char *env_serial = getenv("W1700K_SERIAL_FILE");

	snprintf(d->serial_file, sizeof(d->serial_file), "%s",
		 (env_serial && env_serial[0]) ? env_serial : "/proc/device-tree/chosen/w1700k,serial");
	snprintf(d->udp_bind, sizeof(d->udp_bind), "0.0.0.0");
	d->udp_port = MESH_UDP_PORT_DEFAULT;
	snprintf(d->mcast_addr, sizeof(d->mcast_addr), "%s", MESH_MCAST_ADDR_DEFAULT);
	d->use_mcast = 1;
	d->use_bcast = 1;
	snprintf(d->http_listen, sizeof(d->http_listen), "127.0.0.1");
	d->http_port = MESH_HTTP_PORT_DEFAULT;

	uint8_t mac[6] = { 0 };

	(void)read_sysfs_mac(mac);
	mesh_cluster_init(&d->cl, NULL, mac, "w1700k");

	/* Pre-scan --conf so CLI flags override mesh.conf */
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--conf") == 0 && i + 1 < argc) {
			snprintf(d->conf_path, sizeof(d->conf_path), "%s", argv[++i]);
		}
	}
	load_mesh_conf(d, d->conf_path);

	int dry_run = 0;
	char opt_node_id[MESH_NODE_ID_MAX] = "";
	char opt_alias[MESH_HOST_MAX] = "";
	int have_leader_file = 0, have_state_file = 0, have_key_file = 0;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "--conf") == 0 && i + 1 < argc) {
			i++;
		} else if (strcmp(a, "--run-dir") == 0 && i + 1 < argc) {
			snprintf(d->run_dir, sizeof(d->run_dir), "%s", argv[++i]);
		} else if (strcmp(a, "--leader-file") == 0 && i + 1 < argc) {
			snprintf(d->leader_file, sizeof(d->leader_file), "%s", argv[++i]);
			have_leader_file = 1;
		} else if (strcmp(a, "--state-file") == 0 && i + 1 < argc) {
			snprintf(d->state_file, sizeof(d->state_file), "%s", argv[++i]);
			have_state_file = 1;
		} else if (strcmp(a, "--key-file") == 0 && i + 1 < argc) {
			snprintf(d->key_file, sizeof(d->key_file), "%s", argv[++i]);
			have_key_file = 1;
		} else if (strcmp(a, "--fallback-key-file") == 0 && i + 1 < argc) {
			snprintf(d->fallback_key_file, sizeof(d->fallback_key_file), "%s", argv[++i]);
		} else if (strcmp(a, "--net-state") == 0 && i + 1 < argc) {
			snprintf(d->net_state_file, sizeof(d->net_state_file), "%s", argv[++i]);
		} else if (strcmp(a, "--radio-state") == 0 && i + 1 < argc) {
			snprintf(d->radio_state_file, sizeof(d->radio_state_file), "%s", argv[++i]);
		} else if (strcmp(a, "--role-script") == 0 && i + 1 < argc) {
			snprintf(d->role_script, sizeof(d->role_script), "%s", argv[++i]);
		} else if (strcmp(a, "--serial-file") == 0 && i + 1 < argc) {
			snprintf(d->serial_file, sizeof(d->serial_file), "%s", argv[++i]);
		} else if (strcmp(a, "--node-id") == 0 && i + 1 < argc) {
			snprintf(opt_node_id, sizeof(opt_node_id), "%s", argv[++i]);
			if (!mesh_node_id_valid(opt_node_id)) {
				free(d);
				return usage();
			}
			d->explicit_node_id = 1;
		} else if (strcmp(a, "--mac") == 0 && i + 1 < argc) {
			if (parse_mac_str(argv[++i], mac) != 0) {
				free(d);
				return usage();
			}
			d->explicit_mac = 1;
		} else if (strcmp(a, "--alias") == 0 && i + 1 < argc) {
			snprintf(opt_alias, sizeof(opt_alias), "%s", argv[++i]);
		} else if (strcmp(a, "--advertise-ip") == 0 && i + 1 < argc) {
			uint32_t ip = 0;

			if (mesh_parse_ipv4(argv[++i], &ip) != 0) {
				free(d);
				return usage();
			}
			d->cl.own_ip = ip;
			d->cl.leader_ip = ip;
			d->explicit_adv_ip = 1;
		} else if (strcmp(a, "--hub-port") == 0 && i + 1 < argc) {
			long p = strtol(argv[++i], NULL, 10);

			if (p <= 0 || p > 65535) {
				free(d);
				return usage();
			}
			d->cl.hub_port = (uint16_t)p;
			d->cl.leader_http_port = (uint16_t)p;
		} else if (strcmp(a, "--udp-bind") == 0 && i + 1 < argc) {
			snprintf(d->udp_bind, sizeof(d->udp_bind), "%s", argv[++i]);
		} else if (strcmp(a, "--udp-port") == 0 && i + 1 < argc) {
			long p = strtol(argv[++i], NULL, 10);

			if (p < 0 || p > 65535) {
				free(d);
				return usage();
			}
			d->udp_port = (uint16_t)p;
		} else if (strcmp(a, "--mcast-addr") == 0 && i + 1 < argc) {
			snprintf(d->mcast_addr, sizeof(d->mcast_addr), "%s", argv[++i]);
		} else if (strcmp(a, "--no-mcast") == 0) {
			d->use_mcast = 0;
		} else if (strcmp(a, "--no-bcast") == 0) {
			d->use_bcast = 0;
		} else if (strcmp(a, "--peers") == 0 && i + 1 < argc) {
			parse_peers_csv(d, argv[++i]);
		} else if (strcmp(a, "--http-listen") == 0 && i + 1 < argc) {
			snprintf(d->http_listen, sizeof(d->http_listen), "%s", argv[++i]);
		} else if (strcmp(a, "--http-port") == 0 && i + 1 < argc) {
			long p = strtol(argv[++i], NULL, 10);

			if (p < 0 || p > 65535) {
				free(d);
				return usage();
			}
			d->http_port = (uint16_t)p;
		} else if (strcmp(a, "--http-port-file") == 0 && i + 1 < argc) {
			snprintf(d->http_port_file, sizeof(d->http_port_file), "%s", argv[++i]);
		} else if (strcmp(a, "--trust") == 0 && i + 1 < argc) {
			const char *tv = argv[++i];

			if (strcmp(tv, "open") == 0) {
				d->cl.trust_mode = MESH_TRUST_OPEN;
				d->explicit_trust = 1;
			} else if (strcmp(tv, "paired") == 0) {
				d->cl.trust_mode = MESH_TRUST_PAIRED;
				d->explicit_trust = 1;
			} else {
				free(d);
				return usage();
			}
		} else if (strcmp(a, "--allow-open-loopback") == 0) {
			d->cl.allow_open_loopback = 1;
		} else if (strcmp(a, "--prio") == 0 && i + 1 < argc) {
			long pr = strtol(argv[++i], NULL, 10);

			if (pr < 1 || pr > 65535) {
				free(d);
				return usage();
			}
			d->cl.base_prio = (uint16_t)pr;
		} else if (strcmp(a, "--beacon-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 50 || ms > 60000) {
				free(d);
				return usage();
			}
			d->cl.beacon_ms = (uint32_t)ms;
		} else if (strcmp(a, "--lease-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 150 || ms > 300000) {
				free(d);
				return usage();
			}
			d->cl.lease_ms = (uint32_t)ms;
		} else if (strcmp(a, "--stepdown-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 200 || ms > 300000) {
				free(d);
				return usage();
			}
			d->cl.stepdown_hold_ms = (uint32_t)ms;
		} else if (strcmp(a, "--dry-run") == 0) {
			dry_run = 1;
		} else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
			free(d);
			usage();
			return 0;
		} else {
			free(d);
			return usage();
		}
	}

	/* Re-apply identity overrides cleanly */
	if (d->explicit_mac || d->explicit_node_id || opt_alias[0]) {
		uint32_t saved_ip = d->cl.own_ip;
		uint16_t saved_hub = d->cl.hub_port;
		uint16_t saved_prio = d->cl.base_prio;
		enum mesh_trust_mode saved_trust = d->cl.trust_mode;
		int saved_open_lo = d->cl.allow_open_loopback;
		uint32_t saved_beacon = d->cl.beacon_ms;
		uint32_t saved_lease = d->cl.lease_ms;
		uint32_t saved_step = d->cl.stepdown_hold_ms;
		const char *al = opt_alias[0] ? opt_alias : d->cl.floating_alias;

		mesh_cluster_init(&d->cl, d->explicit_node_id ? opt_node_id : NULL, mac, al);
		d->cl.own_ip = saved_ip;
		d->cl.leader_ip = saved_ip;
		d->cl.hub_port = saved_hub;
		d->cl.leader_http_port = saved_hub;
		d->cl.base_prio = saved_prio;
		d->cl.trust_mode = saved_trust;
		d->cl.allow_open_loopback = saved_open_lo;
		d->cl.beacon_ms = saved_beacon;
		d->cl.lease_ms = saved_lease;
		d->cl.stepdown_hold_ms = saved_step;
	}
	read_unit_serial(d->serial_file, d->cl.serial, sizeof(d->cl.serial));
	snprintf(d->cl.leader_serial, sizeof(d->cl.leader_serial), "%s", d->cl.serial);
	d->cl.mesh_port = d->udp_port;

	snprintf(d->override_file, sizeof(d->override_file), "%.255s/override.conf", d->run_dir);
	if (!d->explicit_trust)
		load_mesh_conf(d, d->override_file);
	if (strcmp(d->udp_bind, "127.0.0.1") == 0)
		d->cl.allow_open_loopback = 1;

	if (!have_leader_file)
		snprintf(d->leader_file, sizeof(d->leader_file), "%.255s/leader.state", d->run_dir);
	if (!have_state_file)
		snprintf(d->state_file, sizeof(d->state_file), "%.255s/state.json", d->run_dir);
	if (!have_key_file)
		snprintf(d->key_file, sizeof(d->key_file), "%.255s/mesh.key", d->run_dir);
	if (d->use_mcast)
		(void)mesh_parse_ipv4(d->mcast_addr, &d->mcast_ip);

	if (dry_run) {
		int rc = dry_run_dump(d);

		free(d);
		return rc;
	}

	struct sigaction sa = { .sa_handler = on_signal };

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	ensure_dir(d->run_dir);
	init_cluster_key(d);

	d->udp_fd = open_udp_socket(d);
	if (d->udp_fd < 0)
		say("warning: UDP socket bind failed on %s:%u (%s)",
		    d->udp_bind, (unsigned)d->udp_port, strerror(errno));
	(void)refresh_lan_ifaces(d);
	(void)refresh_local_telemetry(d);

	d->http_fd = open_http_listener(d);
	if (d->http_fd < 0)
		say("warning: HTTP API bind failed on %s:%u (%s)",
		    d->http_listen, (unsigned)d->http_port, strerror(errno));

	uint64_t t0 = now_ms();

	/* Publish initial standalone leader.state & state.json immediately */
	(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
	d->cl.leader_file_dirty = 0;
	if (mesh_cluster_format_state_json(&d->cl, t0, d->state_buf, sizeof(d->state_buf)) > 0)
		(void)mesh_write_file_atomic(d->state_file, d->state_buf, 0644);
	d->cl.state_json_dirty = 0;
	d->last_state_write_ms = t0;
	d->last_telemetry_ms = t0;
	send_beacon(d, t0);

	while (!stopping) {
		struct pollfd pfds[HTTP_CLIENTS_MAX + 2];
		int pmap[HTTP_CLIENTS_MAX + 2]; /* -2=udp, -1=http_listen, >=0=client idx */
		int nfds = 0;

		if (d->udp_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d->udp_fd, .events = POLLIN };
			pmap[nfds++] = -2;
		}
		if (d->http_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d->http_fd, .events = POLLIN };
			pmap[nfds++] = -1;
		}
		for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
			if (d->clients[i].fd < 0)
				continue;
			pfds[nfds] = (struct pollfd){
				.fd = d->clients[i].fd,
				.events = d->clients[i].sending ? POLLOUT : POLLIN,
			};
			pmap[nfds++] = i;
		}

		int rc = poll(pfds, (nfds_t)nfds, 100);
		uint64_t now = now_ms();

		if (rc > 0) {
			for (int k = 0; k < nfds; k++) {
				if (!(pfds[k].revents & (POLLIN | POLLOUT | POLLHUP | POLLERR)))
					continue;
				int kind = pmap[k];

				if (kind == -2)
					handle_udp_rx(d, now);
				else if (kind == -1)
					accept_http_clients(d, now);
				else
					step_http_cli(d, &d->clients[kind], now);
			}
		}

		/* Sweep timed-out idle HTTP clients even when no poll events fire */
		for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
			if (d->clients[i].fd >= 0 && now >= d->clients[i].start_ms + 5000u)
				close_http_cli(&d->clients[i]);
		}

		if (now >= d->last_telemetry_ms + 1000u) {
			int new_net = refresh_lan_ifaces(d);
			int ip_changed = refresh_local_telemetry(d);

			d->last_telemetry_ms = now;
			if (new_net || ip_changed)
				send_beacon(d, now);
		}

		int was_leader = d->cl.is_leader;

		if (mesh_cluster_elect(&d->cl, now) && !was_leader && d->cl.is_leader)
			send_beacon(d, now);
		step_role_job(d, now);
		dispatch_pending_peer_roles(d, now);

		if (now >= d->last_beacon_ms + d->cl.beacon_ms)
			send_beacon(d, now);

		if (d->cl.leader_file_dirty) {
			(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
			d->cl.leader_file_dirty = 0;
		}
		if (d->cl.state_json_dirty || now >= d->last_state_write_ms + 2000u) {
			if (mesh_cluster_format_state_json(&d->cl, now, d->state_buf,
							   sizeof(d->state_buf)) > 0)
				(void)mesh_write_file_atomic(d->state_file, d->state_buf, 0644);
			d->cl.state_json_dirty = 0;
			d->last_state_write_ms = now;
		}
	}

	/* Graceful shutdown: step down if leader so peers & netd converge cleanly */
	if (d->cl.is_leader) {
		struct mesh_packet sd;

		mesh_cluster_build_stepdown(&d->cl, &sd);
		broadcast_packet(d, &sd);
		d->cl.is_leader = 0;
		d->cl.lease_valid = 0;
		(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
	}

	if (d->rjob.active && d->rjob.pid > 0) {
		kill(-d->rjob.pid, SIGKILL);
		int st = 0;

		while (waitpid(d->rjob.pid, &st, 0) < 0 && errno == EINTR)
			;
	}
	for (int i = 0; i < HTTP_CLIENTS_MAX; i++)
		close_http_cli(&d->clients[i]);
	if (d->udp_fd >= 0)
		close(d->udp_fd);
	if (d->http_fd >= 0)
		close(d->http_fd);
	if (d->http_port_file[0])
		unlink(d->http_port_file);
	memset(d->cl.key, 0, sizeof(d->cl.key));
	free(d);
	return 0;
}
