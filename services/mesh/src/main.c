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
#define ROLE_TIMEOUT_MS 15000u
#define MESH_MAX_MCAST_IFACES 16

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

	char udp_bind[32];
	uint16_t udp_port;
	char mcast_addr[32];
	uint32_t mcast_ip;
	int use_mcast;
	int use_bcast;
	uint32_t mcast_ifaces[MESH_MAX_MCAST_IFACES];	/* network byte order */
	int mcast_iface_count;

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

static int read_sysfs_mac(uint8_t out[6])
{
	static const char *const ifaces[] = { "eth1", "lan3", "eth2", "lan4", "eth0" };

	for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
		char path[64], buf[32];

		snprintf(path, sizeof(path), "/sys/class/net/%s/address", ifaces[i]);
		FILE *f = fopen(path, "r");

		if (!f)
			continue;
		int ok = (fgets(buf, sizeof(buf), f) != NULL && parse_mac_str(buf, out) == 0);

		fclose(f);
		if (ok)
			return 0;
	}
	return -1;
}

static void refresh_local_telemetry(struct mesh_daemon *d)
{
	/* Uptime */
	FILE *uf = fopen("/proc/uptime", "r");

	if (uf) {
		double up = 0.0;

		if (fscanf(uf, "%lf", &up) == 1 && up >= 0.0)
			d->cl.uptime_s = (uint32_t)up;
		fclose(uf);
	}

	/* Own IPv4 from /run/w1700k-net/state.json unless pinned via --advertise-ip */
	if (!d->explicit_adv_ip && d->net_state_file[0]) {
		FILE *nf = fopen(d->net_state_file, "rb");

		if (nf) {
			char nbuf[2048];
			size_t n = fread(nbuf, 1, sizeof(nbuf) - 1, nf);

			fclose(nf);
			nbuf[n] = '\0';
			/* Pick first non-empty "ip":"..." entry */
			const char *cur = nbuf;

			while ((cur = strstr(cur, "\"ip\":\"")) != NULL) {
				cur += 6;
				const char *end = strchr(cur, '"');

				if (!end)
					break;
				size_t len = (size_t)(end - cur);

				if (len >= 7 && len < 20) {
					char ip_s[20];
					uint32_t ip = 0;

					memcpy(ip_s, cur, len);
					ip_s[len] = '\0';
					if (mesh_parse_ipv4(ip_s, &ip) == 0 && ip != 0) {
						d->cl.own_ip = ip;
						if (d->cl.is_leader)
							d->cl.leader_ip = ip;
						break;
					}
				}
				cur = end + 1;
			}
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

	if (d->use_mcast && d->mcast_ip != 0) {
		struct ip_mreq mreq;

		memset(&mreq, 0, sizeof(mreq));
		mreq.imr_multiaddr.s_addr = htonl(d->mcast_ip);
		mreq.imr_interface.s_addr = htonl(INADDR_ANY);
		(void)setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

		unsigned char ttl = 1;
		unsigned char loop = 1;

		(void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
		(void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));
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

static void refresh_mcast_ifaces(struct mesh_daemon *d)
{
	if (!d || !d->use_mcast || d->mcast_ip == 0 || d->udp_fd < 0)
		return;

	struct ifaddrs *ifaddr = NULL;

	if (getifaddrs(&ifaddr) != 0 || !ifaddr)
		return;

	uint32_t found[MESH_MAX_MCAST_IFACES];
	int count = 0;

	for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
		if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
			continue;
		if ((ifa->ifa_flags & (IFF_UP | IFF_MULTICAST)) != (IFF_UP | IFF_MULTICAST))
			continue;
		if (ifa->ifa_flags & IFF_LOOPBACK)
			continue;
		const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
		uint32_t ip_be = sin->sin_addr.s_addr;
		uint32_t ip_ho = ntohl(ip_be);

		if (!mesh_ipv4_is_valid_unicast(ip_ho))
			continue;

		int dup = 0;

		for (int j = 0; j < count; j++) {
			if (found[j] == ip_be) {
				dup = 1;
				break;
			}
		}
		if (!dup && count < MESH_MAX_MCAST_IFACES) {
			found[count++] = ip_be;
			struct ip_mreq mreq;

			memset(&mreq, 0, sizeof(mreq));
			mreq.imr_multiaddr.s_addr = htonl(d->mcast_ip);
			mreq.imr_interface.s_addr = ip_be;
			(void)setsockopt(d->udp_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP,
					 &mreq, sizeof(mreq));
		}
		/* Fallback own_ip if net_state_file hasn't populated it yet */
		if (!d->explicit_adv_ip && d->cl.own_ip == 0 && mesh_ipv4_is_private_lan(ip_ho)) {
			d->cl.own_ip = ip_ho;
			if (d->cl.is_leader)
				d->cl.leader_ip = ip_ho;
		}
	}
	freeifaddrs(ifaddr);

	if (count > 0) {
		memcpy(d->mcast_ifaces, found, (size_t)count * sizeof(uint32_t));
		d->mcast_iface_count = count;
	} else {
		d->mcast_iface_count = 0;
	}
}

static void broadcast_packet(struct mesh_daemon *d, const struct mesh_packet *pkt)
{
	uint8_t raw[MESH_PACKET_SIZE];

	if (mesh_packet_encode(pkt, d->cl.has_key ? d->cl.key : NULL,
			       d->cl.has_key, raw) != 0)
		return;

	if (d->use_mcast && d->mcast_ip != 0) {
		if (d->mcast_iface_count > 0) {
			for (int i = 0; i < d->mcast_iface_count; i++) {
				struct in_addr ifa;

				ifa.s_addr = d->mcast_ifaces[i];
				(void)setsockopt(d->udp_fd, IPPROTO_IP, IP_MULTICAST_IF,
						 &ifa, sizeof(ifa));
				send_udp_to(d, d->mcast_ip, d->udp_port, raw);
			}
		} else {
			send_udp_to(d, d->mcast_ip, d->udp_port, raw);
		}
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
		if ((size_t)n != MESH_PACKET_SIZE)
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
		"       [--net-state FILE] [--radio-state FILE] [--role-script PATH]\n"
		"       [--node-id ID] [--mac AA:BB:CC:DD:EE:FF] [--alias NAME]\n"
		"       [--advertise-ip IP] [--hub-port PORT]\n"
		"       [--udp-bind IP] [--udp-port PORT] [--mcast-addr IP] [--no-mcast] [--peers CSV]\n"
		"       [--http-listen IP] [--http-port PORT] [--http-port-file FILE]\n"
		"       [--trust open|paired] [--prio N] [--beacon-ms N] [--lease-ms N] [--stepdown-ms N]\n"
		"       [--allow-open-loopback] [--dry-run]\n");
	return 2;
}

static int dry_run_dump(const struct mesh_daemon *d)
{
	char adv_ip[20];

	mesh_format_ipv4(d->cl.own_ip, adv_ip, sizeof(adv_ip));
	printf("{\"node_id\":\"%s\",\"perm_host\":\"%s\",\"floating_alias\":\"%s\","
	       "\"advertise_ip\":\"%s\",\"hub_port\":%u,\"udp_bind\":\"%s\",\"udp_port\":%u,"
	       "\"mcast_addr\":\"%s\",\"use_mcast\":%s,\"http_listen\":\"%s\",\"http_port\":%u,"
	       "\"trust_mode\":\"%s\",\"leader_prio\":%u,\"beacon_ms\":%u,\"lease_ms\":%u,"
	       "\"leader_file\":\"%s\",\"state_file\":\"%s\",\"key_file\":\"%s\","
	       "\"static_peers\":%d}\n",
	       d->cl.node_id, d->cl.perm_host, d->cl.floating_alias,
	       d->cl.own_ip ? adv_ip : "", (unsigned)d->cl.hub_port,
	       d->udp_bind, (unsigned)d->udp_port,
	       d->mcast_addr, d->use_mcast ? "true" : "false",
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
	snprintf(d->udp_bind, sizeof(d->udp_bind), "0.0.0.0");
	d->udp_port = MESH_UDP_PORT_DEFAULT;
	snprintf(d->mcast_addr, sizeof(d->mcast_addr), "%s", MESH_MCAST_ADDR_DEFAULT);
	d->use_mcast = 1;
	d->use_bcast = 1;
	snprintf(d->http_listen, sizeof(d->http_listen), "127.0.0.1");
	d->http_port = MESH_HTTP_PORT_DEFAULT;

	uint8_t mac[6] = { 0x02, 0x77, 0x00, 0x00, 0x00, 0x01 };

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
	refresh_local_telemetry(d);

	d->udp_fd = open_udp_socket(d);
	if (d->udp_fd < 0)
		say("warning: UDP socket bind failed on %s:%u (%s)",
		    d->udp_bind, (unsigned)d->udp_port, strerror(errno));
	else
		refresh_mcast_ifaces(d);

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

		if (now >= d->last_telemetry_ms + 2000u) {
			refresh_local_telemetry(d);
			refresh_mcast_ifaces(d);
			d->last_telemetry_ms = now;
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
