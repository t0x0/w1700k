// SPDX-License-Identifier: MIT
/*
 * Single-origin non-blocking reverse proxy & SSRF-safe mesh peer allowlist
 * for w1700k-hubd (/svc/<id>/..., /peer/<node_id>/..., /node/<node_id>/..., /api/mesh/...).
 */
#ifndef W1700K_HUB_PROXY_H
#define W1700K_HUB_PROXY_H

#include <stddef.h>
#include <stdint.h>

#define HUB_PROXY_BUF_SIZE 16384u
#define HUB_PROXY_CONNECT_MS 5000u
#define HUB_PROXY_IDLE_MS 120000u

struct hub_peer_entry {
	char node_id[16];
	char ip_str[20];
	uint32_t ip_be;		/* network byte order */
	uint16_t http_port;
	int paired;
	int online;
};

struct hub_leader_info {
	int valid;
	int is_leader;
	char ip_str[20];
	uint16_t http_port;
};

struct hub_proxy_target {
	uint32_t dst_ip_be;	/* network byte order */
	char dst_ip_str[20];
	uint16_t dst_port;
	char upstream_path[544];
	char prefix[64];
};

/* Parse a paired+online peer strictly from mesh state.json (SSRF allowlist). */
int hub_mesh_lookup_peer(const char *mesh_json, const char *node_id,
			 struct hub_peer_entry *out);
int hub_mesh_lookup_peer_ex(const char *mesh_json, const char *node_id,
			    struct hub_peer_entry *out, int allow_loopback);

/* Extract leader redirect info from mesh state.json for GET /cluster. */
int hub_mesh_parse_leader(const char *mesh_json, struct hub_leader_info *out);
int hub_mesh_parse_leader_ex(const char *mesh_json, struct hub_leader_info *out,
			     int allow_loopback);

/* Validate raw request target and check for path traversal / control chars. */
int hub_proxy_path_safe(const char *target);

/* Validate node_id strictly ([A-Za-z0-9_-]{1,15}). */
int hub_proxy_node_id_valid(const char *id);

/* Validate /api/mesh/<subpath> against strict endpoint allowlist. */
int hub_proxy_mesh_subpath_valid(const char *sub);

/* Return 1 if original request headers request a WebSocket upgrade. */
int hub_proxy_is_ws_upgrade(const char *orig_hdrs, size_t orig_hdr_len);

/* Build sanitized upstream HTTP/1.1 request buffer (caller frees). */
uint8_t *hub_proxy_build_request(const char *method,
				 const struct hub_proxy_target *tgt,
				 const char *orig_hdrs, size_t orig_hdr_len,
				 const char *body, size_t body_len,
				 size_t *out_len);

#endif /* W1700K_HUB_PROXY_H */
