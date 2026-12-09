/* SPDX-License-Identifier: MIT */
#ifndef W1700K_WG_H
#define W1700K_WG_H

#include <stddef.h>
#include <stdint.h>

#define WG_KEY_LEN         32u
#define WG_KEY_B64_LEN     45u  /* 44 chars + NUL */
#define WG_IFNAME_MAX      16u
#define WG_ADDR_MAX        64u
#define WG_ENDPOINT_MAX    128u
#define WG_ALLOWED_MAX     16u
#define WG_ALLOWED_STR_MAX 512u
#define WG_ERR_MAX         256u

struct wg_cidr {
	int family;          /* AF_INET or AF_INET6 */
	uint8_t ip[16];      /* network byte order (4 bytes for IPv4, 16 for IPv6) */
	uint8_t prefix;      /* 0..32 for IPv4, 0..128 for IPv6 */
};

struct wg_config {
	int enabled;                              /* 1 = start on boot */
	char ifname[WG_IFNAME_MAX];               /* default "wg0" */
	char address[WG_ADDR_MAX];                /* e.g. "10.99.0.2/24" */
	int listen_port;                          /* 0 = auto, 1..65535 */
	int mtu;                                  /* 0 = default (1420), 1280..9000 */
	char private_key[WG_KEY_B64_LEN];         /* 44-char base64 or "" */
	char peer_public_key[WG_KEY_B64_LEN];     /* 44-char base64 or "" */
	char preshared_key[WG_KEY_B64_LEN];       /* 44-char base64 or "" */
	char endpoint[WG_ENDPOINT_MAX];           /* "host:port" or "[v6]:port" or "" */
	char allowed_ips[WG_ALLOWED_STR_MAX];     /* comma-separated CIDRs */
	int persistent_keepalive;                 /* 0..65535 seconds */
	int forward_lan;                          /* 1 = enable IPv4 L3 forwarding */
	int nat_lan;                              /* 1 = masquerade wg->LAN via nftables when forward_lan=1 */
};

struct wg_live_status {
	int kernel_supported;
	int active;                               /* interface exists & IFF_UP */
	int ip_forward_active;                    /* /proc/sys/net/ipv4/ip_forward == 1 */
	int nat_supported;                        /* kernel supports NF_TABLES IPv4 NAT */
	int nat_active;                           /* w1700k_wg nftables masquerade table present */
	int listen_port;
	int persistent_keepalive;
	uint64_t last_handshake_sec;
	uint64_t rx_bytes;
	uint64_t tx_bytes;
	char endpoint[WG_ENDPOINT_MAX];
	char peer_public_key[WG_KEY_B64_LEN];
	char error[WG_ERR_MAX];
};

/* wg_crypto.c */
void wg_b64_encode(const uint8_t in[WG_KEY_LEN], char out[WG_KEY_B64_LEN]);
int wg_b64_decode(const char *in, uint8_t out[WG_KEY_LEN]);
void wg_x25519_pubkey(const uint8_t priv[WG_KEY_LEN], uint8_t pub[WG_KEY_LEN]);
int wg_generate_keypair(char priv_b64[WG_KEY_B64_LEN], char pub_b64[WG_KEY_B64_LEN]);
int wg_generate_psk(char psk_b64[WG_KEY_B64_LEN]);
int wg_derive_pubkey_b64(const char *priv_b64, char pub_b64[WG_KEY_B64_LEN]);
void wg_secure_zero(void *p, size_t n);

/* wg_conf.c */
void wg_config_defaults(struct wg_config *cfg);
int wg_ifname_valid(const char *s);
int wg_parse_cidr(const char *s, struct wg_cidr *out);
int wg_parse_allowed_ips(const char *csv, struct wg_cidr *out, size_t max_out, size_t *count_out);
int wg_parse_endpoint(const char *ep, char *host_out, size_t host_cap, uint16_t *port_out);
int wg_config_validate(const struct wg_config *cfg, int require_complete,
		       char *err, size_t err_cap);
int wg_config_load(const char *path, struct wg_config *cfg, char *err, size_t err_cap);
int wg_config_save(const char *path, const struct wg_config *cfg, char *err, size_t err_cap);
int wg_config_apply_json(const char *json, size_t len, struct wg_config *cfg,
			 int *want_apply_out, int *want_persist_out,
			 char *err, size_t err_cap);
size_t wg_format_status_json(const struct wg_config *cfg, const struct wg_live_status *live,
			     char *buf, size_t cap);

/* wg_netlink.c */
int wg_kernel_supported(void);
int wg_iface_up(const struct wg_config *cfg, char *err, size_t err_cap);
int wg_iface_down(const char *ifname, char *err, size_t err_cap);
void wg_iface_status(const struct wg_config *cfg, struct wg_live_status *out);

/* wg_nat.c */
int wg_ip_forward_get(void);
int wg_ip_forward_set(int enable, char *err, size_t err_cap);
int wg_nat_probe(int *active_out);
int wg_nat_up(const char *ifname, char *err, size_t err_cap);
int wg_nat_down(char *err, size_t err_cap);
size_t wg_nat_build_up_batch(const char *ifname, uint8_t *buf, size_t cap);

#endif /* W1700K_WG_H */
