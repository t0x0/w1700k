// SPDX-License-Identifier: MIT
/*
 * w1700k-wgd — Zero-dependency WireGuard VPN management tool for W1700K.
 *
 * Subcommands:
 *   genkey                         Print JSON {"ok":true,"private_key":"...","public_key":"..."}
 *   pubkey                         Read base64 private key from stdin, print base64 public key
 *   genpsk                         Print JSON {"ok":true,"preshared_key":"..."}
 *   status     [--config FILE]     Print live + config status JSON (secrets redacted)
 *   up         [--config FILE]     Configure and bring up WireGuard tunnel via Netlink
 *   down       [--config FILE]     Tear down WireGuard tunnel via Netlink
 *   apply-json [--config FILE]     Read JSON config update from stdin, validate, save 0600,
 *                                  and optionally bring up/down if "apply":true
 */
#define _GNU_SOURCE
#include "wg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEFAULT_WG_CONF "/etc/w1700k/wireguard.conf"

static void print_json_err(const char *msg)
{
	printf("{\"ok\":false,\"error\":\"");
	for (const unsigned char *p = (const unsigned char *)(msg ? msg : "error"); *p; p++) {
		if (*p == '"' || *p == '\\')
			printf("\\%c", *p);
		else if (*p >= 0x20 && *p < 0x7f)
			putchar(*p);
	}
	printf("\"}\n");
}

static char *read_stdin_all(size_t max_bytes, size_t *len_out)
{
	char *buf = malloc(max_bytes + 1);

	if (!buf)
		return NULL;
	size_t used = 0;

	while (used < max_bytes) {
		ssize_t n = read(STDIN_FILENO, buf + used, max_bytes - used);

		if (n <= 0)
			break;
		used += (size_t)n;
	}
	buf[used] = '\0';
	if (len_out)
		*len_out = used;
	return buf;
}

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-wgd <genkey|pubkey|genpsk|status|up|down|apply-json> [--config PATH]\n");
	return 2;
}

int main(int argc, char **argv)
{
	if (argc < 2)
		return usage();
	const char *cmd = argv[1];
	const char *conf_path = DEFAULT_WG_CONF;
	const char *persist_flag_path = NULL;

	for (int i = 2; i < argc; i++) {
		if (!strcmp(argv[i], "--config") && i + 1 < argc) {
			conf_path = argv[++i];
		} else if (!strcmp(argv[i], "--persist-out") && i + 1 < argc) {
			persist_flag_path = argv[++i];
		} else {
			return usage();
		}
	}

	if (!strcmp(cmd, "genkey")) {
		char priv[WG_KEY_B64_LEN], pub[WG_KEY_B64_LEN];

		if (wg_generate_keypair(priv, pub) != 0) {
			print_json_err("failed to generate random keypair");
			return 1;
		}
		printf("{\"ok\":true,\"private_key\":\"%s\",\"public_key\":\"%s\"}\n", priv, pub);
		wg_secure_zero(priv, sizeof(priv));
		return 0;
	}

	if (!strcmp(cmd, "genpsk")) {
		char psk[WG_KEY_B64_LEN];

		if (wg_generate_psk(psk) != 0) {
			print_json_err("failed to generate preshared key");
			return 1;
		}
		printf("{\"ok\":true,\"preshared_key\":\"%s\"}\n", psk);
		wg_secure_zero(psk, sizeof(psk));
		return 0;
	}

	if (!strcmp(cmd, "pubkey")) {
		size_t n = 0;
		char *in = read_stdin_all(128, &n);

		if (!in)
			return 1;
		while (n > 0 && (in[n - 1] == '\n' || in[n - 1] == '\r' || in[n - 1] == ' '))
			in[--n] = '\0';
		char pub[WG_KEY_B64_LEN];
		int rc = wg_derive_pubkey_b64(in, pub);

		wg_secure_zero(in, 128);
		free(in);
		if (rc != 0) {
			fprintf(stderr, "w1700k-wgd: invalid base64 private key\n");
			return 1;
		}
		printf("%s\n", pub);
		return 0;
	}

	struct wg_config cfg;
	struct wg_live_status live;
	char err[WG_ERR_MAX] = "";
	char out[4096];

	if (wg_config_load(conf_path, &cfg, err, sizeof(err)) != 0) {
		print_json_err(err);
		return 1;
	}

	if (!strcmp(cmd, "status")) {
		wg_iface_status(&cfg, &live);
		wg_format_status_json(&cfg, &live, out, sizeof(out));
		fputs(out, stdout);
		wg_secure_zero(&cfg, sizeof(cfg));
		return 0;
	}

	if (!strcmp(cmd, "up")) {
		if (wg_iface_up(&cfg, err, sizeof(err)) != 0) {
			print_json_err(err);
			wg_secure_zero(&cfg, sizeof(cfg));
			return 1;
		}
		wg_iface_status(&cfg, &live);
		wg_format_status_json(&cfg, &live, out, sizeof(out));
		fputs(out, stdout);
		wg_secure_zero(&cfg, sizeof(cfg));
		return 0;
	}

	if (!strcmp(cmd, "down")) {
		if (wg_iface_down(cfg.ifname, err, sizeof(err)) != 0) {
			print_json_err(err);
			wg_secure_zero(&cfg, sizeof(cfg));
			return 1;
		}
		if (cfg.forward_lan)
			(void)wg_ip_forward_set(0, NULL, 0);
		wg_iface_status(&cfg, &live);
		wg_format_status_json(&cfg, &live, out, sizeof(out));
		fputs(out, stdout);
		wg_secure_zero(&cfg, sizeof(cfg));
		return 0;
	}

	if (!strcmp(cmd, "apply-json")) {
		size_t jlen = 0;
		char *jbuf = read_stdin_all(8192, &jlen);

		if (!jbuf) {
			print_json_err("out of memory");
			wg_secure_zero(&cfg, sizeof(cfg));
			return 1;
		}
		int want_apply = 0, want_persist = 1;
		int old_forward_lan = cfg.forward_lan;
		char old_ifname[WG_IFNAME_MAX];

		snprintf(old_ifname, sizeof(old_ifname), "%s", cfg.ifname);
		int rc = wg_config_apply_json(jbuf, jlen, &cfg, &want_apply, &want_persist,
					      err, sizeof(err));

		wg_secure_zero(jbuf, jlen);
		free(jbuf);
		if (rc != 0) {
			print_json_err(err);
			wg_secure_zero(&cfg, sizeof(cfg));
			return 1;
		}
		if (wg_config_save(conf_path, &cfg, err, sizeof(err)) != 0) {
			print_json_err(err);
			wg_secure_zero(&cfg, sizeof(cfg));
			return 1;
		}
		if (persist_flag_path && persist_flag_path[0]) {
			FILE *pf = fopen(persist_flag_path, "w");

			if (pf) {
				fprintf(pf, "%d\n", want_persist ? 1 : 0);
				fclose(pf);
			}
		}
		if (strcmp(old_ifname, cfg.ifname) != 0)
			(void)wg_iface_down(old_ifname, NULL, 0);
		if (want_apply) {
			if (wg_iface_up(&cfg, err, sizeof(err)) != 0) {
				print_json_err(err);
				wg_secure_zero(&cfg, sizeof(cfg));
				return 1;
			}
			if (old_forward_lan && !cfg.forward_lan)
				(void)wg_ip_forward_set(0, NULL, 0);
		}
		wg_iface_status(&cfg, &live);
		wg_format_status_json(&cfg, &live, out, sizeof(out));
		fputs(out, stdout);
		wg_secure_zero(&cfg, sizeof(cfg));
		return 0;
	}

	wg_secure_zero(&cfg, sizeof(cfg));
	return usage();
}
