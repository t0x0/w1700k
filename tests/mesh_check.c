// SPDX-License-Identifier: MIT
/*
 * Pure C11 unit tests for w1700k-meshd (T3-01):
 *   1. FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256 standard test vectors
 *   2. Constant-time compare & hex encode/decode
 *   3. Sliding 64-packet replay window (monotonic, out-of-order, duplicate, stale)
 *   4. Wire beacon & control encode/decode, HMAC verification, tamper rejection
 *   5. Trust mode gating (paired rejects unauthenticated; open strictly 10.77.0.0/24)
 *   6. Deterministic leader election, split-brain tie-breaking, lease failover, step-down
 *   7. RF role partitioning & single-radio assignment dispatch
 *   8. Atomic leader.state output verified directly against w1700k-netd's parser!
 */
#include "mesh.h"
#include "netd.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void assert_hex_eq(const uint8_t *got, size_t len, const char *expected_hex, const char *label)
{
	char hex[129];

	assert(len * 2 < sizeof(hex));
	mesh_hex_encode(got, len, hex, sizeof(hex));
	if (strcmp(hex, expected_hex) != 0) {
		fprintf(stderr, "FAIL %s:\n  got: %s\n  exp: %s\n", label, hex, expected_hex);
		exit(1);
	}
}

static void test_sha256_and_hmac_vectors(void)
{
	uint8_t out[32];

	/* FIPS 180-4 SHA-256("") */
	mesh_sha256((const uint8_t *)"", 0, out);
	assert_hex_eq(out, 32,
		      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		      "sha256_empty");

	/* FIPS 180-4 SHA-256("abc") */
	mesh_sha256((const uint8_t *)"abc", 3, out);
	assert_hex_eq(out, 32,
		      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		      "sha256_abc");

	/* RFC 4231 Test Case 1: Key = 20 x 0x0b, Data = "Hi There" */
	uint8_t k1[20];

	memset(k1, 0x0b, sizeof(k1));
	mesh_hmac_sha256(k1, sizeof(k1), (const uint8_t *)"Hi There", 8, out);
	assert_hex_eq(out, 32,
		      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
		      "rfc4231_tc1");

	/* RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?" */
	const char *d2 = "what do ya want for nothing?";

	mesh_hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)d2, strlen(d2), out);
	assert_hex_eq(out, 32,
		      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
		      "rfc4231_tc2");

	/* RFC 4231 Test Case 6: Key > 64 bytes (131 x 0xaa) */
	uint8_t k6[131];
	const char *d6 = "Test Using Larger Than Block-Size Key - Hash Key First";

	memset(k6, 0xaa, sizeof(k6));
	mesh_hmac_sha256(k6, sizeof(k6), (const uint8_t *)d6, strlen(d6), out);
	assert_hex_eq(out, 32,
		      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
		      "rfc4231_tc6");

	/* Constant-time compare */
	uint8_t a[32], b[32];

	memset(a, 0x5a, sizeof(a));
	memcpy(b, a, sizeof(b));
	assert(mesh_ct_memcmp(a, b, 32) == 0);
	b[31] ^= 0x01;
	assert(mesh_ct_memcmp(a, b, 32) != 0);
	b[31] ^= 0x01;
	b[0] ^= 0x80;
	assert(mesh_ct_memcmp(a, b, 32) != 0);

	/* Hex decode validation */
	uint8_t decoded[32];

	assert(mesh_hex_decode("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
			       decoded, 32) == 0);
	assert(decoded[0] == 0x00 && decoded[15] == 0xff && decoded[31] == 0xff);
	assert(mesh_hex_decode("short", decoded, 32) != 0);
	assert(mesh_hex_decode("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
			       decoded, 32) != 0);
}

static void test_replay_window(void)
{
	struct mesh_replay_win w;

	memset(&w, 0, sizeof(w));
	assert(mesh_replay_check(&w, 0) != 0);   /* seq 0 always rejected */
	assert(mesh_replay_check(&w, 10) == 0);
	assert(mesh_replay_check(&w, 10) != 0);  /* exact duplicate rejected */
	assert(mesh_replay_check(&w, 12) == 0);
	assert(mesh_replay_check(&w, 11) == 0);  /* out-of-order within window accepted once */
	assert(mesh_replay_check(&w, 11) != 0);  /* duplicate out-of-order rejected */
	assert(mesh_replay_check(&w, 100) == 0); /* jump > 64 resets window cleanly */
	assert(mesh_replay_check(&w, 36) != 0);  /* 100 - 36 = 64 -> outside window, rejected */
	assert(mesh_replay_check(&w, 37) == 0);  /* 100 - 37 = 63 -> edge of window, accepted */
	assert(mesh_replay_check(&w, 37) != 0);  /* duplicate edge rejected */
}

static void test_wire_encode_decode_and_hmac(void)
{
	uint8_t key[MESH_KEY_LEN], wrong_key[MESH_KEY_LEN];

	for (size_t i = 0; i < MESH_KEY_LEN; i++) {
		key[i] = (uint8_t)(0x10 + i);
		wrong_key[i] = (uint8_t)(0x90 + i);
	}

	struct mesh_packet tx;

	memset(&tx, 0, sizeof(tx));
	tx.msg_type = MESH_MSG_BEACON;
	tx.flags = MESH_FLAG_IS_LEADER;
	snprintf(tx.node_id, sizeof(tx.node_id), "a1b2");
	tx.mac[0] = 0x02; tx.mac[1] = 0x00; tx.mac[2] = 0x00;
	tx.mac[3] = 0x00; tx.mac[4] = 0xa1; tx.mac[5] = 0xb2;
	tx.http_port = 80;
	tx.mesh_port = 57030;
	tx.leader_prio = 100;
	tx.advertise_ip = 0x0a4d0001u; /* 10.77.0.1 */
	tx.epoch = 7;
	tx.seq = 42;
	tx.uptime_s = 1234;
	tx.caps_mask = MESH_CAP_RX | MESH_CAP_GPS;
	snprintf(tx.active_svc, sizeof(tx.active_svc), "sniffer");
	snprintf(tx.assigned_role, sizeof(tx.assigned_role), "sniffer+sigwatch");
	snprintf(tx.perm_host, sizeof(tx.perm_host), "w1700k-a1b2.local");
	snprintf(tx.serial, sizeof(tx.serial), "SIM-UNIT-A1B2");

	uint8_t wire[MESH_PACKET_SIZE];

	assert(mesh_packet_encode(&tx, key, 1, wire) == 0);
	assert(mesh_packet_verify(wire, sizeof(wire), key) == 0);
	assert(mesh_packet_verify(wire, sizeof(wire), wrong_key) != 0);

	struct mesh_packet rx;

	assert(mesh_packet_decode(wire, sizeof(wire), &rx) == 0);
	assert(strcmp(rx.node_id, "a1b2") == 0);
	assert(rx.http_port == 80 && rx.mesh_port == 57030);
	assert(rx.advertise_ip == 0x0a4d0001u);
	assert(rx.epoch == 7 && rx.seq == 42 && rx.uptime_s == 1234);
	assert(strcmp(rx.active_svc, "sniffer") == 0);
	assert(strcmp(rx.assigned_role, "sniffer+sigwatch") == 0);
	assert(strcmp(rx.perm_host, "w1700k-a1b2.local") == 0);
	assert(strcmp(rx.serial, "SIM-UNIT-A1B2") == 0);

	/* Flip 1 bit in serial payload -> HMAC must fail */
	wire[130] ^= 0x01;
	assert(mesh_packet_verify(wire, sizeof(wire), key) != 0);
	wire[130] ^= 0x01;
	assert(mesh_packet_verify(wire, sizeof(wire), key) == 0);

	/* Legacy 160-byte V1 packet backward compatibility */
	uint8_t wire_v1[MESH_PACKET_V1_SIZE];

	memcpy(wire_v1, wire, MESH_HMAC_V1_OFFSET);
	mesh_hmac_sha256(key, MESH_KEY_LEN, wire_v1, MESH_HMAC_V1_OFFSET, wire_v1 + MESH_HMAC_V1_OFFSET);
	assert(mesh_packet_verify(wire_v1, sizeof(wire_v1), key) == 0);
	assert(mesh_packet_decode(wire_v1, sizeof(wire_v1), &rx) == 0);
	assert(strcmp(rx.node_id, "a1b2") == 0);
	assert(rx.serial[0] == '\0');

	/* Flip 1 bit in payload -> HMAC must fail */
	wire[45] ^= 0x01;
	assert(mesh_packet_verify(wire, sizeof(wire), key) != 0);
	wire[45] ^= 0x01;
	assert(mesh_packet_verify(wire, sizeof(wire), key) == 0);

	/* Truncated / bad magic rejected */
	assert(mesh_packet_decode(wire, sizeof(wire) - 1, &rx) != 0);
	wire[0] = 'X';
	assert(mesh_packet_decode(wire, sizeof(wire), &rx) != 0);
}

static void test_election_failover_stepdown_and_netd_interop(void)
{
	uint8_t key[MESH_KEY_LEN], other_key[MESH_KEY_LEN];

	memset(key, 0x42, sizeof(key));
	memset(other_key, 0x99, sizeof(other_key));

	/* Node A (lower MAC -> natural leader) and Node B (higher MAC -> follower) */
	uint8_t mac_a[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
	uint8_t mac_b[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 };
	uint8_t mac_rogue[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 }; /* lower MAC, wrong key! */

	struct mesh_cluster *a = calloc(1, sizeof(*a));
	struct mesh_cluster *b = calloc(1, sizeof(*b));
	struct mesh_cluster *rogue = calloc(1, sizeof(*rogue));
	char *jbuf = malloc(8192);

	assert(a && b && rogue && jbuf);

	mesh_cluster_init(a, "0001", mac_a, "w1700k");
	mesh_cluster_init(b, "0002", mac_b, "w1700k");
	mesh_cluster_init(rogue, "0000", mac_rogue, "w1700k");

	/* Default trust mode MUST be open */
	assert(a->trust_mode == MESH_TRUST_OPEN);
	assert(b->trust_mode == MESH_TRUST_OPEN);

	/* Switch to explicit paired (PSK) mode for strict HMAC-SHA256 verification */
	assert(mesh_cluster_set_trust_mode(a, MESH_TRUST_PAIRED, 100) == 0);
	assert(mesh_cluster_set_trust_mode(b, MESH_TRUST_PAIRED, 100) == 0);
	assert(mesh_cluster_set_trust_mode(rogue, MESH_TRUST_PAIRED, 100) == 0);

	a->own_ip = 0x0a4d0001u;
	b->own_ip = 0x0a4d0064u;
	rogue->own_ip = 0xc0a80150u; /* 192.168.1.80 */

	mesh_cluster_set_key(a, key);
	mesh_cluster_set_key(b, key);
	mesh_cluster_set_key(rogue, other_key);

	/* Standalone: both initially elect themselves cleanly */
	assert(a->is_leader == 1 && a->lease_valid == 1);
	assert(b->is_leader == 1 && b->lease_valid == 1);

	uint64_t t = 1000;
	struct mesh_packet pkt;
	uint8_t wire[MESH_PACKET_SIZE];

	/* Rogue with wrong key CANNOT steal leadership despite lower MAC! */
	mesh_cluster_build_beacon(rogue, t, &pkt);
	assert(mesh_packet_encode(&pkt, other_key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(a, wire, sizeof(wire), rogue->own_ip, 57030, t, NULL, NULL) == 0);
	assert(a->is_leader == 1 && strcmp(a->leader_id, "0001") == 0);
	/* Even if rogue sets OPEN_TRUST flag, paired mode MUST reject unauthenticated peers */
	pkt.flags |= MESH_FLAG_OPEN_TRUST;
	pkt.seq++;
	assert(mesh_packet_encode(&pkt, other_key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(a, wire, sizeof(wire), rogue->own_ip, 57030, t + 100, NULL, NULL) == 0);
	assert(a->is_leader == 1);

	/* Rogue cannot inject ROLE_ASSIGN without valid HMAC */
	assert(mesh_cluster_build_role_assign(rogue, "0001", "droneid", &pkt) == 0);
	assert(mesh_packet_encode(&pkt, other_key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(a, wire, sizeof(wire), rogue->own_ip, 57030, t + 200, NULL, NULL) == -1);
	assert(a->pending_role_apply == 0);

	/* Node A and Node B exchange authenticated beacons -> A wins (lowest MAC) */
	mesh_cluster_build_beacon(a, t + 300, &pkt);
	assert(mesh_packet_encode(&pkt, key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t + 300, NULL, NULL) == 1);
	/* Exact replay of A's beacon rejected on B */
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t + 301, NULL, NULL) == -1);

	mesh_cluster_build_beacon(b, t + 350, &pkt);
	assert(mesh_packet_encode(&pkt, key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(a, wire, sizeof(wire), b->own_ip, 57030, t + 350, NULL, NULL) == 1);

	assert(a->is_leader == 1 && a->lease_valid == 1 && strcmp(a->leader_id, "0001") == 0);
	assert(b->is_leader == 0 && b->lease_valid == 0 && strcmp(b->leader_id, "0001") == 0);

	/* Verify leader.state output matches w1700k-netd's exact parser! */
	char lstate_a[256], lstate_b[256];
	struct netd_mdns_ctx mdns_a, mdns_b;

	netd_mdns_init(&mdns_a, "w1700k", mac_a, 1);
	netd_mdns_init(&mdns_b, "w1700k", mac_b, 1);

	assert(mesh_cluster_format_leader_state(a, lstate_a, sizeof(lstate_a)) > 0);
	assert(mesh_cluster_format_leader_state(b, lstate_b, sizeof(lstate_b)) > 0);

	struct netd_leader_state ls_a, ls_b;

	assert(netd_mdns_parse_leader_str(lstate_a, "w1700k", &ls_a) == 0);
	assert(netd_mdns_parse_leader_str(lstate_b, "w1700k", &ls_b) == 0);
	assert(ls_a.mesh_active == 1 && ls_a.is_leader == 1 && ls_a.epoch == a->epoch);
	assert(ls_b.mesh_active == 1 && ls_b.is_leader == 0);

	/* Apply follower state to mdns_b -> triggers 2x Goodbye TTL=0 */
	assert(netd_mdns_apply_leader(&mdns_b, &ls_b, t + 400) == -1);
	assert(mdns_b.goodbye_remaining == 2 && mdns_b.leader.is_leader == 0);

	/* Test Role Partitioning: leader A partitions counter-uas -> A=sniffer+sigwatch, B=droneid */
	int assigned = mesh_cluster_partition_preset(a, "counter-uas", t + 500);

	assert(assigned == 2);
	assert(strcmp(a->assigned_role, "sniffer+sigwatch") == 0);
	assert(a->pending_role_apply == 1);

	struct mesh_packet role_pkt, ack_pkt;
	uint32_t dst_ip = 0;
	uint16_t dst_port = 0;
	int want_ack = 0;

	assert(mesh_cluster_assign_role(a, "0002", "droneid", t + 550, &role_pkt, &dst_ip, &dst_port) == 1);
	assert(dst_ip == b->own_ip);
	assert(mesh_packet_encode(&role_pkt, key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t + 560, &want_ack, &ack_pkt) == 1);
	assert(want_ack == 1 && b->pending_role_apply == 1 && strcmp(b->assigned_role, "droneid") == 0);

	/* Regression (Blocker #2): 16-char "sniffer+sigwatch" role MUST round-trip without truncation */
	assert(mesh_cluster_assign_role(a, "0002", "sniffer+sigwatch", t + 565, &role_pkt, &dst_ip, &dst_port) == 1);
	assert(strcmp(role_pkt.assigned_role, "sniffer+sigwatch") == 0);
	assert(mesh_packet_encode(&role_pkt, key, 1, wire) == 0);
	b->pending_role_apply = 0;
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t + 566, &want_ack, &ack_pkt) == 1);
	assert(want_ack == 1 && b->pending_role_apply == 1 && strcmp(b->assigned_role, "sniffer+sigwatch") == 0);
	assert(strcmp(ack_pkt.assigned_role, "sniffer+sigwatch") == 0);

	/* Regression (Blocker #1): spoofed unauthenticated beacon matching paired leader node_id "0001"
	 * MUST be rejected (-1) and MUST NOT overwrite IP/MAC or de-pair/eject the leader! */
	struct mesh_packet spoof;

	memset(&spoof, 0, sizeof(spoof));
	spoof.msg_type = MESH_MSG_BEACON;
	snprintf(spoof.node_id, sizeof(spoof.node_id), "0001");
	spoof.mac[0] = 0xde; spoof.mac[5] = 0xad;
	spoof.advertise_ip = 0x01020304u;
	spoof.http_port = 9999;
	spoof.seq = 99999;
	assert(mesh_packet_encode(&spoof, other_key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), 0xc0a80199u, 57030, t + 570, NULL, NULL) == -1);
	assert(b->is_leader == 0 && strcmp(b->leader_id, "0001") == 0);
	assert(b->peers[0].paired == 1 && b->peers[0].ip == a->own_ip && b->peers[0].http_port == 80);

	/* Regression (Blocker #1): untrusted new beacon MUST record src_ip (never spoofed advertise_ip)
	 * and MUST NOT evict an offline paired peer when all MESH_MAX_PEERS slots are occupied */
	snprintf(spoof.node_id, sizeof(spoof.node_id), "unp01");
	spoof.advertise_ip = 0x0a4d0009u; /* spoofed fallback IP */
	assert(mesh_packet_encode(&spoof, other_key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), 0xc0a80199u, 57030, t + 575, NULL, NULL) == 0);
	int found_unp = 0;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		if (b->peers[i].in_use && strcmp(b->peers[i].node_id, "unp01") == 0) {
			assert(b->peers[i].paired == 0);
			assert(b->peers[i].ip == 0xc0a80199u); /* src_ip, NOT spoofed advertise_ip */
			found_unp = 1;
		}
	}
	assert(found_unp == 1);

	/* Fill remaining slots with offline paired peers and verify untrusted flood cannot evict them */
	struct mesh_cluster *ev = calloc(1, sizeof(*ev));

	assert(ev != NULL);
	mesh_cluster_init(ev, "self", mac_b, "w1700k");
	assert(mesh_cluster_set_trust_mode(ev, MESH_TRUST_PAIRED, 100) == 0);
	mesh_cluster_set_key(ev, key);
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		ev->peers[i].in_use = 1;
		ev->peers[i].paired = 1;
		ev->peers[i].online = 0;
		ev->peers[i].last_seen_ms = 100 + (uint64_t)i;
		snprintf(ev->peers[i].node_id, sizeof(ev->peers[i].node_id), "pair%02d", i);
	}
	snprintf(spoof.node_id, sizeof(spoof.node_id), "flood1");
	assert(mesh_packet_encode(&spoof, other_key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(ev, wire, sizeof(wire), 0xc0a80199u, 57030, 500, NULL, NULL) == -1);
	for (int i = 0; i < MESH_MAX_PEERS; i++)
		assert(ev->peers[i].paired == 1 && strncmp(ev->peers[i].node_id, "pair", 4) == 0);
	free(ev);

	/* Graceful step-down on A -> B immediately takes over with epoch + 1! */
	uint64_t old_epoch = b->epoch;
	struct mesh_packet sd;

	mesh_cluster_build_stepdown(a, &sd);
	mesh_cluster_stepdown(a, t + 600);
	assert(a->is_leader == 0 && a->lease_valid == 0);
	assert(mesh_packet_encode(&sd, key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t + 610, NULL, NULL) == 1);
	assert(b->is_leader == 1 && b->lease_valid == 1 && b->epoch == old_epoch + 1);

	/* Atomic file write + netd_mdns_load_leader_file integration */
	char tmp_path[128];

	snprintf(tmp_path, sizeof(tmp_path), "/tmp/w1700k-mesh-check-%ld.state", (long)getpid());
	assert(mesh_cluster_write_leader_state_atomic(b, tmp_path) == 0);
	/* B transitioned from follower -> leader -> netd schedules 3x Cache-Flush takeover burst! */
	assert(netd_mdns_load_leader_file(&mdns_b, tmp_path, t + 620) == 1);
	assert(mdns_b.leader.is_leader == 1 && mdns_b.announce_remaining == 3);
	unlink(tmp_path);

	/* Hard crash failover: B goes silent past lease_ms -> A's stepdown expires & A takes back over */
	uint64_t t_failover = t + 600 + a->stepdown_hold_ms + a->lease_ms + 100;

	assert(mesh_cluster_elect(a, t_failover) == 1);
	assert(a->is_leader == 1 && a->lease_valid == 1);

	/* State JSON formatting check (no raw key leak!) */
	int jlen = mesh_cluster_format_state_json(a, t_failover, jbuf, 8192);

	assert(jlen > 0);
	assert(strstr(jbuf, "\"is_leader\":true") != NULL);
	assert(strstr(jbuf, "\"floating_host\":\"w1700k.local\"") != NULL);
	assert(strstr(jbuf, "42424242424242424242424242424242") == NULL); /* key must never leak */
	free(jbuf);
	free(rogue);
	free(b);
	free(a);
}

static void test_open_mode_lan_subnets_and_live_trust_switch(void)
{
	/* Verify default OPEN mode auto-links sibling units with ZERO PSK on BOTH:
	 *  - disconnected 10.77.0.x fallback LAN
	 *  - private DHCP LANs (192.168.50.x, 10.x.x.x, 172.16.x.x)
	 * while still rejecting public IPs, self-MAC spoofs, invalid IPs, and privileged ports! */
	uint8_t mac_a[6] = { 0x02, 0x11, 0x22, 0x33, 0x00, 0x01 };
	uint8_t mac_b[6] = { 0x02, 0x11, 0x22, 0x33, 0x00, 0x02 };
	uint8_t mac_c[6] = { 0x02, 0x11, 0x22, 0x33, 0x00, 0x03 };
	uint8_t mac_pub[6] = { 0x02, 0x11, 0x22, 0x33, 0x00, 0x00 }; /* lower MAC, public IP */

	static const uint32_t subnets[][2] = {
		{ 0x0a4d0001u, 0x0a4d0002u }, /* 10.77.0.1 / 10.77.0.2 (disconnected fallback) */
		{ 0xc0a8320au, 0xc0a8320bu }, /* 192.168.50.10 / 192.168.50.11 (private DHCP LAN) */
		{ 0xac100501u, 0xac100502u }, /* 172.16.5.1 / 172.16.5.2 (RFC1918 private LAN) */
		{ 0x0a010203u, 0x0a010204u }, /* 10.1.2.3 / 10.1.2.4 (RFC1918 10/8 LAN) */
	};

	for (size_t s = 0; s < sizeof(subnets) / sizeof(subnets[0]); s++) {
		struct mesh_cluster *a = calloc(1, sizeof(*a));
		struct mesh_cluster *b = calloc(1, sizeof(*b));

		assert(a && b);
		mesh_cluster_init(a, "sib-a", mac_a, "w1700k");
		mesh_cluster_init(b, "sib-b", mac_b, "w1700k");
		assert(a->trust_mode == MESH_TRUST_OPEN);
		assert(b->trust_mode == MESH_TRUST_OPEN);
		assert(a->has_key == 0 && b->has_key == 0);

		a->own_ip = subnets[s][0];
		b->own_ip = subnets[s][1];

		uint64_t t = 5000;
		struct mesh_packet pkt;
		uint8_t wire[MESH_PACKET_SIZE];

		/* A -> B unsigned open beacon (zero PSK) */
		mesh_cluster_build_beacon(a, t, &pkt);
		assert((pkt.flags & MESH_FLAG_OPEN_TRUST) != 0);
		assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
		assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t, NULL, NULL) == 1);

		/* B -> A unsigned open beacon (zero PSK) */
		mesh_cluster_build_beacon(b, t + 50, &pkt);
		assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
		assert(mesh_cluster_on_packet(a, wire, sizeof(wire), b->own_ip, 57030, t + 50, NULL, NULL) == 1);

		/* Deterministic election: A (lowest MAC) wins, B becomes follower */
		assert(a->is_leader == 1 && a->lease_valid == 1 && strcmp(a->leader_id, "sib-a") == 0);
		assert(b->is_leader == 0 && b->lease_valid == 0 && strcmp(b->leader_id, "sib-a") == 0);
		assert(b->peers[0].paired == 1 && b->peers[0].hmac_authed == 0 && b->peers[0].ip == a->own_ip);

		/* Verify leader.state parses cleanly in w1700k-netd */
		char lsa_s[256], lsb_s[256];
		struct netd_leader_state lsa, lsb;

		assert(mesh_cluster_format_leader_state(a, lsa_s, sizeof(lsa_s)) > 0);
		assert(mesh_cluster_format_leader_state(b, lsb_s, sizeof(lsb_s)) > 0);
		assert(netd_mdns_parse_leader_str(lsa_s, "w1700k", &lsa) == 0);
		assert(netd_mdns_parse_leader_str(lsb_s, "w1700k", &lsb) == 0);
		assert(lsa.is_leader == 1 && lsb.is_leader == 0);

		/* Live switch open -> paired on B immediately drops open-linked peer A & promotes B! */
		assert(mesh_cluster_set_trust_mode(b, MESH_TRUST_PAIRED, t + 100) == 0);
		assert(b->trust_mode == MESH_TRUST_PAIRED);
		assert(b->peers[0].paired == 0);
		assert(b->is_leader == 1 && b->lease_valid == 1 && strcmp(b->leader_id, "sib-b") == 0);

		/* Subsequent open beacon from A is NOT trusted while B is in paired mode */
		mesh_cluster_build_beacon(a, t + 150, &pkt);
		assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
		assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t + 150, NULL, NULL) == 0);
		assert(b->is_leader == 1 && b->peers[0].paired == 0);

		/* Switch back paired -> open: next beacon from A re-links automatically! */
		assert(mesh_cluster_set_trust_mode(b, MESH_TRUST_OPEN, t + 200) == 0);
		mesh_cluster_build_beacon(a, t + 250, &pkt);
		assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
		assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t + 250, NULL, NULL) == 1);
		assert(b->is_leader == 0 && strcmp(b->leader_id, "sib-a") == 0 && b->peers[0].paired == 1);

		free(b);
		free(a);
	}

	/* Sanity / spoof / SSRF rejections in OPEN mode */
	struct mesh_cluster *n = calloc(1, sizeof(*n));
	struct mesh_cluster *ext = calloc(1, sizeof(*ext));

	assert(n && ext);
	mesh_cluster_init(n, "lan-1", mac_a, "w1700k");
	mesh_cluster_init(ext, "pub-0", mac_pub, "w1700k");
	n->own_ip = 0xc0a8320au;

	struct mesh_packet pkt;
	uint8_t wire[MESH_PACKET_SIZE];

	/* 1. Public IP (8.8.8.8) MUST NOT auto-link even in OPEN mode */
	mesh_cluster_build_beacon(ext, 1000, &pkt);
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(n, wire, sizeof(wire), 0x08080808u, 57030, 1000, NULL, NULL) == 0);
	assert(n->is_leader == 1 && strcmp(n->leader_id, "lan-1") == 0);

	/* 2. Multicast / unspecified / broadcast src_ip rejected (-1) */
	pkt.seq++;
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(n, wire, sizeof(wire), 0x00000000u, 57030, 1010, NULL, NULL) == -1);
	assert(mesh_cluster_on_packet(n, wire, sizeof(wire), 0xe0000001u, 57030, 1011, NULL, NULL) == -1);
	assert(mesh_cluster_on_packet(n, wire, sizeof(wire), 0xffffffffu, 57030, 1012, NULL, NULL) == -1);

	/* 3. Self-MAC spoof (different node_id, matching our MAC) rejected (-1) */
	mesh_cluster_build_beacon(ext, 1020, &pkt);
	memcpy(pkt.mac, mac_a, 6);
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(n, wire, sizeof(wire), 0xc0a83214u, 57030, 1020, NULL, NULL) == -1);

	/* 4. Privileged non-HTTP port (22 = SSH) rejected (-1) */
	mesh_cluster_build_beacon(ext, 1030, &pkt);
	pkt.http_port = 22;
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(n, wire, sizeof(wire), 0xc0a83214u, 57030, 1030, NULL, NULL) == -1);

	/* 5. Open-mode peer MUST bind to actual UDP src_ip, ignoring spoofed advertise_ip */
	struct mesh_cluster *c = calloc(1, sizeof(*c));

	assert(c != NULL);
	mesh_cluster_init(c, "sib-c", mac_c, "w1700k");
	c->own_ip = 0x08080404u; /* spoofed advertise_ip */
	mesh_cluster_build_beacon(c, 1040, &pkt);
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(n, wire, sizeof(wire), 0xc0a83215u, 57030, 1040, NULL, NULL) == 1);
	int checked_c = 0;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		if (n->peers[i].in_use && strcmp(n->peers[i].node_id, "sib-c") == 0) {
			assert(n->peers[i].ip == 0xc0a83215u); /* src_ip, NOT spoofed 8.8.4.4 */
			assert(n->peers[i].paired == 1 && n->peers[i].hmac_authed == 0);
			checked_c = 1;
		}
	}
	assert(checked_c == 1);

	free(c);
	free(ext);
	free(n);
}

static void test_bug_mesh_dhcp_01_regressions(void)
{
	/* 1. Replay-window reset on offline transition (1 -> 0 at lease_ms) so RTC-less
	 *    hardware daemon restarts (tx_seq=1) reconnect immediately without 60s lockout. */
	uint8_t key[MESH_KEY_LEN];

	memset(key, 0x55, sizeof(key));
	uint8_t mac_a[6] = { 0x02, 0x22, 0x33, 0x44, 0x00, 0x01 };
	uint8_t mac_b[6] = { 0x02, 0x22, 0x33, 0x44, 0x00, 0x02 };

	struct mesh_cluster *a = calloc(1, sizeof(*a));
	struct mesh_cluster *b = calloc(1, sizeof(*b));

	assert(a && b);
	mesh_cluster_init(a, "rst-a", mac_a, "w1700k");
	mesh_cluster_init(b, "rst-b", mac_b, "w1700k");
	a->own_ip = 0xc0a8320au; /* 192.168.50.10 */
	b->own_ip = 0xc0a8320bu; /* 192.168.50.11 */
	a->tx_seq = 500;

	struct mesh_packet pkt;
	uint8_t wire[MESH_PACKET_SIZE];
	uint64_t t = 10000;

	/* B receives A's beacon with seq=501 */
	mesh_cluster_build_beacon(a, t, &pkt);
	assert(pkt.seq == 501);
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t, NULL, NULL) == 1);
	assert(b->is_leader == 0 && strcmp(b->leader_id, "rst-a") == 0);

	/* Simulate RTC-less restart of A: tx_seq restarts at 1 */
	a->tx_seq = 0;
	mesh_cluster_build_beacon(a, t + 500, &pkt);
	assert(pkt.seq == 1);
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	/* While peer A is still online (< lease_ms), stale seq=1 MUST be rejected by replay defense */
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t + 500, NULL, NULL) == -1);

	/* Once lease_ms elapses, peer A transitions online 1 -> 0 and resets p->replay */
	uint64_t t_off = t + b->lease_ms + 10;

	assert(mesh_cluster_elect(b, t_off) == 1);
	assert(b->is_leader == 1);
	assert(b->peers[0].in_use == 1 && b->peers[0].online == 0 && b->peers[0].replay.initialized == 0);

	/* Immediately after offline transition (well before 60s peer_expire_ms), restarted A with seq=1 reconnects! */
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t_off + 100, NULL, NULL) == 1);
	assert(b->peers[0].online == 1 && b->is_leader == 0 && strcmp(b->leader_id, "rst-a") == 0);

	/* 2. Same-subnet open-trust acceptance for non-RFC1918 lab/corporate DHCP subnets
	 *    (using RFC 5737 TEST-NET-2 198.51.100.0/24). */
	struct mesh_local_subnet subs[1] = {
		{ .ip = 0xc633640au, .mask = 0xffffff00u }, /* 198.51.100.10/24 */
	};

	mesh_cluster_set_local_subnets(b, subs, 1);
	assert(mesh_cluster_ip_on_local_subnet(b, 0xc633640bu) == 1); /* 198.51.100.11 same subnet */
	assert(mesh_cluster_ip_on_local_subnet(b, 0xc633650bu) == 0); /* 198.51.101.11 other subnet */
	assert(mesh_cluster_ip_on_local_subnet(b, 0x7f000001u) == 0); /* loopback never matched */

	struct mesh_cluster *lab = calloc(1, sizeof(*lab));
	uint8_t mac_lab[6] = { 0x02, 0x22, 0x33, 0x44, 0x00, 0x03 };

	assert(lab != NULL);
	mesh_cluster_init(lab, "lab-1", mac_lab, "w1700k");
	lab->own_ip = 0xc633640bu;
	mesh_cluster_build_beacon(lab, t_off + 200, &pkt);
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	/* Same-subnet non-RFC1918 peer IS trusted in open mode */
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), 0xc633640bu, 57030, t_off + 200, NULL, NULL) == 1);

	/* Different non-RFC1918 subnet (203.0.113.5) is STILL NOT trusted in open mode */
	struct mesh_cluster *ext = calloc(1, sizeof(*ext));
	uint8_t mac_ext[6] = { 0x02, 0x22, 0x33, 0x44, 0x00, 0x04 };

	assert(ext != NULL);
	mesh_cluster_init(ext, "ext-1", mac_ext, "w1700k");
	mesh_cluster_build_beacon(ext, t_off + 250, &pkt);
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), 0xcb007105u, 57030, t_off + 250, NULL, NULL) == 0);

	/* 3. Paired-mode src_ip preservation: peer's secondary fallback advertise_ip (10.77.0.1)
	 *    MUST NOT override real reachable DHCP LAN UDP src_ip (192.168.50.10)! */
	assert(mesh_cluster_set_trust_mode(a, MESH_TRUST_PAIRED, t_off + 300) == 0);
	assert(mesh_cluster_set_trust_mode(b, MESH_TRUST_PAIRED, t_off + 300) == 0);
	mesh_cluster_set_key(a, key);
	mesh_cluster_set_key(b, key);

	a->own_ip = 0x0a4d0001u; /* secondary fallback IP in pkt.advertise_ip */
	mesh_cluster_build_beacon(a, t_off + 350, &pkt);
	assert(pkt.advertise_ip == 0x0a4d0001u);
	assert(mesh_packet_encode(&pkt, key, 1, wire) == 0);
	/* Packet arrives over DHCP LAN from src_ip = 192.168.50.10 */
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), 0xc0a8320au, 57030, t_off + 350, NULL, NULL) == 1);
	int found_a = 0;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		if (b->peers[i].in_use && strcmp(b->peers[i].node_id, "rst-a") == 0) {
			assert(b->peers[i].paired == 1 && b->peers[i].hmac_authed == 1);
			assert(b->peers[i].ip == 0xc0a8320au); /* MUST stay 192.168.50.10, NOT 10.77.0.1! */
			found_a = 1;
		}
	}
	assert(found_a == 1);

	/* When src_ip IS loopback (127.0.0.1) in paired mode, valid advertise_ip fallback still works */
	mesh_cluster_build_beacon(a, t_off + 400, &pkt);
	assert(mesh_packet_encode(&pkt, key, 1, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), 0x7f000001u, 57030, t_off + 400, NULL, NULL) == 1);
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		if (b->peers[i].in_use && strcmp(b->peers[i].node_id, "rst-a") == 0)
			assert(b->peers[i].ip == 0x0a4d0001u);
	}

	free(ext);
	free(lab);
	free(b);
	free(a);
}

static void test_batch4_security_and_wire_regressions(void)
{
	/* 1. node_id max 8 chars (matches wire field), plus ddc/auracast/ism valid roles */
	assert(mesh_node_id_valid("12345678") == 1);
	assert(mesh_node_id_valid("123456789") == 0);
	assert(mesh_role_valid("ddc") == 1);
	assert(mesh_role_valid("auracast") == 1);
	assert(mesh_role_valid("ism") == 1);

	/* 2. perm_host preserves .local suffix even with max-length base_host + node_id */
	struct mesh_cluster *a = calloc(1, sizeof(*a));
	struct mesh_cluster *b = calloc(1, sizeof(*b));
	uint8_t mac_a[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x01 };
	uint8_t mac_b[6] = { 0x02, 0xaa, 0x00, 0x00, 0x00, 0x02 };
	uint8_t wire[MESH_PACKET_SIZE];

	assert(a && b);
	mesh_cluster_init(a, "12345678", mac_a, "longhost1234");
	mesh_cluster_init(b, "87654321", mac_b, "w1700k");
	assert(strlen(a->perm_host) < MESH_HOST_MAX);
	assert(strstr(a->perm_host, ".local") != NULL);

	a->own_ip = 0xc0a83201u;
	b->own_ip = 0xc0a83202u;
	uint64_t t = 10000;

	/* Converge A (leader, lower MAC) and B (follower) */
	struct mesh_packet pkt;

	mesh_cluster_build_beacon(a, t, &pkt);
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t, NULL, NULL) == 1);
	mesh_cluster_build_beacon(b, t + 10, &pkt);
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(a, wire, sizeof(wire), b->own_ip, 57030, t + 10, NULL, NULL) == 1);
	mesh_cluster_elect(a, t + 20);
	mesh_cluster_elect(b, t + 20);
	assert(a->is_leader == 1 && b->is_leader == 0);

	/* 3. Non-leader follower (B) forging MESH_FLAG_IS_LEADER on ROLE_ASSIGN MUST be rejected by A */
	struct mesh_packet bogus_role;

	memset(&bogus_role, 0, sizeof(bogus_role));
	bogus_role.msg_type = MESH_MSG_ROLE_ASSIGN;
	bogus_role.flags = MESH_FLAG_IS_LEADER | MESH_FLAG_OPEN_TRUST;
	bogus_role.leader_prio = b->base_prio;
	bogus_role.epoch = a->epoch;
	bogus_role.seq = ++b->tx_seq;
	snprintf(bogus_role.node_id, sizeof(bogus_role.node_id), "%s", b->node_id);
	snprintf(bogus_role.target_node_id, sizeof(bogus_role.target_node_id), "%s", a->node_id);
	memcpy(bogus_role.mac, mac_b, 6);
	bogus_role.advertise_ip = b->own_ip;
	bogus_role.http_port = 80;
	snprintf(bogus_role.assigned_role, sizeof(bogus_role.assigned_role), "droneid");
	assert(mesh_packet_encode(&bogus_role, NULL, 0, wire) == 0);
	int want_ack = 0;
	struct mesh_packet ack;

	assert(mesh_cluster_on_packet(a, wire, sizeof(wire), b->own_ip, 57030, t + 30, &want_ack, &ack) == 1);
	assert(want_ack == 0 && a->pending_role_apply == 0 && strcmp(a->assigned_role, "idle") == 0);

	/* 4. UINT64_MAX epoch beacon MUST be rejected without wrapping epoch */
	uint64_t saved_epoch = b->epoch;

	mesh_cluster_build_beacon(a, t + 40, &pkt);
	pkt.epoch = UINT64_MAX;
	assert(mesh_packet_encode(&pkt, NULL, 0, wire) == 0);
	assert(mesh_cluster_on_packet(b, wire, sizeof(wire), a->own_ip, 57030, t + 40, NULL, NULL) == -1);
	assert(b->epoch == saved_epoch);

	free(b);
	free(a);
}

int main(void)
{
	test_sha256_and_hmac_vectors();
	test_replay_window();
	test_wire_encode_decode_and_hmac();
	test_election_failover_stepdown_and_netd_interop();
	test_open_mode_lan_subnets_and_live_trust_switch();
	test_bug_mesh_dhcp_01_regressions();
	test_batch4_security_and_wire_regressions();
	puts("ALL mesh_check C tests passed!");
	return 0;
}
