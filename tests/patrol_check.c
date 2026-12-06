// SPDX-License-Identifier: MIT
/*
 * Pure C11 unit tests for T1-08 (Single-Radio Patrol Mode Mission Scheduler):
 *   1. Built-in missions (counter-uas, ism-audit, full-sweep) & strict service allowlist (tx rejected!)
 *   2. Mission JSON parsing & validation (custom slots, missions.json override, malformed rejection)
 *   3. Slot rotation, single-radio transition plan, cycle wrap, single-slot refresh, error recovery
 *   4. Missing-service graceful skip (PKG-01 selective profiles) & zero-installed rejection
 *   5. Sticky-dwell detection across droneid, elrs, sniffer+sigwatch, esb+esb-video, fpv, radar, ddc
 *   6. Sticky-dwell extension, continuous-contact idle reset, quiet release, sticky_max_s hard cap
 *   7. 64-entry timeline ring wrap & JSON serialization
 *   8. Manual-override stop & immediate next-slot advance
 */
#define _GNU_SOURCE
#include "patrol.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct mock_install {
	const char *list[16];
	int count;
};

static int mock_is_installed(const char *svc, void *ctx)
{
	const struct mock_install *mi = (const struct mock_install *)ctx;

	if (!mi)
		return 1;
	for (int i = 0; i < mi->count; i++) {
		if (strcmp(mi->list[i], svc) == 0)
			return 1;
	}
	return 0;
}

static void test_allowlist_and_builtins(void)
{
	/* Strict primary allowlist */
	assert(patrol_service_allowed("sniffer") == 1);
	assert(patrol_service_allowed("droneid") == 1);
	assert(patrol_service_allowed("elrs") == 1);
	assert(patrol_service_allowed("esb") == 1);
	assert(patrol_service_allowed("spectrum") == 1);
	assert(patrol_service_allowed("radar") == 1);
	assert(patrol_service_allowed("fpv") == 1);
	assert(patrol_service_allowed("ddc") == 1);

	/* NEVER allow tx, sdr, non-radio companions, or garbage */
	assert(patrol_service_allowed("tx") == 0);
	assert(patrol_service_allowed("sdr") == 0);
	assert(patrol_service_allowed("all") == 0);
	assert(patrol_service_allowed("sigwatch") == 0);
	assert(patrol_service_allowed("gpsview") == 0);
	assert(patrol_service_allowed("esb-video") == 0);
	assert(patrol_service_allowed("") == 0);
	assert(patrol_service_allowed("sniffer;id") == 0);
	assert(patrol_service_allowed(NULL) == 0);

	/* Companion allowlist */
	assert(patrol_companion_allowed("sniffer", "") == 1);
	assert(patrol_companion_allowed("sniffer", "sigwatch") == 1);
	assert(patrol_companion_allowed("esb", "esb-video") == 1);
	assert(patrol_companion_allowed("sniffer", "esb-video") == 0);
	assert(patrol_companion_allowed("droneid", "sigwatch") == 0);
	assert(patrol_companion_allowed("sniffer", "tx") == 0);

	/* Built-in profiles */
	struct patrol_mgr *pm = calloc(1, sizeof(*pm));

	assert(pm != NULL);
	patrol_init(pm, NULL, NULL);
	assert(pm->mission_count == 3);
	assert(strcmp(pm->missions[0].id, "counter-uas") == 0);
	assert(pm->missions[0].slot_count == 4);
	assert(strcmp(pm->missions[0].slots[0].service, "sniffer") == 0);
	assert(strcmp(pm->missions[0].slots[0].companion, "sigwatch") == 0);
	assert(pm->missions[0].slots[0].dwell_s == 40);
	assert(strcmp(pm->missions[0].slots[1].service, "droneid") == 0 && pm->missions[0].slots[1].dwell_s == 20);
	assert(strcmp(pm->missions[0].slots[2].service, "elrs") == 0 && pm->missions[0].slots[2].dwell_s == 20);
	assert(strcmp(pm->missions[0].slots[3].service, "fpv") == 0 && pm->missions[0].slots[3].dwell_s == 15);

	assert(strcmp(pm->missions[1].id, "ism-audit") == 0);
	assert(pm->missions[1].slot_count == 3);
	assert(strcmp(pm->missions[1].slots[0].service, "sniffer") == 0 && pm->missions[1].slots[0].dwell_s == 30);
	assert(strcmp(pm->missions[1].slots[1].service, "esb") == 0 && pm->missions[1].slots[1].dwell_s == 30);
	assert(strcmp(pm->missions[1].slots[2].service, "spectrum") == 0 && pm->missions[1].slots[2].dwell_s == 15);

	assert(strcmp(pm->missions[2].id, "full-sweep") == 0);
	assert(pm->missions[2].slot_count == 5);
	assert(strcmp(pm->missions[2].slots[0].service, "sniffer") == 0 && pm->missions[2].slots[0].dwell_s == 30);
	assert(strcmp(pm->missions[2].slots[1].service, "droneid") == 0 && pm->missions[2].slots[1].dwell_s == 15);
	assert(strcmp(pm->missions[2].slots[2].service, "elrs") == 0 && pm->missions[2].slots[2].dwell_s == 15);
	assert(strcmp(pm->missions[2].slots[3].service, "esb") == 0 && pm->missions[2].slots[3].dwell_s == 20);
	assert(strcmp(pm->missions[2].slots[4].service, "spectrum") == 0 && pm->missions[2].slots[4].dwell_s == 15);

	free(pm);
}

static void test_json_parsing_and_validation(void)
{
	struct patrol_mission m;
	char err[128] = "";

	/* Valid custom mission */
	const char *good =
		"{\"name\":\"Field Sweep\",\"slots\":["
		"{\"service\":\"droneid\",\"dwell_s\":10,\"sticky_max_s\":30,\"sticky_idle_s\":5},"
		"{\"service\":\"fpv\",\"dwell_s\":15,\"sticky_max_s\":0}"
		"]}";
	assert(patrol_parse_custom_json(good, &m, err, sizeof(err)) == 0);
	assert(strcmp(m.name, "Field Sweep") == 0);
	assert(m.slot_count == 2);
	assert(strcmp(m.slots[0].service, "droneid") == 0 && m.slots[0].dwell_s == 10 &&
	       m.slots[0].sticky_max_s == 30 && m.slots[0].sticky_idle_s == 5);
	assert(strcmp(m.slots[1].service, "fpv") == 0 && m.slots[1].dwell_s == 15 &&
	       m.slots[1].sticky_max_s == 0);

	/* Reject tx explicitly */
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"tx\",\"dwell_s\":10}]}", &m, err, sizeof(err)) == -1);
	assert(strstr(err, "tx") != NULL);

	/* Reject sdr, unknown service, invalid companion */
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"sdr\",\"dwell_s\":10}]}", &m, err, sizeof(err)) == -1);
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"droneid\",\"companion\":\"sigwatch\",\"dwell_s\":10}]}",
		&m, err, sizeof(err)) == -1);

	/* Reject dwell_s bounds (<5, >3600, float, string) */
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"elrs\",\"dwell_s\":4}]}", &m, err, sizeof(err)) == -1);
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"elrs\",\"dwell_s\":3601}]}", &m, err, sizeof(err)) == -1);
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"elrs\",\"dwell_s\":10.5}]}", &m, err, sizeof(err)) == -1);
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"elrs\",\"dwell_s\":\"10\"}]}", &m, err, sizeof(err)) == -1);

	/* Reject sticky_max_s bounds (<0, >600) and sticky_idle_s (<1, >60) */
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"elrs\",\"dwell_s\":10,\"sticky_max_s\":-1}]}", &m, err, sizeof(err)) == -1);
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"elrs\",\"dwell_s\":10,\"sticky_max_s\":601}]}", &m, err, sizeof(err)) == -1);
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"elrs\",\"dwell_s\":10,\"sticky_idle_s\":0}]}", &m, err, sizeof(err)) == -1);
	assert(patrol_parse_custom_json(
		"{\"slots\":[{\"service\":\"elrs\",\"dwell_s\":10,\"sticky_idle_s\":61}]}", &m, err, sizeof(err)) == -1);

	/* Reject empty slots */
	assert(patrol_parse_custom_json("{\"slots\":[]}", &m, err, sizeof(err)) == -1);

	/* missions.json override + custom addition + invalid entry safely skipped */
	struct patrol_mgr *pm = calloc(1, sizeof(*pm));

	assert(pm != NULL);
	patrol_init(pm, NULL, NULL);
	const char *override_json =
		"{\"missions\":["
		"{\"id\":\"bad-tx\",\"name\":\"Bad\",\"slots\":[{\"service\":\"tx\",\"dwell_s\":10}]},"
		"{\"id\":\"ism-audit\",\"name\":\"Custom ISM\",\"slots\":[{\"service\":\"esb\",\"companion\":\"esb-video\",\"dwell_s\":25}]},"
		"{\"id\":\"radar-watch\",\"name\":\"Radar Watch\",\"slots\":[{\"service\":\"radar\",\"dwell_s\":20},{\"service\":\"ddc\",\"dwell_s\":15}]}"
		"]}";
	assert(patrol_load_missions_json(pm, override_json) == 2);
	assert(pm->mission_count == 4);
	assert(strcmp(pm->missions[1].id, "ism-audit") == 0);
	assert(strcmp(pm->missions[1].name, "Custom ISM") == 0);
	assert(pm->missions[1].slot_count == 1);
	assert(strcmp(pm->missions[1].slots[0].companion, "esb-video") == 0);
	assert(strcmp(pm->missions[3].id, "radar-watch") == 0);

	/* Missing file returns 0 without error */
	assert(patrol_load_missions_file(pm, "/tmp/nonexistent-w1700k-missions-file.json") == 0);
	free(pm);
}

static void test_rotation_and_missing_skip(void)
{
	/* Simulate PKG-01 selective install: sniffer + elrs installed, droneid/fpv/sigwatch NOT installed */
	struct mock_install mi = { .list = { "sniffer", "elrs" }, .count = 2 };
	struct patrol_mgr *pm = calloc(1, sizeof(*pm));
	struct patrol_step_plan plan;
	char err[128] = "";

	assert(pm != NULL);
	patrol_init(pm, mock_is_installed, &mi);

	/* Start counter-uas at t=1000ms: slot 0 (sniffer), sigwatch companion absent -> 1 step (start sniffer) */
	assert(patrol_start_mission(pm, "counter-uas", 1000, &plan, err, sizeof(err)) == 0);
	assert(pm->state == PATROL_TRANSITIONING);
	assert(pm->slot_idx == 0);
	assert(plan.count == 1);
	assert(strcmp(plan.steps[0].service, "sniffer") == 0 && strcmp(plan.steps[0].cmd, "start") == 0);

	/* Finish transition at t=1100ms */
	struct patrol_step_plan retry;

	assert(patrol_on_transition_done(pm, 1100, 1, NULL, &retry) == 0);
	assert(pm->state == PATROL_ACTIVE);
	assert(pm->base_deadline_ms == 1100 + 40000);

	/* Before expiry: no rotation */
	assert(patrol_tick(pm, 40000, NULL, NULL, &plan) == 0);
	assert(pm->state == PATROL_ACTIVE);

	/* At t=41100ms: dwell expired -> skips missing droneid (slot 1), rotates to elrs (slot 2) */
	assert(patrol_tick(pm, 41100, NULL, NULL, &plan) == 1);
	assert(pm->state == PATROL_TRANSITIONING);
	assert(pm->slot_idx == 2);
	assert(plan.count == 2);
	assert(strcmp(plan.steps[0].service, "sniffer") == 0 && strcmp(plan.steps[0].cmd, "stop") == 0);
	assert(strcmp(plan.steps[1].service, "elrs") == 0 && strcmp(plan.steps[1].cmd, "start") == 0);

	/* Verify skip_missing was recorded for droneid */
	int saw_skip_droneid = 0;

	for (int i = 0; i < pm->event_count; i++) {
		if (pm->events[i].reason == PATROL_REASON_SKIP_MISSING &&
		    strcmp(pm->events[i].service, "droneid") == 0)
			saw_skip_droneid = 1;
	}
	assert(saw_skip_droneid == 1);

	/* Finish elrs transition at t=41200ms */
	assert(patrol_on_transition_done(pm, 41200, 1, NULL, &retry) == 0);
	assert(pm->state == PATROL_ACTIVE);
	assert(pm->cycle == 1);

	/* Immediate next slot via patrol_next(): skips missing fpv (slot 3), wraps to sniffer (slot 0), cycle=2 */
	assert(patrol_next(pm, 45000, &plan, err, sizeof(err)) == 0);
	assert(pm->slot_idx == 0);
	assert(pm->cycle == 2);
	assert(plan.count == 2);
	assert(strcmp(plan.steps[0].service, "elrs") == 0 && strcmp(plan.steps[0].cmd, "stop") == 0);
	assert(strcmp(plan.steps[1].service, "sniffer") == 0 && strcmp(plan.steps[1].cmd, "start") == 0);

	/* Manual stop transitions to idle and records manual_stop */
	assert(patrol_stop(pm, 46000, PATROL_REASON_MANUAL_STOP, "manual action: droneid start") == 1);
	assert(pm->state == PATROL_IDLE);
	assert(patrol_stop(pm, 46001, PATROL_REASON_MANUAL_STOP, "again") == 0);

	/* Zero-installed mission fails cleanly */
	struct mock_install empty_mi = { .count = 0 };

	patrol_init(pm, mock_is_installed, &empty_mi);
	assert(patrol_start_mission(pm, "counter-uas", 50000, &plan, err, sizeof(err)) == -1);
	assert(pm->state == PATROL_IDLE);

	/* Single-installed slot refresh does not stop/restart same service */
	struct mock_install one_mi = { .list = { "sniffer" }, .count = 1 };

	patrol_init(pm, mock_is_installed, &one_mi);
	assert(patrol_start_mission(pm, "ism-audit", 1000, &plan, err, sizeof(err)) == 0);
	assert(patrol_on_transition_done(pm, 1100, 1, NULL, &retry) == 0);
	assert(patrol_tick(pm, 31100, NULL, NULL, &plan) == 0);
	assert(plan.count == 0);
	assert(pm->state == PATROL_ACTIVE);
	assert(pm->slot_idx == 0 && pm->cycle == 2);

	free(pm);
}

static void test_sticky_dwell_detectors_and_cap(void)
{
	/* Pure detector tests across all supported services */
	struct patrol_sticky_tracker tr;
	char detail[96];

	/* droneid: drones_active > 0 and packet delta */
	memset(&tr, 0, sizeof(tr));
	assert(patrol_detect_contact("droneid", "{\"drones_active\":0,\"packets\":10}", NULL, &tr, detail, sizeof(detail)) == 0);
	assert(patrol_detect_contact("droneid", "{\"drones_active\":0,\"packets\":12}", NULL, &tr, detail, sizeof(detail)) == 1);
	assert(patrol_detect_contact("droneid", "{\"drones_active\":2,\"packets\":12}", NULL, &tr, detail, sizeof(detail)) == 1);
	assert(strstr(detail, "active=2") != NULL);

	/* elrs: active_links > 0 and packet delta */
	memset(&tr, 0, sizeof(tr));
	assert(patrol_detect_contact("elrs", "{\"active_links\":0,\"packets\":5}", NULL, &tr, detail, sizeof(detail)) == 0);
	assert(patrol_detect_contact("elrs", "{\"active_links\":1,\"packets\":5}", NULL, &tr, detail, sizeof(detail)) == 1);
	assert(patrol_detect_contact("elrs", "{\"active_links\":0,\"packets\":9}", NULL, &tr, detail, sizeof(detail)) == 1);

	/* sniffer + sigwatch: CLEAR ignored, CAUTION/ALERT + alert delta trigger */
	memset(&tr, 0, sizeof(tr));
	assert(patrol_detect_contact("sniffer", "{\"frames\":999}", "{\"threat_level\":\"CLEAR\",\"alerts\":3}", &tr, detail, sizeof(detail)) == 0);
	assert(patrol_detect_contact("sniffer", "{\"frames\":1200}", "{\"threat_level\":\"CAUTION\",\"alerts\":3}", &tr, detail, sizeof(detail)) == 1);
	assert(patrol_detect_contact("sniffer", "{\"frames\":1300}", "{\"threat_level\":\"CLEAR\",\"alerts\":4}", &tr, detail, sizeof(detail)) == 1);

	/* esb + esb-video: confirmed device growth, tracking, video_tx_devices */
	memset(&tr, 0, sizeof(tr));
	assert(patrol_detect_contact("esb", "{\"devices_confirmed\":0,\"tracking\":false}", NULL, &tr, detail, sizeof(detail)) == 0);
	assert(patrol_detect_contact("esb", "{\"devices_confirmed\":1,\"tracking\":false}", NULL, &tr, detail, sizeof(detail)) == 1);
	assert(patrol_detect_contact("esb", "{\"devices_confirmed\":1,\"tracking\":false}", NULL, &tr, detail, sizeof(detail)) == 0);
	assert(patrol_detect_contact("esb", "{\"devices_confirmed\":1,\"tracking\":true}", NULL, &tr, detail, sizeof(detail)) == 1);
	assert(patrol_detect_contact("esb", "{\"devices_confirmed\":1,\"tracking\":false}",
				     "{\"video_tx_devices\":1,\"frames_decoded\":5}", &tr, detail, sizeof(detail)) == 1);

	/* fpv: hsync_locked / vsync_locked */
	memset(&tr, 0, sizeof(tr));
	assert(patrol_detect_contact("fpv", "{\"hsync_locked\":false,\"vsync_locked\":false}", NULL, &tr, detail, sizeof(detail)) == 0);
	assert(patrol_detect_contact("fpv", "{\"hsync_locked\":true,\"vsync_locked\":false}", NULL, &tr, detail, sizeof(detail)) == 1);

	/* radar: nested frame.motion_score >= 30 */
	memset(&tr, 0, sizeof(tr));
	assert(patrol_detect_contact("radar", "{\"frame\":{\"motion_score\":5.2,\"state\":\"STILL\"}}", NULL, &tr, detail, sizeof(detail)) == 0);
	assert(patrol_detect_contact("radar", "{\"frame\":{\"motion_score\":42.0,\"state\":\"MOTION\"}}", NULL, &tr, detail, sizeof(detail)) == 1);

	/* ddc: clients > 0 */
	memset(&tr, 0, sizeof(tr));
	assert(patrol_detect_contact("ddc", "{\"clients\":0}", NULL, &tr, detail, sizeof(detail)) == 0);
	assert(patrol_detect_contact("ddc", "{\"clients\":1}", NULL, &tr, detail, sizeof(detail)) == 1);

	/* End-to-end sticky dwell extension, idle reset, and sticky_max_s hard cap */
	struct patrol_mgr *pm = calloc(1, sizeof(*pm));
	struct patrol_mission custom;
	struct patrol_step_plan plan, retry;
	char err[128] = "";

	assert(pm != NULL);
	patrol_init(pm, NULL, NULL);
	assert(patrol_parse_custom_json(
		"{\"slots\":["
		"{\"service\":\"droneid\",\"dwell_s\":5,\"sticky_max_s\":12,\"sticky_idle_s\":4},"
		"{\"service\":\"elrs\",\"dwell_s\":5,\"sticky_max_s\":0}"
		"]}", &custom, err, sizeof(err)) == 0);

	assert(patrol_start_custom(pm, &custom, 1000, &plan, err, sizeof(err)) == 0);
	assert(patrol_on_transition_done(pm, 1000, 1, NULL, &retry) == 0);
	/* base_deadline = 6000, hard_deadline = 18000 */
	assert(pm->base_deadline_ms == 6000 && pm->hard_deadline_ms == 18000);

	/* Contact at t=4000 -> prop = 8000 > 6000 -> sticky_active = 1, extended by 2s */
	assert(patrol_tick(pm, 4000, "{\"drones_active\":1,\"packets\":1}", NULL, &plan) == 0);
	assert(pm->sticky_active == 1);
	assert(pm->cur_deadline_ms == 8000);
	assert(pm->sticky_extended_ms == 2000);

	/* Continued contact at t=7000 -> prop = 11000 -> keeps extending */
	assert(patrol_tick(pm, 7000, "{\"drones_active\":1,\"packets\":5}", NULL, &plan) == 0);
	assert(pm->sticky_active == 1);
	assert(pm->cur_deadline_ms == 11000);

	/* Continued contact at t=16000 -> prop = 20000 clamped to hard_deadline 18000! */
	assert(patrol_tick(pm, 16000, "{\"drones_active\":1,\"packets\":9}", NULL, &plan) == 0);
	assert(pm->cur_deadline_ms == 18000);
	assert(pm->sticky_extended_ms == 12000);

	/* At t=18000 even WITH contact still active -> hard cap enforced, releases sticky & rotates to elrs */
	assert(patrol_tick(pm, 18000, "{\"drones_active\":1,\"packets\":15}", NULL, &plan) == 1);
	assert(pm->sticky_active == 0);
	assert(pm->slot_idx == 1);
	assert(strcmp(plan.steps[1].service, "elrs") == 0);

	/* Slot 1 has sticky_max_s=0: active ELRS contact MUST NOT extend past 5s */
	assert(patrol_on_transition_done(pm, 18100, 1, NULL, &retry) == 0);
	assert(patrol_tick(pm, 22000, "{\"active_links\":2,\"packets\":50}", NULL, &plan) == 0);
	assert(pm->sticky_active == 0);
	assert(pm->cur_deadline_ms == 23100);
	assert(patrol_tick(pm, 23100, "{\"active_links\":2,\"packets\":60}", NULL, &plan) == 1);
	assert(pm->slot_idx == 0);

	free(pm);
}

static void test_timeline_ring_wrap_and_json(void)
{
	struct patrol_mgr *pm = calloc(1, sizeof(*pm));
	char *jbuf = malloc(65536);

	assert(pm != NULL && jbuf != NULL);
	patrol_init(pm, NULL, NULL);

	/* Push 90 events -> ring wraps cleanly at 64 */
	for (int i = 1; i <= 90; i++) {
		char det[32];

		snprintf(det, sizeof(det), "ev-%d", i);
		patrol_record_event(pm, (uint64_t)i * 1000ull, i % 4, "sniffer",
				    PATROL_REASON_SCHEDULED, det);
	}
	assert(pm->event_count == PATROL_TIMELINE_MAX);
	assert(pm->event_seq == 90);

	size_t n = patrol_build_json(pm, 95000, jbuf, 65536);

	assert(n > 100 && n == strlen(jbuf));
	assert(strstr(jbuf, "\"timeline_total\":90") != NULL);
	assert(strstr(jbuf, "\"seq\":27") != NULL);
	assert(strstr(jbuf, "\"seq\":90") != NULL);
	assert(strstr(jbuf, "\"seq\":26") == NULL);	/* evicted oldest */
	assert(strstr(jbuf, "\"counter-uas\"") != NULL);

	/* Tiny buffer must cleanly signal overflow (return 0) */
	char tiny[128];

	assert(patrol_build_json(pm, 95000, tiny, sizeof(tiny)) == 0);

	/* Error recovery: consecutive primary failures stop patrol */
	struct patrol_step_plan plan, retry;
	char err[128] = "";

	assert(patrol_start_mission(pm, "ism-audit", 100000, &plan, err, sizeof(err)) == 0);
	assert(patrol_on_transition_done(pm, 100100, 0, "fail-0", &retry) == 1);
	assert(patrol_on_transition_done(pm, 100200, 0, "fail-1", &retry) == 1);
	assert(patrol_on_transition_done(pm, 100300, 0, "fail-2", &retry) == 0);
	assert(pm->state == PATROL_IDLE);

	free(jbuf);
	free(pm);
}

int main(void)
{
	test_allowlist_and_builtins();
	test_json_parsing_and_validation();
	test_rotation_and_missing_skip();
	test_sticky_dwell_detectors_and_cap();
	test_timeline_ring_wrap_and_json();
	puts("patrol_check: ALL PASS");
	return 0;
}
