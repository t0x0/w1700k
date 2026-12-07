// SPDX-License-Identifier: MIT
/*
 * Pure C11 ASAN+UBSAN unit harness for HUB-ID-01 front LED 60 s alternating red/blue identify
 * state machine in kernel/w1700k_sdr/ledd.h.
 *
 * Verifies:
 *   1. Strict monotonic-ms file parsing (valid, whitespace, malformed, negative, zero, overflow).
 *   2. Crisp 0.5 s red / 0.5 s blue alternation across full 60 s (240 x 0.25 s poll ticks),
 *      zero green/white bleed, exact 120 red ticks + 120 blue ticks.
 *   3. Expiry at now_ms >= until_ms: flags stale for safe unlink and resumes normal LED state.
 *   4. Early cancel (file unlinked / NULL text): immediately resumes normal LED state.
 *   5. Malformed identify file resilience: never crashes, preserves normal LED state.
 *   6. Physical paperclip key-slot press precedence: key feedback stays intact on top of
 *      identify and identify resumes cleanly once key press ends.
 */
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ledd.h"

static void test_parse_strict(void)
{
	uint64_t v = 0;

	assert(led_identify_parse("123456\n", &v) == 0 && v == 123456ull);
	assert(led_identify_parse("  \t 9876543210 \r\n", &v) == 0 && v == 9876543210ull);
	assert(led_identify_parse("18446744073709551615", &v) == 0 && v == UINT64_MAX);

	/* Reject empty, zero, negative, non-numeric, trailing garbage, overflow */
	assert(led_identify_parse(NULL, &v) != 0);
	assert(led_identify_parse("", &v) != 0);
	assert(led_identify_parse("   \n\t ", &v) != 0);
	assert(led_identify_parse("0\n", &v) != 0);
	assert(led_identify_parse("-100\n", &v) != 0);
	assert(led_identify_parse("+100\n", &v) != 0);
	assert(led_identify_parse("123abc\n", &v) != 0);
	assert(led_identify_parse("123 456\n", &v) != 0);
	assert(led_identify_parse("12.34\n", &v) != 0);
	assert(led_identify_parse("not-a-number\n", &v) != 0);
	assert(led_identify_parse("99999999999999999999999999999\n", &v) != 0);
}

static void test_60s_red_blue_alternation_and_expiry(void)
{
	struct led_identify id = { 0 };
	struct led_key no_key = { 0 };
	const struct hsb normal_green = { 120.0f, 1.0f, 0.7f };
	const uint64_t start_ms = 100000ull;
	const uint64_t until_ms = start_ms + 60000ull;
	char file_text[32];
	int stale = 0;
	int red_ticks = 0, blue_ticks = 0;

	snprintf(file_text, sizeof(file_text), "%llu\n", (unsigned long long)until_ms);

	/* 240 ticks at 0.25 s step = [0, 60000) ms */
	for (uint32_t tick = 0; tick < 240u; tick++) {
		uint64_t cur_ms = start_ms + (uint64_t)tick * 250ull;
		double t_sec = (double)cur_ms / 1000.0;
		int active = led_identify_update(&id, file_text, cur_ms, &stale);

		assert(active == 1);
		assert(stale == 0);

		struct hsb c = led_identify_over(normal_green, &id, &no_key, t_sec, cur_ms);
		struct led_levels lv = hsb_to_levels(c);
		uint32_t half_sec_slot = (tick / 2u);

		if ((half_sec_slot & 1u) == 0u) {
			/* Bright pure RED */
			assert(lv.red == 255 && lv.green == 0 && lv.blue == 0 && lv.white == 0);
			red_ticks++;
		} else {
			/* Bright pure BLUE */
			assert(lv.red == 0 && lv.green == 0 && lv.blue == 255 && lv.white == 0);
			blue_ticks++;
		}
	}
	assert(red_ticks == 120);
	assert(blue_ticks == 120);

	/* At exact expiry (now_ms == until_ms): inactive, flagged stale, normal green resumes */
	assert(led_identify_update(&id, file_text, until_ms, &stale) == 0);
	assert(stale == 1);
	assert(id.active == 0);

	struct hsb resumed = led_identify_over(normal_green, &id, &no_key, (double)until_ms / 1000.0, until_ms);

	assert(fabsf(resumed.h - normal_green.h) < 0.01f);
	assert(fabsf(resumed.s - normal_green.s) < 0.01f);
	assert(fabsf(resumed.b - normal_green.b) < 0.01f);
	struct led_levels lv_res = hsb_to_levels(resumed);

	assert(lv_res.red == 0 && lv_res.green > 0 && lv_res.blue == 0 && lv_res.white == 0);
}

static void test_cancel_and_malformed_resilience(void)
{
	struct led_identify id = { 0 };
	struct led_key no_key = { 0 };
	const struct hsb normal_cyan = { 180.0f, 1.0f, 0.9f };
	int stale = 0;

	/* Start active */
	assert(led_identify_update(&id, "260000\n", 200000ull, &stale) == 1);
	assert(stale == 0);
	assert(id.active == 1);

	/* Early cancel (file unlinked -> NULL text): resumes normal immediately, not marked stale */
	assert(led_identify_update(&id, NULL, 205000ull, &stale) == 0);
	assert(stale == 0);
	assert(id.active == 0);
	struct hsb c = led_identify_over(normal_cyan, &id, &no_key, 205.0, 205000ull);

	assert(fabsf(c.h - 180.0f) < 0.01f);

	/* Re-activate then corrupt the file -> gracefully falls back to normal without crashing */
	assert(led_identify_update(&id, "270000\n", 210000ull, &stale) == 1);
	assert(led_identify_update(&id, "corrupt!@#\n", 210250ull, &stale) == 0);
	assert(stale == 0);
	assert(id.active == 0);
	c = led_identify_over(normal_cyan, &id, &no_key, 210.25, 210250ull);
	assert(fabsf(c.h - 180.0f) < 0.01f);
}

static void test_paperclip_key_precedence(void)
{
	struct led_identify id = { 0 };
	struct led_key key = { .phase = LED_KEY_HELD, .since = 300.0, .slot = KEY_SLOT_OFF };
	const struct hsb normal_white = { 0.0f, 0.0f, 1.0f };
	int stale = 0;

	/* Identify active from 299 s to 359 s */
	assert(led_identify_update(&id, "359000\n", 299000ull, &stale) == 1);

	/* At t = 302.5 s (paperclip held 2.5 s -> green rising, own == 1.0): key wins over identify */
	struct hsb c_key = led_identify_over(normal_white, &id, &key, 302.5, 302500ull);
	struct led_levels lv_key = hsb_to_levels(c_key);

	assert(lv_key.green > 0 && lv_key.red == 0 && lv_key.blue == 0);

	/* Paperclip released -> LED_KEY_NONE -> identify red/blue immediately takes over again */
	key.phase = LED_KEY_NONE;
	struct hsb c_id_a = led_identify_over(normal_white, &id, &key, 303.0, 303000ull);
	struct hsb c_id_b = led_identify_over(normal_white, &id, &key, 303.5, 303500ull);
	struct led_levels lv_a = hsb_to_levels(c_id_a);
	struct led_levels lv_b = hsb_to_levels(c_id_b);

	assert((lv_a.red == 255 && lv_b.blue == 255) || (lv_a.blue == 255 && lv_b.red == 255));
}

int main(void)
{
	test_parse_strict();
	test_60s_red_blue_alternation_and_expiry();
	test_cancel_and_malformed_resilience();
	test_paperclip_key_precedence();
	printf("ALL led_identify_check C tests passed!\n");
	return 0;
}
