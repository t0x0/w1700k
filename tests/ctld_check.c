// SPDX-License-Identifier: MIT
/*
 * Host-side C unit tests for w1700k-ctld (T2-18): constant-time auth,
 * mode-0600 token file validation, whitelisted RF command dispatch,
 * brute-force disconnect, OOB/injection rejection, and memory wipe.
 */
#define _GNU_SOURCE
#include "ctld.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		exit(1); \
	} \
} while (0)

struct stub_ctx {
	int status_calls;
	int tune_calls;
	int gain_calls;
	int filter_calls;
	int rate_calls;
	int last_band;
	uint64_t last_freq_hz;
	int last_agc, last_lna, last_lpf, last_chain;
	int last_filter_mhz;
	int last_rate_msps, last_bw;
};

static int stub_status(void *v, int band, char *out, size_t cap)
{
	struct stub_ctx *st = (struct stub_ctx *)v;

	st->status_calls++;
	st->last_band = band;
	snprintf(out, cap, "\"radio_available\":true,\"band\":%d,\"synth_locked\":[true,true,true]", band);
	return 0;
}

static int stub_tune(void *v, int band, uint64_t freq_hz, uint64_t *actual_hz,
		     int *locked, char *err, size_t err_cap)
{
	struct stub_ctx *st = (struct stub_ctx *)v;
	(void)err;
	(void)err_cap;

	st->tune_calls++;
	st->last_band = band;
	st->last_freq_hz = freq_hz;
	*actual_hz = freq_hz;
	*locked = 1;
	return 0;
}

static int stub_gain(void *v, int band, int agc, int lna, int lpf, int chain,
		     char *err, size_t err_cap)
{
	struct stub_ctx *st = (struct stub_ctx *)v;
	(void)err;
	(void)err_cap;

	st->gain_calls++;
	st->last_band = band;
	st->last_agc = agc;
	st->last_lna = lna;
	st->last_lpf = lpf;
	st->last_chain = chain;
	return 0;
}

static int stub_filter(void *v, int band, int mhz, char *err, size_t err_cap)
{
	struct stub_ctx *st = (struct stub_ctx *)v;
	(void)err;
	(void)err_cap;

	st->filter_calls++;
	st->last_band = band;
	st->last_filter_mhz = mhz;
	return 0;
}

static int stub_rate(void *v, int band, int msps, int bw, char *err, size_t err_cap)
{
	struct stub_ctx *st = (struct stub_ctx *)v;
	(void)err;
	(void)err_cap;

	st->rate_calls++;
	st->last_band = band;
	st->last_rate_msps = msps;
	st->last_bw = bw;
	return 0;
}

static void write_file_mode(const char *path, const char *content, mode_t mode)
{
	unlink(path);
	int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);

	CHECK(fd >= 0);
	CHECK(fchmod(fd, mode) == 0);
	size_t n = strlen(content);

	CHECK(write(fd, content, n) == (ssize_t)n);
	close(fd);
}

static void test_constant_time_and_token_loading(void)
{
	const char *tok = "test-token-0123456789abcdef";
	size_t tlen = strlen(tok);

	CHECK(ctld_ct_eq(tok, tlen, tok, tlen) == 1);
	CHECK(ctld_ct_eq("Xest-token-0123456789abcdef", tlen, tok, tlen) == 0);
	CHECK(ctld_ct_eq("test-token-0123456789abcdeX", tlen, tok, tlen) == 0);
	CHECK(ctld_ct_eq(tok, tlen - 1, tok, tlen) == 0);
	CHECK(ctld_ct_eq("", 0, tok, tlen) == 0);
	CHECK(ctld_ct_eq("short-tok", 9, "short-tok", 9) == 0);

	char dir_tmpl[] = "/tmp/w1700k-ctld-tok-XXXXXX";
	char *td = mkdtemp(dir_tmpl);

	CHECK(td != NULL);
	char p_good[256], p_ro[256], p_perm[256], p_exec[256], p_short[256], p_badch[256], p_nul[256], p_link[256];

	snprintf(p_good, sizeof(p_good), "%s/good.token", td);
	snprintf(p_ro, sizeof(p_ro), "%s/ro.token", td);
	snprintf(p_perm, sizeof(p_perm), "%s/perm.token", td);
	snprintf(p_exec, sizeof(p_exec), "%s/exec.token", td);
	snprintf(p_short, sizeof(p_short), "%s/short.token", td);
	snprintf(p_badch, sizeof(p_badch), "%s/badch.token", td);
	snprintf(p_nul, sizeof(p_nul), "%s/nul.token", td);
	snprintf(p_link, sizeof(p_link), "%s/link.token", td);

	write_file_mode(p_good, "test-token-0123456789abcdef\n", 0600);
	write_file_mode(p_ro, "test-token-0123456789abcdef\n", 0400);
	write_file_mode(p_perm, "test-token-0123456789abcdef\n", 0644);
	write_file_mode(p_exec, "test-token-0123456789abcdef\n", 0700);
	write_file_mode(p_short, "too-short\n", 0600);
	write_file_mode(p_badch, "bad token with \"quotes\"!\n", 0600);
	{
		int nfd = open(p_nul, O_CREAT | O_WRONLY | O_TRUNC, 0600);

		CHECK(nfd >= 0 && fchmod(nfd, 0600) == 0);
		CHECK(write(nfd, "test-token-0123456789\0tail\n", 27) == 27);
		close(nfd);
	}
	CHECK(symlink(p_good, p_link) == 0);

	char out[CTLD_TOKEN_MAX + 1];
	size_t out_len = 0;

	CHECK(ctld_load_token(p_good, out, sizeof(out), &out_len) == 0);
	CHECK(out_len == tlen && strcmp(out, tok) == 0);
	CHECK(ctld_load_token(p_ro, out, sizeof(out), &out_len) == 0);
	CHECK(out_len == tlen && strcmp(out, tok) == 0);
	CHECK(ctld_load_token(p_perm, out, sizeof(out), &out_len) != 0);
	CHECK(ctld_load_token(p_exec, out, sizeof(out), &out_len) != 0);
	CHECK(ctld_load_token(p_short, out, sizeof(out), &out_len) != 0);
	CHECK(ctld_load_token(p_badch, out, sizeof(out), &out_len) != 0);
	CHECK(ctld_load_token(p_nul, out, sizeof(out), &out_len) != 0);
	CHECK(ctld_load_token(p_link, out, sizeof(out), &out_len) != 0);
	CHECK(ctld_load_token("/nonexistent/w1700k/ctl.token", out, sizeof(out), &out_len) != 0);

	unlink(p_link);
	unlink(p_nul);
	unlink(p_badch);
	unlink(p_short);
	unlink(p_exec);
	unlink(p_perm);
	unlink(p_ro);
	unlink(p_good);
	rmdir(td);
	printf("  [PASS] ctld constant-time auth & mode-0600 token loader\n");
}

static void test_protocol_auth_ops_and_validation(void)
{
	struct ctld_server s;
	struct ctld_client c;
	struct stub_ctx st;
	struct ctld_backend be = {
		.status = stub_status,
		.tune = stub_tune,
		.gain = stub_gain,
		.filter = stub_filter,
		.rate = stub_rate,
		.ctx = &st,
	};
	const char *tok = "test-token-0123456789abcdef";
	char resp[CTLD_TX_MAX];

	memset(&st, 0, sizeof(st));
	memset(&c, 0, sizeof(c));
	c.fd = -1;
	CHECK(ctld_init_mem(&s, tok, &be, 1000) == 0);

	/* 1. Unauthenticated request + 3-strike brute-force disconnect */
	CHECK(ctld_process_line(&s, &c, "{\"op\":\"ping\"}", 2000, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":false") && strstr(resp, "\"unauthorized\""));
	CHECK(c.auth_fails == 1 && c.close_after_tx == 0);

	CHECK(ctld_process_line(&s, &c, "{\"op\":\"auth\",\"token\":\"wrong-token-0123456789\"}", 2000, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"unauthorized\"") && c.auth_fails == 2 && c.close_after_tx == 0);

	CHECK(ctld_process_line(&s, &c, "{\"op\":\"auth\",\"token\":\"still-wrong-0123456789\"}", 2000, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"unauthorized\"") && c.auth_fails == 3 && c.close_after_tx == 1);

	/* 2. Fresh client: per-request token works, then session auth works */
	memset(&c, 0, sizeof(c));
	c.fd = -1;
	CHECK(ctld_process_line(&s, &c,
		"{\"op\":\"ping\",\"token\":\"test-token-0123456789abcdef\"}",
		6000, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":true") && strstr(resp, "\"proto\":1") && strstr(resp, "\"uptime_s\":5"));
	CHECK(c.authed == 0); /* per-request token did not promote session unless op==auth */

	CHECK(ctld_process_line(&s, &c,
		"{\"op\":\"auth\",\"token\":\"test-token-0123456789abcdef\"}",
		6000, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":true") && c.authed == 1);
	CHECK(strstr(resp, tok) == NULL); /* Never echo token */

	/* 3. Whitelisted RF ops on authenticated session */
	CHECK(ctld_process_line(&s, &c, "{\"op\":\"status\",\"band\":1}", 6100, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":true") && st.status_calls == 1 && st.last_band == 1);

	CHECK(ctld_process_line(&s, &c, "{\"op\":\"tune\",\"band\":0,\"freq_mhz\":2442.5}", 6200, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":true") && strstr(resp, "\"locked\":true"));
	CHECK(st.tune_calls == 1 && st.last_band == 0 && st.last_freq_hz == 2442500000ull);

	CHECK(ctld_process_line(&s, &c, "{\"op\":\"tune\",\"band\":2,\"freq_hz\":6105000000}", 6210, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":true") && st.tune_calls == 2 && st.last_band == 2 && st.last_freq_hz == 6105000000ull);

	CHECK(ctld_process_line(&s, &c, "{\"op\":\"gain\",\"band\":1,\"lna\":3,\"lpf\":7,\"chain\":2}", 6300, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":true") && st.gain_calls == 1 && st.last_agc == 0 &&
	      st.last_lna == 3 && st.last_lpf == 7 && st.last_chain == 2);

	CHECK(ctld_process_line(&s, &c, "{\"op\":\"gain\",\"band\":1,\"agc\":true}", 6310, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":true") && st.gain_calls == 2 && st.last_agc == 1);

	CHECK(ctld_process_line(&s, &c, "{\"op\":\"filter\",\"band\":0,\"mhz\":160}", 6400, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":true") && st.filter_calls == 1 && st.last_filter_mhz == 160);

	CHECK(ctld_process_line(&s, &c, "{\"op\":\"rate\",\"band\":1,\"msps\":320}", 6500, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"ok\":true") && strstr(resp, "\"bw\":3"));
	CHECK(st.rate_calls == 1 && st.last_rate_msps == 320 && st.last_bw == 3);

	/* 4. OOB, malformed, nested, unknown op, injection rejection (ZERO backend calls) */
	int calls_before = st.status_calls + st.tune_calls + st.gain_calls + st.filter_calls + st.rate_calls;
	const char *bad_lines[] = {
		"not json at all",
		"{\"op\":\"ping\",\"nest\":{\"a\":1}}",
		"{\"op\":\"exec\",\"cmd\":\"id\"}",
		"{\"op\":\"tune\",\"band\":3,\"freq_mhz\":2442}",
		"{\"op\":\"tune\",\"band\":0,\"freq_mhz\":1500}",
		"{\"op\":\"tune\",\"band\":0,\"freq_mhz\":5200}",
		"{\"op\":\"tune\",\"band\":1,\"freq_mhz\":2442}",
		"{\"op\":\"tune\",\"band\":2,\"freq_mhz\":9999}",
		"{\"op\":\"tune\",\"band\":0,\"freq_mhz\":NaN}",
		"{\"op\":\"tune\",\"band\":0,\"freq_mhz\":\"2442;id\"}",
		"{\"op\":\"gain\",\"band\":0,\"lna\":5,\"lpf\":5}",
		"{\"op\":\"gain\",\"band\":0,\"lna\":2,\"lpf\":10}",
		"{\"op\":\"gain\",\"band\":0,\"lna\":2,\"lpf\":5,\"chain\":4}",
		"{\"op\":\"filter\",\"band\":0,\"mhz\":50}",
		"{\"op\":\"rate\",\"band\":0,\"msps\":640}",
		"{\"op\":\"rate\",\"band\":-1,\"msps\":160}",
	};
	for (size_t i = 0; i < sizeof(bad_lines) / sizeof(bad_lines[0]); i++) {
		CHECK(ctld_process_line(&s, &c, bad_lines[i], 7000, resp, sizeof(resp)) > 0);
		CHECK(strstr(resp, "\"ok\":false") != NULL);
	}
	int calls_after = st.status_calls + st.tune_calls + st.gain_calls + st.filter_calls + st.rate_calls;

	CHECK(calls_after == calls_before);

	/* Empty line returns bad_json (not line_too_long) */
	CHECK(ctld_process_line(&s, &c, "", 7000, resp, sizeof(resp)) > 0);
	CHECK(strstr(resp, "\"bad_json\"") != NULL);

	/* 5. Cleanup wipes bearer token from memory */
	ctld_cleanup(&s);
	for (size_t i = 0; i < sizeof(s.token); i++)
		CHECK(s.token[i] == '\0');
	CHECK(s.enabled == 0 && s.token_len == 0);

	printf("  [PASS] ctld protocol, auth, whitelisted RF ops, OOB rejection & token wipe\n");
}

int main(void)
{
	test_constant_time_and_token_loading();
	test_protocol_auth_ops_and_validation();
	printf("ALL ctld_check C tests passed!\n");
	return 0;
}
