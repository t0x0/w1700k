// SPDX-License-Identifier: MIT
/* A steady test tone from a HackRF One, for measuring the receiver against a known source.
 *
 *   hrftone --info                      the board and its firmware; transmits nothing
 *   hrftone FREQ_HZ TXVGA_DB            a tone at FREQ_HZ until "q" or end of input on stdin
 *
 * While it runs, lines on stdin retune it: "f HZ" a new frequency, "g DB" a new TX gain
 * (0..47 dB, the HackRF's TX VGA), "q" stop. Each is answered with a line on stdout.
 *
 * The tone is the carrier offset by a quarter of the sample rate (LO at FREQ - 2 MHz, tone at
 * +2 MHz), so the HackRF's own carrier leakage sits 2 MHz below it and is not mistaken for it.
 * The front-end amplifier is never enabled: the output stays at most about 0 dBm.
 */
#include <ctype.h>
#include <errno.h>
#include <libhackrf/hackrf.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SAMPLE_RATE 8000000.0
#define OFFSET_HZ 2000000ULL
#define AMPLITUDE 100

static volatile sig_atomic_t stopping;
static void on_signal(int s) { (void)s; stopping = 1; }

static int parse_u64_strict(const char *s, uint64_t *out)
{
	while (isspace((unsigned char)*s))
		s++;
	if (*s == '\0' || *s == '-' || *s == '+')
		return -1;
	errno = 0;
	char *end = NULL;
	unsigned long long v = strtoull(s, &end, 10);
	if (errno != 0 || end == s)
		return -1;
	while (isspace((unsigned char)*end))
		end++;
	if (*end != '\0')
		return -1;
	*out = (uint64_t)v;
	return 0;
}

/* A quarter of the sample rate: four samples a cycle, exact in 8 bits. */
static int tx(hackrf_transfer *t)
{
	static const int8_t cycle[8] = { AMPLITUDE, 0, 0, AMPLITUDE, -AMPLITUDE, 0, 0, -AMPLITUDE };

	for (int i = 0; i + 8 <= t->valid_length; i += 8)
		memcpy(t->buffer + i, cycle, 8);
	return 0;
}

static int check(int rc, const char *what)
{
	if (rc != HACKRF_SUCCESS) {
		fprintf(stderr, "hrftone: %s: %s\n", what, hackrf_error_name(rc));
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	hackrf_device *dev = NULL;
	char line[64], version[64] = "";
	uint8_t board = 0;
	int rc = 0;
	int inited = 0;
	int started = 0;

	if (argc != 2 && argc != 3) {
		fprintf(stderr, "usage: hrftone --info | hrftone FREQ_HZ TXVGA_DB\n");
		return 2;
	}
	if (check(hackrf_init(), "init"))
		return 1;
	inited = 1;
	if (check(hackrf_open(&dev), "open")) {
		rc = 1;
		goto cleanup;
	}
	hackrf_board_id_read(dev, &board);
	hackrf_version_string_read(dev, version, sizeof(version) - 1);
	if (!strcmp(argv[1], "--info")) {
		printf("board %s, firmware %s\n", hackrf_board_id_name(board), version);
		goto cleanup;
	}
	if (argc != 3) {
		rc = 2;
		goto cleanup;
	}
	uint64_t freq = 0, gain64 = 0;
	if (parse_u64_strict(argv[1], &freq) != 0 || parse_u64_strict(argv[2], &gain64) != 0 ||
	    freq < 1000000ULL + OFFSET_HZ || freq > 6000000000ULL || gain64 > 47) {
		fprintf(stderr, "hrftone: frequency 3 MHz..6 GHz, gain 0..47 dB\n");
		rc = 2;
		goto cleanup;
	}
	unsigned gain = (unsigned)gain64;
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	if (check(hackrf_set_sample_rate(dev, SAMPLE_RATE), "sample rate") ||
	    check(hackrf_set_amp_enable(dev, 0), "amplifier off") ||
	    check(hackrf_set_txvga_gain(dev, gain), "gain") ||
	    check(hackrf_set_freq(dev, freq - OFFSET_HZ), "frequency") ||
	    check(hackrf_start_tx(dev, tx, NULL), "start")) {
		rc = 1;
		goto cleanup;
	}
	started = 1;
	printf("on %llu %u\n", (unsigned long long)freq, gain);
	fflush(stdout);
	while (!stopping && fgets(line, sizeof(line), stdin)) {
		if (line[0] == 'q')
			break;
		if (line[0] == 'f') {
			uint64_t next_freq = 0;
			if (parse_u64_strict(line + 1, &next_freq) != 0 ||
			    next_freq < 1000000ULL + OFFSET_HZ || next_freq > 6000000000ULL ||
			    hackrf_set_freq(dev, next_freq - OFFSET_HZ)) {
				printf("error frequency\n");
			} else {
				freq = next_freq;
				printf("on %llu %u\n", (unsigned long long)freq, gain);
			}
		} else if (line[0] == 'g') {
			uint64_t next_gain = 0;
			if (parse_u64_strict(line + 1, &next_gain) != 0 || next_gain > 47 ||
			    hackrf_set_txvga_gain(dev, (unsigned)next_gain)) {
				printf("error gain\n");
			} else {
				gain = (unsigned)next_gain;
				printf("on %llu %u\n", (unsigned long long)freq, gain);
			}
		} else {
			printf("error command\n");
		}
		fflush(stdout);
	}
	printf("off\n");
cleanup:
	if (started && dev)
		hackrf_stop_tx(dev);
	if (dev)
		hackrf_close(dev);
	if (inited)
		hackrf_exit();
	return rc;
}
