// SPDX-License-Identifier: GPL-2.0-only
/*
 * SigMF v1.x (.sigmf-meta) formatter and optional GPS status HTTP/JSON reader
 * for host/recv/sdr-recv.
 */
#ifndef W1700K_SIGMF_H
#define W1700K_SIGMF_H

#include <stddef.h>
#include <stdint.h>

#define SIGMF_SPEC_VERSION "1.2.0"

struct sigmf_geo {
	int valid;
	int have_alt;
	double lat;
	double lon;
	double alt;
};

struct sigmf_meta_params {
	const char *datatype;		/* NULL -> native ci16_le / ci16_be */
	double sample_rate;		/* Hz; <= 0 if unknown */
	double frequency;		/* Hz; <= 0 if unknown */
	unsigned channels;		/* 1 or 2 */
	const char *hw;			/* NULL -> "W1700K / MT7996 SDR" */
	const char *recorder;		/* NULL -> "w1700k sdr-recv" */
	const char *description;	/* optional */
	const char *datetime;		/* ISO-8601 UTC; NULL -> omitted */
	const char *gain;		/* optional W1700K gain label */
	const char *packing;		/* optional W1700K packing mode */
	uint64_t slices;
	uint64_t samples;		/* sample times recorded */
	uint64_t lost;
	uint64_t overruns;
	uint64_t flattened;
	int full_scale;			/* 8192 for 14-bit W1700K scale */
	struct sigmf_geo geo;
};

/* Return native complex int16 SigMF datatype ("ci16_le" or "ci16_be"). */
const char *sigmf_native_ci16_datatype(void);

/* Format current CLOCK_REALTIME UTC timestamp as ISO-8601 "YYYY-MM-DDTHH:MM:SS.ffffffZ". */
void sigmf_format_utc_now(char *out, size_t cap);

/* Validate latitude [-90, 90] and longitude [-180, 180] are finite and in range. */
int sigmf_geo_valid(double lat, double lon);

/* Parse GPS status JSON (w1700k-gpsd nested {"fix":{...}} or flat {"valid":...,"lat":...,"lon":...}).
 * Returns 0 if a valid fix was extracted, -1 otherwise. */
int sigmf_parse_gps_status_json(const char *json, struct sigmf_geo *out,
				char *utc_out, size_t utc_cap);

/* Fetch HTTP GPS status URL (http://host[:port]/path) with bounded timeout_ms.
 * Returns 0 if a valid GPS fix was obtained, -1 on network/HTTP/no-fix error. */
int sigmf_fetch_gps_url(const char *url, int timeout_ms, struct sigmf_geo *out,
			char *utc_out, size_t utc_cap);

/* Format SigMF v1.x .sigmf-meta JSON into buf[0..cap-1]. Returns 0 on success, -1 on error/truncation. */
int sigmf_format_meta_json(const struct sigmf_meta_params *p, char *buf, size_t cap,
			   size_t *out_len);

/* Format and write .sigmf-meta JSON file to path. Returns 0 on success, -1 on error. */
int sigmf_write_meta_file(const char *path, const struct sigmf_meta_params *p);

#endif /* W1700K_SIGMF_H */
