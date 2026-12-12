/* SPDX-License-Identifier: MIT */
/* The unit's GPS receiver as the sniffer reads it (gps.c): NMEA 0183 sentences in, fixes out.
 *
 * A fix is what the receiver says of one moment, put together from the sentences that carry it:
 * RMC (the position, the date and time, and whether the receiver vouches for them), GGA (the
 * altitude, the kind of fix, how many satellites), GSA (two dimensions or three) and GST (how
 * far off it may be). The sentences are checked and taken apart by minmea
 * (third_party/minmea); what is here is which of them make a fix, and when.
 *
 * This reader opens the port read-only for streaming NMEA sentences; on direct /dev/ttyS2
 * acquisition it performs a one-shot volatile WAAS enable write ($PAIR410/$PAIR400) before
 * returning the read-only descriptor (w1700k-gpsd handles full PAIR/RTCM3 control separately).
 */
#ifndef SNIFFER_GPS_H
#define SNIFFER_GPS_H

#include <stddef.h>
#include <stdint.h>

struct gps_fix {
	int dims;		/* 2 or 3: the dimensions the position is good in */
	int differential;	/* corrected: DGPS, SBAS or RTK */
	int satellites;		/* in the solution; 0: not said */
	uint64_t utc_ns;	/* the fix's own time, nanoseconds since 1970 UTC; 0: the receiver gave no
				 * date with it */
	double lat, lon;	/* degrees, north and east positive */
	double alt_m;		/* above mean sea level, where dims is 3 */
	float hdop;		/* 0: not said */
	float eph_m, epv_m;	/* one standard deviation, horizontal and vertical; negative: not said */
};

struct gps_stats {
	uint64_t sentences;	/* whose checksum held */
	uint64_t bad;		/* lines that were not sentences, or whose checksum did not hold */
	uint64_t fixes;		/* given out */
	int searching;		/* the receiver's last word was that it has no fix */
	int sats_in_view;	/* total satellites reported in view across constellations (GSV) */
	int sats_with_snr;	/* satellites currently tracked with C/N0 > 0 dB-Hz (GSV) */
	int max_snr_db;		/* strongest satellite C/N0 in dB-Hz (0 if none) */
};

struct gps;
typedef void (*gps_fix_fn)(void *ctx, const struct gps_fix *fix);

/* A reader of sentences; `fn` is called for every fix as soon as it is whole. NULL without
 * memory. */
struct gps *gps_new(gps_fix_fn fn, void *ctx);
void gps_free(struct gps *g);
/* What the receiver sent, in whatever pieces it came in. */
void gps_feed(struct gps *g, const char *bytes, size_t n);
void gps_stats(const struct gps *g, struct gps_stats *out);

/* The receiver's port, for reading:
 *   - Explicit shared-daemon endpoints: `unix:/PATH` or `tcp://HOST:PORT`.
 *   - Hardware UART (`/dev/ttyS2`, or `W1700K_GPS_HW_DEV`): connects to the shared
 *     `w1700k-gpsd` NMEA mirror FIRST (`W1700K_GPS_MIRROR`, then `W1700K_GPS_NMEA_UNIX` /
 *     `/run/w1700k-gpsview/nmea.sock`, then `127.0.0.1:57021`), falling back to direct UART
 *     acquisition only when the daemon is not running and `W1700K_GPS_NO_DIRECT` is not `1`.
 *   - Any other serial port (set to `baud`: 115200, 230400, 460800 or 921600, 8N1 without
 *     flow control) or FIFO, locked with `flock`.
 * Returns a non-blocking descriptor, or -1 with errno (EBUSY, ENODEV, ENOTTY, EINVAL,
 * ECONNREFUSED, etc.). */
int gps_open(const char *path, long baud);

/* A clock kept to the receiver's time.
 *
 * What a fix says of the time is its own instant, and it arrives a little later: by what the
 * receiver takes to work it out and send it, tens to hundreds of milliseconds, which nothing
 * here can measure. So a clock is left alone while it is within GPS_CLOCK_SLACK_NS of what the
 * fixes say, and set when it is not: but only when two fixes in a row say it is off by the
 * same amount. One alone is not believed: a sentence held up on its way would move the clock,
 * and the next would move it back. */
#define GPS_CLOCK_SLACK_NS 250000000ll

struct gps_clock {
	int doubted;		/* the fix before said the clock was off, by: */
	int64_t by_ns;
};

/* A fix has come, by which the clock is `off_ns` behind (ahead, if negative). 1: set it. */
int gps_clock_off(struct gps_clock *c, int64_t off_ns);

#endif
