// SPDX-License-Identifier: MIT
/*
 * Standard 5.8 GHz FPV (48 ch: Raceband, FatShark, Boscam A/B/E, Lowband)
 * and 2.4 GHz analog FPV / wireless camera (16 ch) frequency tables.
 */
#include "fpv.h"

#include <ctype.h>
#include <string.h>

static const struct fpv_channel k_channels[FPV_MAX_CHANNELS] = {
	/* 5.8 GHz Raceband (R1-R8) */
	{ "R1", "R", 1, 5658 }, { "R2", "R", 1, 5695 }, { "R3", "R", 1, 5732 }, { "R4", "R", 1, 5769 },
	{ "R5", "R", 1, 5806 }, { "R6", "R", 1, 5843 }, { "R7", "R", 1, 5880 }, { "R8", "R", 1, 5917 },
	/* 5.8 GHz FatShark / Airwave (F1-F8) */
	{ "F1", "F", 1, 5740 }, { "F2", "F", 1, 5760 }, { "F3", "F", 1, 5780 }, { "F4", "F", 1, 5800 },
	{ "F5", "F", 1, 5820 }, { "F6", "F", 1, 5840 }, { "F7", "F", 1, 5860 }, { "F8", "F", 1, 5880 },
	/* 5.8 GHz Boscam A (A1-A8) */
	{ "A1", "A", 1, 5865 }, { "A2", "A", 1, 5845 }, { "A3", "A", 1, 5825 }, { "A4", "A", 1, 5805 },
	{ "A5", "A", 1, 5785 }, { "A6", "A", 1, 5765 }, { "A7", "A", 1, 5745 }, { "A8", "A", 1, 5725 },
	/* 5.8 GHz Boscam B (B1-B8) */
	{ "B1", "B", 1, 5733 }, { "B2", "B", 1, 5752 }, { "B3", "B", 1, 5771 }, { "B4", "B", 1, 5790 },
	{ "B5", "B", 1, 5809 }, { "B6", "B", 1, 5828 }, { "B7", "B", 1, 5847 }, { "B8", "B", 1, 5866 },
	/* 5.8 GHz Boscam E (E1-E8) */
	{ "E1", "E", 1, 5705 }, { "E2", "E", 1, 5685 }, { "E3", "E", 1, 5665 }, { "E4", "E", 1, 5645 },
	{ "E5", "E", 1, 5885 }, { "E6", "E", 1, 5905 }, { "E7", "E", 1, 5925 }, { "E8", "E", 1, 5945 },
	/* 5.8 GHz Lowband (L1-L8) */
	{ "L1", "L", 1, 5362 }, { "L2", "L", 1, 5399 }, { "L3", "L", 1, 5436 }, { "L4", "L", 1, 5473 },
	{ "L5", "L", 1, 5510 }, { "L6", "L", 1, 5547 }, { "L7", "L", 1, 5584 }, { "L8", "L", 1, 5621 },
	/* 2.4 GHz Analog FPV / LawMate (2G1-2G8) */
	{ "2G1", "2G", 0, 2410 }, { "2G2", "2G", 0, 2430 }, { "2G3", "2G", 0, 2450 }, { "2G4", "2G", 0, 2470 },
	{ "2G5", "2G", 0, 2370 }, { "2G6", "2G", 0, 2390 }, { "2G7", "2G", 0, 2490 }, { "2G8", "2G", 0, 2510 },
	/* 2.4 GHz Analog Wireless Cameras / ATV (2C1-2C8) */
	{ "2C1", "2C", 0, 2414 }, { "2C2", "2C", 0, 2432 }, { "2C3", "2C", 0, 2450 }, { "2C4", "2C", 0, 2468 },
	{ "2C5", "2C", 0, 2411 }, { "2C6", "2C", 0, 2433 }, { "2C7", "2C", 0, 2453 }, { "2C8", "2C", 0, 2473 },
};

int fpv_channel_count(void)
{
	return FPV_MAX_CHANNELS;
}

const struct fpv_channel *fpv_channel_at(int idx)
{
	if (idx < 0 || idx >= FPV_MAX_CHANNELS)
		return NULL;
	return &k_channels[idx];
}

const struct fpv_channel *fpv_channel_find(const char *id)
{
	if (!id || !id[0])
		return NULL;
	for (int i = 0; i < FPV_MAX_CHANNELS; i++) {
		const char *a = k_channels[i].id;
		const char *b = id;

		while (*a && *b && toupper((unsigned char)*a) == toupper((unsigned char)*b)) {
			a++;
			b++;
		}
		if (*a == '\0' && *b == '\0')
			return &k_channels[i];
	}
	return NULL;
}

int fpv_channel_find_by_freq(int band, int freq_mhz)
{
	for (int i = 0; i < FPV_MAX_CHANNELS; i++) {
		if (k_channels[i].band == band && k_channels[i].freq_mhz == freq_mhz)
			return i;
	}
	return -1;
}

int fpv_freq_valid(int band, double freq_mhz)
{
	if (band == 0)
		return freq_mhz >= FPV_B0_MIN_MHZ && freq_mhz <= FPV_B0_MAX_MHZ;
	if (band == 1)
		return freq_mhz >= FPV_B1_MIN_MHZ && freq_mhz <= FPV_B1_MAX_MHZ;
	return 0;
}

const char *fpv_std_name(int std)
{
	switch (std) {
	case FPV_STD_NTSC:
		return "ntsc";
	case FPV_STD_PAL:
		return "pal";
	default:
		return "auto";
	}
}

int fpv_parse_std(const char *s, int *out)
{
	if (!s || !out)
		return -1;
	if (strcasecmp(s, "auto") == 0) {
		*out = FPV_STD_AUTO;
		return 0;
	}
	if (strcasecmp(s, "ntsc") == 0) {
		*out = FPV_STD_NTSC;
		return 0;
	}
	if (strcasecmp(s, "pal") == 0) {
		*out = FPV_STD_PAL;
		return 0;
	}
	return -1;
}
