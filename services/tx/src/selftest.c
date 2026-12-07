/* SPDX-License-Identifier: MIT
 * Pure-C11 closed-loop on-die loopback RF metrology & packet verification engine (T3-06).
 */
#include "selftest.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "stream/guard.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static const uint8_t LORA_WHITEN[SELFTEST_LORA_OTA_BYTES] = {
	0xffu, 0xfeu, 0xfcu, 0xf8u, 0xf0u, 0xe1u, 0xc2u, 0x85u
};

static const double FLATNESS_OFFSETS_HZ[SELFTEST_FLATNESS_TONES] = {
	-6.0e6, -4.0e6, -2.0e6, 1.0e6, 2.0e6, 4.0e6, 6.0e6
};

static double band_default_freq_mhz(uint32_t band)
{
	if (band == 1u) return 5180.0;
	if (band == 2u) return 6105.0;
	return 2442.0;
}

/* Deterministic xorshift64* PRNG + Box-Muller AWGN for offline synthetic loopback tests */
struct st_rng {
	uint64_t state;
	int has_spare;
	double spare;
};

static uint64_t st_rng_u64(struct st_rng *r)
{
	uint64_t x = r->state ? r->state : 0x9e3779b97f4a7c15ull;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	r->state = x;
	return x * 0x2545f4914f6cdd1dull;
}

static double st_rng_uniform(struct st_rng *r)
{
	return (double)(st_rng_u64(r) >> 11) * (1.0 / 9007199254740992.0);
}

static double st_rng_gauss(struct st_rng *r)
{
	if (r->has_spare) {
		r->has_spare = 0;
		return r->spare;
	}
	double u1 = st_rng_uniform(r);
	double u2 = st_rng_uniform(r);
	if (u1 < 1e-12) u1 = 1e-12;
	double mag = sqrt(-2.0 * log(u1));
	double ang = 2.0 * M_PI * u2;
	r->spare = mag * sin(ang);
	r->has_spare = 1;
	return mag * cos(ang);
}

/* In-place radix-2 Cooley-Tukey FFT */
static void st_fft(double *re, double *im, size_t n, int inv)
{
	for (size_t i = 1, j = 0; i < n; i++) {
		size_t bit = n >> 1;
		for (; j & bit; bit >>= 1) j ^= bit;
		j ^= bit;
		if (i < j) {
			double tr = re[i]; re[i] = re[j]; re[j] = tr;
			double ti = im[i]; im[i] = im[j]; im[j] = ti;
		}
	}
	for (size_t len = 2; len <= n; len <<= 1) {
		double ang = (inv ? 2.0 : -2.0) * M_PI / (double)len;
		double wlen_r = cos(ang);
		double wlen_i = sin(ang);
		size_t half = len >> 1;
		for (size_t i = 0; i < n; i += len) {
			double wr = 1.0, wi = 0.0;
			for (size_t j = 0; j < half; j++) {
				size_t u = i + j;
				size_t v = u + half;
				double vr = re[v] * wr - im[v] * wi;
				double vi = re[v] * wi + im[v] * wr;
				re[v] = re[u] - vr;
				im[v] = im[u] - vi;
				re[u] += vr;
				im[u] += vi;
				double nwr = wr * wlen_r - wi * wlen_i;
				wi = wr * wlen_i + wi * wlen_r;
				wr = nwr;
			}
		}
	}
	if (inv) {
		double scale = 1.0 / (double)n;
		for (size_t i = 0; i < n; i++) {
			re[i] *= scale;
			im[i] *= scale;
		}
	}
}

static int is_pow2(size_t n)
{
	return n >= 256u && (n & (n - 1u)) == 0u;
}

static void set_err(char *err, size_t err_len, const char *msg)
{
	if (err && err_len > 0)
		snprintf(err, err_len, "%s", msg);
}

/* =========================================================================
 * 1. Hard 'LPBK' On-Die Loopback Safety Interlock (firmware/stream/guard.h)
 * ========================================================================= */
int selftest_guard_verify(const struct selftest_guard_state *st, char *err, size_t err_len)
{
	if (err && err_len > 0) err[0] = '\0';
	if (!st) {
		set_err(err, err_len, "guard state is NULL");
		return -1;
	}
	if (st->tx_mode != SELFTEST_TX_MODE_LOOPBACK) {
		set_err(err, err_len, "selftest rejected: TX_MODE must be loopback (ePA OFF)");
		return -1;
	}
	if (st->allow_antenna != 0) {
		set_err(err, err_len, "selftest rejected: antenna TX override must be disabled");
		return -1;
	}
	if (st->epa_enabled != 0) {
		set_err(err, err_len, "selftest rejected: external PA/FEM must be OFF");
		return -1;
	}
	if (st->wm_unlock_word != MT7996_PROBE_OWN_WM_LOOPBACK_MAGIC) {
		set_err(err, err_len, "selftest rejected: WM guard is not locked to 'LPBK' magic");
		return -1;
	}

	/* Verify compiled firmware/stream/guard.h policy invariants directly:
	 *  - Under loopback_ok=1: exact AW of ADIE_CHAIN_EN_LOOP is allowed on dies 0..2,
	 *    while ADIE_CHAIN_EN_TX, external FEM/ePA registers, and eFuse/ARB_SCR stay denied.
	 *  - Under loopback_ok=0: even ADIE_CHAIN_EN_LOOP is denied. */
	for (uint32_t die = 0; die < 3u; die++) {
		uint32_t areg_chain = (die << 16) | (0u << 12) | ADIE_CHAIN_EN;
		uint32_t areg_fem0 = (die << 16) | (ADIE_K_TOP << 12) | MT7976_TOP_FEM;
		uint32_t areg_fem1 = (die << 16) | (ADIE_K_TOP << 12) | ADIE_TOP_FEM_490;
		uint32_t areg_fem2 = (die << 16) | (ADIE_K_TOP << 12) | MT7977_TOP_EPA;

		if (ctl_denied_mode(MT7996_PROBE_CTL_OP_AW, areg_chain, ADIE_CHAIN_EN_LOOP, 0, 1) != 0) {
			set_err(err, err_len, "guard policy error: ADIE_CHAIN_EN_LOOP unexpectedly denied");
			return -1;
		}
		if (ctl_denied_mode(MT7996_PROBE_CTL_OP_AW, areg_chain, ADIE_CHAIN_EN_LOOP, 0, 0) == 0) {
			set_err(err, err_len, "guard policy error: locked mode failed to deny loopback");
			return -1;
		}
		if (ctl_denied_mode(MT7996_PROBE_CTL_OP_AW, areg_chain, ADIE_CHAIN_EN_TX, 0, 1) == 0) {
			set_err(err, err_len, "guard policy error: ADIE_CHAIN_EN_TX not denied under LPBK");
			return -1;
		}
		if (ctl_denied_mode(MT7996_PROBE_CTL_OP_AW, areg_fem0, 0x00088023u, 0, 1) == 0 ||
		    ctl_denied_mode(MT7996_PROBE_CTL_OP_AW, areg_fem1, 0x00000001u, 0, 1) == 0 ||
		    ctl_denied_mode(MT7996_PROBE_CTL_OP_AW, areg_fem2, 0x00000021u, 0, 1) == 0 ||
		    ctl_denied_mode(MT7996_PROBE_CTL_OP_AW, areg_fem2, 0x00000021u, 0, 0) == 0) {
			set_err(err, err_len, "guard policy error: external FEM/ePA register not denied under LPBK");
			return -1;
		}
	}
	return 0;
}

struct selftest_limits selftest_default_limits(void)
{
	struct selftest_limits lim;
	lim.min_cw_snr_db = 30.0;
	lim.min_imrr_db = 25.0;
	lim.max_lo_leakage_db = -15.0;
	lim.max_flatness_db = 4.0;
	lim.max_esb_ber = 0.0;
	lim.max_lora_ber = 0.0;
	lim.require_esb_decode = 1;
	lim.require_lora_decode = 1;
	return lim;
}

int selftest_parse_impairment(const char *s, enum selftest_impairment *out)
{
	if (!s || !out) return -1;
	if (!strcmp(s, "none")) { *out = SELFTEST_IMPAIR_NONE; return 0; }
	if (!strcmp(s, "iq")) { *out = SELFTEST_IMPAIR_IQ; return 0; }
	if (!strcmp(s, "dc")) { *out = SELFTEST_IMPAIR_DC; return 0; }
	if (!strcmp(s, "noise")) { *out = SELFTEST_IMPAIR_NOISE; return 0; }
	if (!strcmp(s, "flatness")) { *out = SELFTEST_IMPAIR_FLATNESS; return 0; }
	if (!strcmp(s, "esb_corrupt")) { *out = SELFTEST_IMPAIR_ESB_CORRUPT; return 0; }
	if (!strcmp(s, "lora_corrupt")) { *out = SELFTEST_IMPAIR_LORA_CORRUPT; return 0; }
	return -1;
}

/* =========================================================================
 * 2. MT7996 Raw14 Packing / Unpacking (I=[29:16], Q=[13:0])
 * ========================================================================= */
static inline int32_t st_s14(uint32_t u)
{
	int32_t v = (int32_t)(u & 0x3fffu);
	return (v >= 0x2000) ? (v - 0x4000) : v;
}

void selftest_unpack_raw14(const uint32_t *words, size_t n, float *iq_out)
{
	const float inv = 1.0f / 8191.0f;
	for (size_t i = 0; i < n; i++) {
		iq_out[2 * i]     = (float)st_s14(words[i] >> 16) * inv;
		iq_out[2 * i + 1] = (float)st_s14(words[i]) * inv;
	}
}

void selftest_pack_raw14(const float *iq_in, size_t n, uint32_t *words_out)
{
	for (size_t i = 0; i < n; i++) {
		float fi = isfinite(iq_in[2 * i]) ? iq_in[2 * i] : 0.0f;
		float fq = isfinite(iq_in[2 * i + 1]) ? iq_in[2 * i + 1] : 0.0f;
		if (fi > 1.0f) fi = 1.0f; else if (fi < -1.0f) fi = -1.0f;
		if (fq > 1.0f) fq = 1.0f; else if (fq < -1.0f) fq = -1.0f;
		long vi = lroundf(fi * 8191.0f);
		long vq = lroundf(fq * 8191.0f);
		if (vi > 8191) vi = 8191; else if (vi < -8192) vi = -8192;
		if (vq > 8191) vq = 8191; else if (vq < -8192) vq = -8192;
		words_out[i] = (((uint32_t)vi & 0x3fffu) << 16) | ((uint32_t)vq & 0x3fffu);
	}
}

/* =========================================================================
 * 3. Hann-Windowed FFT RF Metrology (SNR, IMRR, LO Leakage, Flatness)
 * ========================================================================= */
static size_t freq_to_bin(double f_hz, double fs_hz, size_t n)
{
	long k = llround((f_hz / fs_hz) * (double)n);
	long nm = (long)n;
	k %= nm;
	if (k < 0) k += nm;
	return (size_t)k;
}

static int bin_within(size_t k, size_t center, size_t radius, size_t n)
{
	size_t d = (k >= center) ? (k - center) : (center - k);
	if (d > n / 2u) d = n - d;
	return d <= radius;
}

static double integrate_bin_power(const double *pwr, size_t n, size_t center, size_t radius)
{
	double sum = 0.0;
	for (int d = -(int)radius; d <= (int)radius; d++) {
		size_t idx = (size_t)(((long)center + (long)d + (long)n) % (long)n);
		sum += pwr[idx];
	}
	return sum;
}

int selftest_analyze_cw_f32(const float *iq, size_t n, double fs_hz, double f_tone_hz,
			    struct selftest_cw_metrics *out)
{
	if (!iq || !out || !is_pow2(n) || !isfinite(fs_hz) || !isfinite(f_tone_hz) ||
	    fs_hz <= 0.0 || fabs(f_tone_hz) <= 0.0 || fabs(f_tone_hz) >= 0.48 * fs_hz)
		return -1;

	for (size_t i = 0; i < 2u * n; i++) {
		if (!isfinite(iq[i]))
			return -1;
	}

	double *re = malloc(n * sizeof(double));
	double *im = malloc(n * sizeof(double));
	double *pwr = malloc(n * sizeof(double));
	if (!re || !im || !pwr) {
		free(re); free(im); free(pwr);
		return -1;
	}

	double win_sq_sum = 0.0;
	for (size_t i = 0; i < n; i++) {
		double w = 0.5 * (1.0 - cos(2.0 * M_PI * (double)i / (double)n));
		win_sq_sum += w * w;
		re[i] = (double)iq[2 * i] * w;
		im[i] = (double)iq[2 * i + 1] * w;
	}
	st_fft(re, im, n, 0);

	for (size_t k = 0; k < n; k++)
		pwr[k] = re[k] * re[k] + im[k] * im[k];

	const size_t radius = 2u;
	size_t k_sig = freq_to_bin(f_tone_hz, fs_hz, n);
	size_t k_img = freq_to_bin(-f_tone_hz, fs_hz, n);
	size_t k_dc = 0u;

	if (bin_within(k_sig, k_dc, 2u * radius + 1u, n) ||
	    bin_within(k_sig, k_img, 2u * radius + 1u, n)) {
		free(re); free(im); free(pwr);
		return -1;
	}

	double p_sig = integrate_bin_power(pwr, n, k_sig, radius);
	double p_img = integrate_bin_power(pwr, n, k_img, radius);
	double p_dc  = integrate_bin_power(pwr, n, k_dc,  radius);

	double p_noise_sum = 0.0;
	size_t n_noise = 0;
	for (size_t k = 0; k < n; k++) {
		if (bin_within(k, k_sig, radius + 2u, n) ||
		    bin_within(k, k_img, radius + 2u, n) ||
		    bin_within(k, k_dc,  radius + 2u, n))
			continue;
		p_noise_sum += pwr[k];
		n_noise++;
	}

	double p_noise_total = (n_noise > 0u) ? (p_noise_sum * ((double)n / (double)n_noise)) : 1e-18;
	double tone_norm = p_sig / ((double)n * win_sq_sum + 1e-18);

	double snr_db = 10.0 * log10((p_sig + 1e-18) / (p_noise_total + 1e-18));
	double imrr_db = 10.0 * log10((p_sig + 1e-18) / (p_img + 1e-18));
	double lo_db = 10.0 * log10((p_dc + 1e-18) / (p_sig + 1e-18));

	if (snr_db > 120.0) snr_db = 120.0;
	if (snr_db < -60.0) snr_db = -60.0;
	if (imrr_db > 120.0) imrr_db = 120.0;
	if (imrr_db < -60.0) imrr_db = -60.0;
	if (lo_db < -120.0) lo_db = -120.0;
	if (lo_db > 60.0) lo_db = 60.0;

	out->tone_mag_db = 10.0 * log10(tone_norm + 1e-18);
	out->cw_snr_db = snr_db;
	out->imrr_db = imrr_db;
	out->lo_leakage_db = lo_db;

	free(re); free(im); free(pwr);
	return 0;
}

double selftest_flatness_from_mags(const double *mags_db, size_t n)
{
	if (!mags_db || n == 0u || !isfinite(mags_db[0])) return 99.0;
	double lo = mags_db[0], hi = mags_db[0];
	for (size_t i = 1; i < n; i++) {
		if (!isfinite(mags_db[i])) return 99.0;
		if (mags_db[i] < lo) lo = mags_db[i];
		if (mags_db[i] > hi) hi = mags_db[i];
	}
	return hi - lo;
}

int selftest_analyze_multitone_f32(const float *iq, size_t n, double fs_hz,
				   const double *freqs_hz, size_t n_freqs,
				   double *out_mags_db, double *out_flatness_db)
{
	if (!iq || !freqs_hz || n_freqs == 0u || !is_pow2(n) || !isfinite(fs_hz) || fs_hz <= 0.0)
		return -1;
	for (size_t f = 0; f < n_freqs; f++) {
		if (!isfinite(freqs_hz[f]) || fabs(freqs_hz[f]) >= 0.48 * fs_hz)
			return -1;
	}
	for (size_t i = 0; i < 2u * n; i++) {
		if (!isfinite(iq[i]))
			return -1;
	}

	double *re = malloc(n * sizeof(double));
	double *im = malloc(n * sizeof(double));
	double *pwr = malloc(n * sizeof(double));
	double *mags = malloc(n_freqs * sizeof(double));
	if (!re || !im || !pwr || !mags) {
		free(re); free(im); free(pwr); free(mags);
		return -1;
	}

	double win_sq_sum = 0.0;
	for (size_t i = 0; i < n; i++) {
		double w = 0.5 * (1.0 - cos(2.0 * M_PI * (double)i / (double)n));
		win_sq_sum += w * w;
		re[i] = (double)iq[2 * i] * w;
		im[i] = (double)iq[2 * i + 1] * w;
	}
	st_fft(re, im, n, 0);
	for (size_t k = 0; k < n; k++)
		pwr[k] = re[k] * re[k] + im[k] * im[k];

	for (size_t f = 0; f < n_freqs; f++) {
		size_t k = freq_to_bin(freqs_hz[f], fs_hz, n);
		double p = integrate_bin_power(pwr, n, k, 2u);
		double norm = p / ((double)n * win_sq_sum + 1e-18);
		mags[f] = 10.0 * log10(norm + 1e-18);
		if (out_mags_db) out_mags_db[f] = mags[f];
	}
	if (out_flatness_db)
		*out_flatness_db = selftest_flatness_from_mags(mags, n_freqs);

	free(re); free(im); free(pwr); free(mags);
	return 0;
}

/* =========================================================================
 * 4. Enhanced ShockBurst (nRF24L01+ PS §7.3) GFSK Synthesis & Demodulator
 * ========================================================================= */
uint16_t selftest_esb_crc16(const uint8_t *bits, size_t n_bits)
{
	uint16_t r = 0xffffu;
	for (size_t i = 0; i < n_bits; i++) {
		r ^= (uint16_t)((bits[i] & 1u) << 15);
		if (r & 0x8000u)
			r = (uint16_t)((r << 1) ^ 0x1021u);
		else
			r = (uint16_t)(r << 1);
	}
	return r;
}

size_t selftest_esb_build_bits(const uint8_t addr[SELFTEST_ESB_ADDR_LEN],
			       const uint8_t *payload, size_t payload_len,
			       uint8_t pid, uint8_t no_ack,
			       uint8_t *out_bits, size_t max_bits)
{
	size_t total = 8u + 40u + 9u + payload_len * 8u + 16u;
	if (!addr || (!payload && payload_len > 0u) || !out_bits || total > max_bits || payload_len > 32u)
		return 0u;

	size_t pos = 0;
	uint8_t pre = (addr[0] & 0x80u) ? 0xaau : 0x55u;
	for (int b = 7; b >= 0; b--)
		out_bits[pos++] = (uint8_t)((pre >> b) & 1u);

	size_t body_start = pos;
	for (size_t i = 0; i < SELFTEST_ESB_ADDR_LEN; i++)
		for (int b = 7; b >= 0; b--)
			out_bits[pos++] = (uint8_t)((addr[i] >> b) & 1u);

	for (int b = 5; b >= 0; b--)
		out_bits[pos++] = (uint8_t)((payload_len >> b) & 1u);
	out_bits[pos++] = (uint8_t)((pid >> 1) & 1u);
	out_bits[pos++] = (uint8_t)(pid & 1u);
	out_bits[pos++] = (uint8_t)(no_ack & 1u);

	for (size_t i = 0; i < payload_len; i++)
		for (int b = 7; b >= 0; b--)
			out_bits[pos++] = (uint8_t)((payload[i] >> b) & 1u);

	uint16_t crc = selftest_esb_crc16(out_bits + body_start, pos - body_start);
	for (int b = 15; b >= 0; b--)
		out_bits[pos++] = (uint8_t)((crc >> b) & 1u);

	return pos;
}

size_t selftest_esb_modulate_f32(const uint8_t *bits, size_t n_bits,
				 double fs_hz, double bitrate_hz, double dev_hz,
				 double if_hz, float amp,
				 float *iq_out, size_t max_samples)
{
	if (!bits || n_bits == 0u || !iq_out || fs_hz <= 0.0 || bitrate_hz <= 0.0)
		return 0u;

	size_t sps = (size_t)llround(fs_hz / bitrate_hz);
	if (sps < 4u) return 0u;
	size_t pad = 2u * sps;
	size_t n_samp = n_bits * sps + 2u * pad;
	if (n_samp > max_samples) return 0u;

	size_t klen = 4u * sps + 1u;
	double *nrz = calloc(n_samp, sizeof(double));
	double *kern = malloc(klen * sizeof(double));
	if (!nrz || !kern) {
		free(nrz); free(kern);
		return 0u;
	}

	for (size_t b = 0; b < n_bits; b++) {
		double v = (bits[b] & 1u) ? 1.0 : -1.0;
		for (size_t j = 0; j < sps; j++)
			nrz[pad + b * sps + j] = v;
	}

	/* Gaussian BT = 0.5 pulse shaping kernel */
	double sigma = sqrt(log(2.0)) / (2.0 * M_PI * 0.5);
	double ksum = 0.0;
	int half_k = (int)(2u * sps);
	for (int i = -half_k; i <= half_k; i++) {
		double t = (double)i / (double)sps;
		double g = exp(-0.5 * (t / sigma) * (t / sigma));
		kern[i + half_k] = g;
		ksum += g;
	}
	for (size_t i = 0; i < klen; i++) kern[i] /= ksum;

	double phase = 0.0;
	double k_dev = 2.0 * M_PI * dev_hz / fs_hz;
	double w_if = 2.0 * M_PI * if_hz / fs_hz;
	for (size_t i = 0; i < n_samp; i++) {
		double shaped = 0.0;
		int lo = (int)i - half_k;
		int hi = (int)i + half_k;
		if (lo < 0) lo = 0;
		if (hi >= (int)n_samp) hi = (int)n_samp - 1;
		for (int m = lo; m <= hi; m++)
			shaped += nrz[m] * kern[m - (int)i + half_k];
		phase += k_dev * shaped;
		double tot = phase + w_if * (double)i;
		iq_out[2 * i]     = (float)((double)amp * cos(tot));
		iq_out[2 * i + 1] = (float)((double)amp * sin(tot));
	}

	free(nrz);
	free(kern);
	return n_samp;
}

static uint8_t bits_to_byte_msb(const uint8_t *bits)
{
	uint8_t v = 0;
	for (int i = 0; i < 8; i++)
		v = (uint8_t)((v << 1) | (bits[i] & 1u));
	return v;
}

int selftest_esb_demod_f32(const float *iq, size_t n_samples,
			   double fs_hz, double bitrate_hz, double if_hz,
			   const uint8_t expected_addr[SELFTEST_ESB_ADDR_LEN],
			   const uint8_t *expected_payload, size_t expected_len,
			   uint8_t expected_pid, uint8_t expected_no_ack,
			   struct selftest_esb_result *out)
{
	if (!iq || !expected_addr || !expected_payload || !out ||
	    fs_hz <= 0.0 || bitrate_hz <= 0.0 || expected_len > SELFTEST_ESB_PAYLOAD_LEN)
		return -1;
	memset(out, 0, sizeof(*out));

	uint8_t exp_bits[SELFTEST_ESB_TOTAL_BITS + 32];
	size_t exp_nbits = selftest_esb_build_bits(expected_addr, expected_payload, expected_len,
						   expected_pid, expected_no_ack,
						   exp_bits, sizeof(exp_bits));
	if (exp_nbits == 0u) return -1;
	out->total_bits = (int)exp_nbits;
	out->bit_errors = (int)exp_nbits;
	out->ber = 1.0;

	size_t sps = (size_t)llround(fs_hz / bitrate_hz);
	if (sps < 4u || n_samples < exp_nbits * sps)
		return 0;

	/* Downconvert by -if_hz and apply 2-stage moving-average LPF (bandwidth ~ bitrate) */
	size_t wlen = sps / 2u;
	if (wlen < 2u) wlen = 2u;
	double *bb_r = calloc(n_samples, sizeof(double));
	double *bb_i = calloc(n_samples, sizeof(double));
	double *lpf_r = calloc(n_samples, sizeof(double));
	double *lpf_i = calloc(n_samples, sizeof(double));
	double *df = calloc(n_samples, sizeof(double));
	if (!bb_r || !bb_i || !lpf_r || !lpf_i || !df) {
		free(bb_r); free(bb_i); free(lpf_r); free(lpf_i); free(df);
		return -1;
	}

	double w_if = -2.0 * M_PI * if_hz / fs_hz;
	double cw = cos(w_if), sw = sin(w_if);
	double cr = 1.0, ci = 0.0;
	for (size_t i = 0; i < n_samples; i++) {
		double x = (double)iq[2 * i];
		double y = (double)iq[2 * i + 1];
		bb_r[i] = x * cr - y * ci;
		bb_i[i] = x * ci + y * cr;
		double ncr = cr * cw - ci * sw;
		ci = cr * sw + ci * cw;
		cr = ncr;
		if ((i & 4095u) == 4095u) {
			double ang = w_if * (double)(i + 1u);
			cr = cos(ang); ci = sin(ang);
		}
	}

	/* Stage 1 moving average */
	double sr = 0.0, si = 0.0;
	for (size_t i = 0; i < n_samples; i++) {
		sr += bb_r[i]; si += bb_i[i];
		if (i >= wlen) { sr -= bb_r[i - wlen]; si -= bb_i[i - wlen]; }
		lpf_r[i] = sr / (double)wlen;
		lpf_i[i] = si / (double)wlen;
	}
	/* Stage 2 moving average (triangular impulse response -> strong alias & noise rejection) */
	sr = 0.0; si = 0.0;
	double max_pwr = 0.0;
	for (size_t i = 0; i < n_samples; i++) {
		sr += lpf_r[i]; si += lpf_i[i];
		if (i >= wlen) { sr -= lpf_r[i - wlen]; si -= lpf_i[i - wlen]; }
		double xr = sr / (double)wlen;
		double xi = si / (double)wlen;
		bb_r[i] = xr;
		bb_i[i] = xi;
		double p = xr * xr + xi * xi;
		if (p > max_pwr) max_pwr = p;
	}
	free(lpf_r); free(lpf_i);

	if (max_pwr < 1e-10) {
		free(bb_r); free(bb_i); free(df);
		return 0;
	}

	for (size_t i = 1; i < n_samples; i++) {
		double re = bb_r[i] * bb_r[i - 1] + bb_i[i] * bb_i[i - 1];
		double im = bb_i[i] * bb_r[i - 1] - bb_r[i] * bb_i[i - 1];
		df[i] = atan2(im, re);
	}

	/* Identify active signal region (handles both bursted and continuous captures) */
	double thr = max_pwr * 0.20;
	size_t active_start = 0, active_end = n_samples;
	for (size_t i = 0; i < n_samples; i++) {
		if (bb_r[i] * bb_r[i] + bb_i[i] * bb_i[i] >= thr) {
			active_start = i;
			break;
		}
	}
	for (size_t i = n_samples; i > active_start; i--) {
		double p = bb_r[i - 1] * bb_r[i - 1] + bb_i[i - 1] * bb_i[i - 1];
		if (p >= thr) {
			active_end = i;
			break;
		}
	}

	size_t n_win = (active_end > active_start) ? (active_end - active_start) : 0u;
	size_t nbits = (n_win > sps) ? ((n_win - sps) / sps) : 0u;
	if (nbits < exp_nbits) {
		free(bb_r); free(bb_i); free(df);
		return 0;
	}

	uint8_t *bits = malloc(nbits);
	if (!bits) {
		free(bb_r); free(bb_i); free(df);
		return -1;
	}

	/* Search timing phases (stride 1 or 2) and pick alignment with best 48-bit [pre|addr] match */
	size_t phase_step = (sps >= 20u) ? 2u : 1u;
	int best_hdr_err = 999;
	int best_tot_err = (int)exp_nbits;
	int best_crc_ok = 0;
	uint8_t best_frame[SELFTEST_ESB_TOTAL_BITS + 32];
	memset(best_frame, 0, sizeof(best_frame));

	for (size_t ph = 0; ph < sps; ph += phase_step) {
		/* Estimate DC frequency offset over active samples at this phase */
		double df_mean = 0.0;
		size_t df_cnt = 0;
		for (size_t b = 0; b < nbits; b++) {
			size_t idx = active_start + b * sps + ph;
			if (bb_r[idx] * bb_r[idx] + bb_i[idx] * bb_i[idx] >= thr) {
				df_mean += df[idx];
				df_cnt++;
			}
		}
		if (df_cnt > 0u) df_mean /= (double)df_cnt;

		for (size_t b = 0; b < nbits; b++) {
			size_t idx = active_start + b * sps + ph;
			bits[b] = (df[idx] > df_mean) ? 1u : 0u;
		}

		for (size_t pos = 0; pos + exp_nbits <= nbits; pos++) {
			/* Require burst power to be present at the start of candidate packet */
			size_t idx0 = active_start + (pos + 24u) * sps + ph;
			if (bb_r[idx0] * bb_r[idx0] + bb_i[idx0] * bb_i[idx0] < thr)
				continue;

			int hdr_err = 0;
			for (size_t k = 0; k < 48u; k++)
				hdr_err += (bits[pos + k] != exp_bits[k]);
			if (hdr_err > 10)
				continue;

			int tot_err = 0;
			for (size_t k = 0; k < exp_nbits; k++)
				tot_err += (bits[pos + k] != exp_bits[k]);

			uint16_t calc_crc = selftest_esb_crc16(bits + pos + 8u, exp_nbits - 8u - 16u);
			uint16_t rx_crc = 0;
			for (size_t k = 0; k < 16u; k++)
				rx_crc = (uint16_t)((rx_crc << 1) | bits[pos + exp_nbits - 16u + k]);
			int crc_ok = (calc_crc == rx_crc);

			if ((crc_ok && !best_crc_ok) ||
			    (crc_ok == best_crc_ok && tot_err < best_tot_err) ||
			    (crc_ok == best_crc_ok && tot_err == best_tot_err && hdr_err < best_hdr_err)) {
				best_crc_ok = crc_ok;
				best_tot_err = tot_err;
				best_hdr_err = hdr_err;
				memcpy(best_frame, bits + pos, exp_nbits);
				if (crc_ok && tot_err == 0)
					goto matched;
			}
		}
	}

matched:
	if (best_hdr_err <= 10) {
		for (size_t i = 0; i < SELFTEST_ESB_ADDR_LEN; i++)
			out->addr[i] = bits_to_byte_msb(best_frame + 8u + i * 8u);
		for (size_t i = 0; i < expected_len; i++)
			out->payload[i] = bits_to_byte_msb(best_frame + 8u + 40u + 9u + i * 8u);
		out->crc_ok = best_crc_ok;
		out->bit_errors = best_tot_err;
		out->ber = (double)best_tot_err / (double)exp_nbits;
		out->decode_ok = (best_crc_ok && best_tot_err == 0 &&
				  memcmp(out->addr, expected_addr, SELFTEST_ESB_ADDR_LEN) == 0 &&
				  memcmp(out->payload, expected_payload, expected_len) == 0);
	}

	free(bits);
	free(bb_r);
	free(bb_i);
	free(df);
	return 0;
}

/* =========================================================================
 * 5. ExpressLRS L150 / SX1280 LoRa SF7 BW812.5kHz CSS Codec & Demodulator
 * ========================================================================= */
uint16_t selftest_elrs_crc14(const uint8_t *data, size_t len, uint16_t init)
{
	uint16_t crc = (uint16_t)(init & 0x3fffu);
	for (size_t i = 0; i < len; i++) {
		crc ^= (uint16_t)((uint16_t)data[i] << 6);
		for (int b = 0; b < 8; b++) {
			if (crc & 0x2000u)
				crc = (uint16_t)(((crc << 1) ^ 0x2e57u) & 0x3fffu);
			else
				crc = (uint16_t)((crc << 1) & 0x3fffu);
		}
	}
	return (uint16_t)(crc & 0x3fffu);
}

void selftest_lora_build_elrs_sync(const uint8_t uid[6], uint8_t out_ota[SELFTEST_LORA_OTA_BYTES])
{
	/* Valid ExpressLRS v3 L150 (SF7, CR4/8, rate_idx=4) SYNC packet */
	memset(out_ota, 0, SELFTEST_LORA_OTA_BYTES);
	out_ota[0] = 0x02u; /* SYNC packet type */
	out_ota[1] = 0x00u; /* fhss_idx = 0 (sync channel 41) */
	out_ota[2] = 0x00u; /* nonce = 0 */
	out_ota[3] = (uint8_t)((1u << 4) | 4u); /* tlm_idx=1, rate_idx=4 (L150 SF7) */
	out_ota[4] = uid[3];
	out_ota[5] = uid[4];
	out_ota[6] = uid[5];

	uint16_t init = (uint16_t)((((uint16_t)uid[4] << 8) | uid[5]) ^ 3u) & 0x3fffu;
	uint16_t crc = selftest_elrs_crc14(out_ota, 7u, init);
	out_ota[0] = (uint8_t)((out_ota[0] & 0x03u) | (((crc >> 8) & 0x3fu) << 2));
	out_ota[7] = (uint8_t)(crc & 0xffu);
}

static uint8_t st_hamming84_encode(uint8_t nib)
{
	uint8_t d0 = nib & 1u;
	uint8_t d1 = (nib >> 1) & 1u;
	uint8_t d2 = (nib >> 2) & 1u;
	uint8_t d3 = (nib >> 3) & 1u;
	uint8_t p0 = d0 ^ d1 ^ d2;
	uint8_t p1 = d1 ^ d2 ^ d3;
	uint8_t p2 = d0 ^ d1 ^ d3;
	uint8_t p3 = d0 ^ d2 ^ d3;
	return (uint8_t)(d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) |
			 (p0 << 4) | (p1 << 5) | (p2 << 6) | (p3 << 7));
}

static uint8_t st_hamming84_decode(uint8_t cw)
{
	/* Minimum-Hamming-distance lookup across all 16 valid codewords */
	uint8_t best_nib = cw & 0x0fu;
	int best_dist = 9;
	for (uint8_t nib = 0; nib < 16u; nib++) {
		uint8_t diff = (uint8_t)(cw ^ st_hamming84_encode(nib));
		int dist = 0;
		for (int b = 0; b < 8; b++) dist += (diff >> b) & 1;
		if (dist < best_dist) {
			best_dist = dist;
			best_nib = nib;
			if (dist == 0) break;
		}
	}
	return best_nib;
}

static uint16_t st_gray_decode(uint16_t g)
{
	uint16_t b = g;
	for (unsigned shift = 1; shift < 16u; shift <<= 1)
		b ^= (uint16_t)(b >> shift);
	return b;
}

void selftest_lora_encode_symbols(const uint8_t ota[SELFTEST_LORA_OTA_BYTES],
				  uint16_t out_syms[SELFTEST_LORA_N_SYMS])
{
	uint8_t code_bits[128];
	size_t cb = 0;
	for (size_t i = 0; i < SELFTEST_LORA_OTA_BYTES; i++) {
		uint8_t w = (uint8_t)(ota[i] ^ LORA_WHITEN[i]);
		uint8_t nibs[2] = { (uint8_t)(w & 0x0fu), (uint8_t)((w >> 4) & 0x0fu) };
		for (int ni = 0; ni < 2; ni++) {
			uint8_t cw = st_hamming84_encode(nibs[ni]);
			for (int b = 0; b < 8; b++)
				code_bits[cb++] = (uint8_t)((cw >> b) & 1u);
		}
	}

	uint8_t raw_bits[131];
	memset(raw_bits, 0, sizeof(raw_bits));
	for (size_t k = 0; k < 16u; k++)
		for (size_t j = 0; j < 8u; j++)
			raw_bits[k + j * 16u] = code_bits[k * 8u + j];

	size_t pos = 0;
	for (size_t s = 0; s < SELFTEST_LORA_N_SYMS; s++) {
		int reduced = (s < 8u);
		int nb = reduced ? 5 : 7;
		uint16_t g = 0;
		for (int b = 0; b < nb; b++)
			g |= (uint16_t)((uint16_t)raw_bits[pos++] << b);
		uint16_t v = st_gray_decode(g);
		uint16_t a = reduced ? (uint16_t)(v << 2) : v;
		out_syms[s] = (uint16_t)((a + 1u) & 127u);
	}
}

void selftest_lora_decode_symbols(const uint16_t syms[SELFTEST_LORA_N_SYMS],
				  uint8_t out_ota[SELFTEST_LORA_OTA_BYTES])
{
	uint8_t raw_bits[131];
	memset(raw_bits, 0, sizeof(raw_bits));
	size_t pos = 0;
	for (size_t s = 0; s < SELFTEST_LORA_N_SYMS; s++) {
		int reduced = (s < 8u);
		int nb = reduced ? 5 : 7;
		uint16_t a = (uint16_t)((syms[s] - 1u) & 127u);
		uint16_t v = reduced ? (uint16_t)(((a + 2u) & 127u) >> 2) : a;
		uint16_t g = (uint16_t)(v ^ (v >> 1));
		for (int b = 0; b < nb; b++)
			raw_bits[pos++] = (uint8_t)((g >> b) & 1u);
	}

	uint8_t nibs[16];
	for (size_t k = 0; k < 16u; k++) {
		uint8_t cw = 0;
		for (size_t j = 0; j < 8u; j++)
			cw |= (uint8_t)(raw_bits[k + j * 16u] << j);
		nibs[k] = st_hamming84_decode(cw);
	}

	for (size_t i = 0; i < SELFTEST_LORA_OTA_BYTES; i++) {
		uint8_t w = (uint8_t)((nibs[2 * i] & 0x0fu) | ((nibs[2 * i + 1] & 0x0fu) << 4));
		out_ota[i] = (uint8_t)(w ^ LORA_WHITEN[i]);
	}
}

static size_t emit_lora_chirp_f32(float *iq_out, size_t off, size_t max_samples,
				  double fs_hz, double bw_hz, double if_hz, float amp,
				  int n_sym, uint16_t sym, int down, double frac_syms,
				  size_t *global_idx)
{
	double t_sym = (double)n_sym / bw_hz;
	size_t n_samps = (size_t)llround(t_sym * frac_syms * fs_hz);
	if (off + n_samps > max_samples) return 0u;

	double w_if = 2.0 * M_PI * if_hz / fs_hz;
	double step = bw_hz / fs_hz; /* chips per sample */
	for (size_t i = 0; i < n_samps; i++) {
		double t = (double)i * step; /* chip time in [0, n_sym * frac_syms) */
		double ph;
		if (down) {
			ph = -2.0 * M_PI * (t * t / (2.0 * (double)n_sym) - 0.5 * t);
		} else {
			double u = fmod(t + (double)sym, (double)n_sym);
			ph = 2.0 * M_PI * (u * u / (2.0 * (double)n_sym) - 0.5 * u);
		}
		double tot = ph + w_if * (double)(*global_idx + i);
		iq_out[2 * (off + i)]     = (float)((double)amp * cos(tot));
		iq_out[2 * (off + i) + 1] = (float)((double)amp * sin(tot));
	}
	*global_idx += n_samps;
	return n_samps;
}

size_t selftest_lora_modulate_f32(const uint16_t *syms, size_t n_syms,
				  int sf, int n_pre, uint8_t sync_word,
				  double fs_hz, double bw_hz, double if_hz, float amp,
				  float *iq_out, size_t max_samples)
{
	if (!syms || n_syms == 0u || !iq_out || sf < 5 || sf > 12 ||
	    fs_hz <= 0.0 || bw_hz <= 0.0 || n_pre < 4)
		return 0u;

	int n_sym = 1 << sf;
	size_t off = 0, gidx = 0;

	/* 1. Preamble upchirps (sym = 0) */
	for (int p = 0; p < n_pre; p++) {
		size_t w = emit_lora_chirp_f32(iq_out, off, max_samples, fs_hz, bw_hz, if_hz, amp,
					       n_sym, 0u, 0, 1.0, &gidx);
		if (w == 0u) return 0u;
		off += w;
	}
	/* 2. Sync word (2 upchirps: 0x12 -> 8, 16) */
	uint16_t sw1 = (uint16_t)((((sync_word >> 4) & 0x0fu) * 8u) & (uint32_t)(n_sym - 1));
	uint16_t sw2 = (uint16_t)(((sync_word & 0x0fu) * 8u) & (uint32_t)(n_sym - 1));
	size_t w = emit_lora_chirp_f32(iq_out, off, max_samples, fs_hz, bw_hz, if_hz, amp,
				       n_sym, sw1, 0, 1.0, &gidx);
	if (w == 0u) return 0u;
	off += w;
	w = emit_lora_chirp_f32(iq_out, off, max_samples, fs_hz, bw_hz, if_hz, amp,
				n_sym, sw2, 0, 1.0, &gidx);
	if (w == 0u) return 0u;
	off += w;

	/* 3. SFD: 2.25 downchirps */
	for (int d = 0; d < 2; d++) {
		w = emit_lora_chirp_f32(iq_out, off, max_samples, fs_hz, bw_hz, if_hz, amp,
					n_sym, 0u, 1, 1.0, &gidx);
		if (w == 0u) return 0u;
		off += w;
	}
	w = emit_lora_chirp_f32(iq_out, off, max_samples, fs_hz, bw_hz, if_hz, amp,
				n_sym, 0u, 1, 0.25, &gidx);
	if (w == 0u) return 0u;
	off += w;

	/* 4. Payload symbols */
	for (size_t s = 0; s < n_syms; s++) {
		uint16_t sv = (uint16_t)(syms[s] & (uint32_t)(n_sym - 1));
		w = emit_lora_chirp_f32(iq_out, off, max_samples, fs_hz, bw_hz, if_hz, amp,
					n_sym, sv, 0, 1.0, &gidx);
		if (w == 0u) return 0u;
		off += w;
	}
	return off;
}

static int dechirp_peak_osr2(const double *dec_r, const double *dec_i, size_t start,
			     size_t n_dec, size_t n_sym, int down_ref,
			     const double *ref_r, const double *ref_i,
			     double *re_tmp, double *im_tmp,
			     double *out_peak, double *out_mean)
{
	if (start + 2u * n_sym > n_dec) return -1;
	for (size_t k = 0; k < n_sym; k++) {
		double xr = dec_r[start + 2u * k];
		double xi = dec_i[start + 2u * k];
		/* Multiply by ref_r + j * (down_ref ? +ref_i : -ref_i) */
		double rr = ref_r[k];
		double ri = down_ref ? ref_i[k] : -ref_i[k];
		re_tmp[k] = xr * rr - xi * ri;
		im_tmp[k] = xr * ri + xi * rr;
	}
	st_fft(re_tmp, im_tmp, n_sym, 0);

	int best_bin = 0;
	double pk = -1.0, sum = 0.0;
	for (size_t k = 0; k < n_sym; k++) {
		double p = re_tmp[k] * re_tmp[k] + im_tmp[k] * im_tmp[k];
		sum += p;
		if (p > pk) {
			pk = p;
			best_bin = (int)k;
		}
	}
	if (out_peak) *out_peak = pk;
	if (out_mean) *out_mean = sum / (double)n_sym;
	return best_bin;
}

static int popcount8(uint8_t v)
{
	int c = 0;
	for (int i = 0; i < 8; i++) c += (v >> i) & 1;
	return c;
}

int selftest_lora_demod_f32(const float *iq, size_t n_samples,
			    double fs_hz, double bw_hz, double if_hz,
			    int sf, int n_pre, uint8_t sync_word,
			    const uint16_t *expected_syms, size_t n_syms,
			    const uint8_t expected_ota[SELFTEST_LORA_OTA_BYTES],
			    const uint8_t uid[6],
			    struct selftest_lora_result *out)
{
	if (!iq || !expected_syms || !out || sf < 5 || sf > 12 ||
	    fs_hz <= 0.0 || bw_hz <= 0.0 || n_syms == 0u || n_syms > 64u)
		return -1;
	memset(out, 0, sizeof(*out));
	out->total_bits = (expected_ota != NULL) ? (SELFTEST_LORA_OTA_BYTES * 8) : (int)(n_syms * (size_t)sf);
	out->bit_errors = out->total_bits;
	out->symbol_errors = (int)n_syms;
	out->ber = 1.0;

	size_t n_sym = (size_t)1u << sf;
	double fs_dec = 2.0 * bw_hz; /* OSR = 2 */
	double ratio = fs_hz / fs_dec;
	if (ratio < 1.0) return -1;

	size_t n_dec = (size_t)((double)n_samples / ratio);
	size_t min_dec = (size_t)(n_pre + 4 + (int)n_syms) * 2u * n_sym;
	if (n_dec < min_dec) return 0;

	/* Downconvert by -if_hz, 2-stage moving average LPF, resample to OSR = 2 (2 * BW) */
	size_t wlen = (size_t)llround(fs_hz / (2.5 * bw_hz));
	if (wlen < 2u) wlen = 2u;
	double *bb_r = calloc(n_samples, sizeof(double));
	double *bb_i = calloc(n_samples, sizeof(double));
	double *lpf_r = calloc(n_samples, sizeof(double));
	double *lpf_i = calloc(n_samples, sizeof(double));
	double *dec_r = calloc(n_dec, sizeof(double));
	double *dec_i = calloc(n_dec, sizeof(double));
	double *ref_r = calloc(n_sym, sizeof(double));
	double *ref_i = calloc(n_sym, sizeof(double));
	double *re_tmp = calloc(n_sym, sizeof(double));
	double *im_tmp = calloc(n_sym, sizeof(double));
	if (!bb_r || !bb_i || !lpf_r || !lpf_i || !dec_r || !dec_i ||
	    !ref_r || !ref_i || !re_tmp || !im_tmp) {
		free(bb_r); free(bb_i); free(lpf_r); free(lpf_i);
		free(dec_r); free(dec_i); free(ref_r); free(ref_i);
		free(re_tmp); free(im_tmp);
		return -1;
	}

	double w_if = -2.0 * M_PI * if_hz / fs_hz;
	double cw = cos(w_if), sw = sin(w_if);
	double cr = 1.0, ci = 0.0;
	for (size_t i = 0; i < n_samples; i++) {
		double x = (double)iq[2 * i];
		double y = (double)iq[2 * i + 1];
		bb_r[i] = x * cr - y * ci;
		bb_i[i] = x * ci + y * cr;
		double ncr = cr * cw - ci * sw;
		ci = cr * sw + ci * cw;
		cr = ncr;
		if ((i & 4095u) == 4095u) {
			double ang = w_if * (double)(i + 1u);
			cr = cos(ang); ci = sin(ang);
		}
	}

	double sr = 0.0, si = 0.0;
	for (size_t i = 0; i < n_samples; i++) {
		sr += bb_r[i]; si += bb_i[i];
		if (i >= wlen) { sr -= bb_r[i - wlen]; si -= bb_i[i - wlen]; }
		lpf_r[i] = sr / (double)wlen;
		lpf_i[i] = si / (double)wlen;
	}
	sr = 0.0; si = 0.0;
	for (size_t i = 0; i < n_samples; i++) {
		sr += lpf_r[i]; si += lpf_i[i];
		if (i >= wlen) { sr -= lpf_r[i - wlen]; si -= lpf_i[i - wlen]; }
		bb_r[i] = sr / (double)wlen;
		bb_i[i] = si / (double)wlen;
	}
	free(lpf_r); free(lpf_i);

	/* Resample at OSR = 2 with linear interpolation (compensate LPF group delay = wlen - 1) */
	double grp = (double)(wlen - 1u);
	for (size_t k = 0; k < n_dec; k++) {
		double pos = (double)k * ratio + grp;
		size_t idx = (size_t)pos;
		if (idx + 1u >= n_samples) break;
		double frac = pos - (double)idx;
		dec_r[k] = bb_r[idx] + frac * (bb_r[idx + 1u] - bb_r[idx]);
		dec_i[k] = bb_i[idx] + frac * (bb_i[idx + 1u] - bb_i[idx]);
	}
	free(bb_r); free(bb_i);

	/* Precompute base upchirp (ref_r + j*ref_i); conj is base downchirp */
	for (size_t k = 0; k < n_sym; k++) {
		double t = (double)k;
		double ph = 2.0 * M_PI * (t * t / (2.0 * (double)n_sym) - 0.5 * t);
		ref_r[k] = cos(ph);
		ref_i[k] = sin(ph);
	}

	/* Locate SFD (2 consecutive downchirps at bin 0 when dechirped with upchirp!) */
	size_t sym2 = 2u * n_sym;
	size_t sfd_quarter = sym2 / 4u;
	size_t search_lo = 4u * sym2; /* need room before SFD for preamble + sync word */
	size_t pay_span = 2u * sym2 + sfd_quarter + n_syms * sym2;
	if (n_dec <= search_lo + pay_span) {
		free(dec_r); free(dec_i); free(ref_r); free(ref_i); free(re_tmp); free(im_tmp);
		return 0;
	}
	size_t search_hi = n_dec - pay_span;

	double best_score = 0.0;
	size_t best_sfd = search_lo;
	for (size_t pos = search_lo; pos <= search_hi; pos += 4u) {
		double pk0 = 0.0, mn0 = 1.0, pk1 = 0.0, mn1 = 1.0;
		int b0 = dechirp_peak_osr2(dec_r, dec_i, pos, n_dec, n_sym, 1,
					   ref_r, ref_i, re_tmp, im_tmp, &pk0, &mn0);
		int b1 = dechirp_peak_osr2(dec_r, dec_i, pos + sym2, n_dec, n_sym, 1,
					   ref_r, ref_i, re_tmp, im_tmp, &pk1, &mn1);
		if (b0 < 0 || b1 < 0) continue;
		int d0 = (b0 <= (int)(n_sym / 2u)) ? b0 : ((int)n_sym - b0);
		int d1 = (b1 <= (int)(n_sym / 2u)) ? b1 : ((int)n_sym - b1);
		if (d0 <= 2 && d1 <= 2) {
			double sc = (pk0 / (mn0 + 1e-18)) + (pk1 / (mn1 + 1e-18));
			if (sc > best_score) {
				best_score = sc;
				best_sfd = pos;
			}
		}
	}

	/* Fine-tune SFD start to exact 1-sample (0.5 chip) resolution around best_sfd */
	size_t fine_lo = (best_sfd > 6u) ? (best_sfd - 6u) : search_lo;
	size_t fine_hi = (best_sfd + 6u <= search_hi) ? (best_sfd + 6u) : search_hi;
	best_score = 0.0;
	for (size_t pos = fine_lo; pos <= fine_hi; pos++) {
		double pk0 = 0.0, mn0 = 1.0, pk1 = 0.0, mn1 = 1.0;
		int b0 = dechirp_peak_osr2(dec_r, dec_i, pos, n_dec, n_sym, 1,
					   ref_r, ref_i, re_tmp, im_tmp, &pk0, &mn0);
		int b1 = dechirp_peak_osr2(dec_r, dec_i, pos + sym2, n_dec, n_sym, 1,
					   ref_r, ref_i, re_tmp, im_tmp, &pk1, &mn1);
		if (b0 == 0 && b1 == 0) {
			double sc = pk0 + pk1;
			if (sc > best_score) {
				best_score = sc;
				best_sfd = pos;
			}
		}
	}

	/* Verify preamble upchirps and sync word immediately before SFD */
	double pk_pre = 0.0, mn_pre = 1.0, pk_sw1 = 0.0, mn_sw1 = 1.0, pk_sw2 = 0.0, mn_sw2 = 1.0;
	int b_pre = dechirp_peak_osr2(dec_r, dec_i, best_sfd - 3u * sym2, n_dec, n_sym, 0,
				      ref_r, ref_i, re_tmp, im_tmp, &pk_pre, &mn_pre);
	int b_sw1 = dechirp_peak_osr2(dec_r, dec_i, best_sfd - 2u * sym2, n_dec, n_sym, 0,
				      ref_r, ref_i, re_tmp, im_tmp, &pk_sw1, &mn_sw1);
	int b_sw2 = dechirp_peak_osr2(dec_r, dec_i, best_sfd - 1u * sym2, n_dec, n_sym, 0,
				      ref_r, ref_i, re_tmp, im_tmp, &pk_sw2, &mn_sw2);

	int exp_sw1 = (int)((((sync_word >> 4) & 0x0fu) * 8u) & (uint32_t)(n_sym - 1u));
	int exp_sw2 = (int)(((sync_word & 0x0fu) * 8u) & (uint32_t)(n_sym - 1u));
	int sw1_d = abs(b_sw1 - exp_sw1);
	if (sw1_d > (int)(n_sym / 2u)) sw1_d = (int)n_sym - sw1_d;
	int sw2_d = abs(b_sw2 - exp_sw2);
	if (sw2_d > (int)(n_sym / 2u)) sw2_d = (int)n_sym - sw2_d;
	int pre_d = (b_pre <= (int)(n_sym / 2u)) ? b_pre : ((int)n_sym - b_pre);

	out->sync_ok = (best_score > 0.0 && pre_d <= 1 && sw1_d <= 1 && sw2_d <= 1 &&
			(pk_pre / (mn_pre + 1e-18)) > 8.0);

	/* Demodulate payload symbols starting 2.25 symbols after SFD start */
	size_t pay_start = best_sfd + 2u * sym2 + sfd_quarter;
	uint16_t rx_syms[64];
	memset(rx_syms, 0, sizeof(rx_syms));
	int sym_errs = 0;
	for (size_t s = 0; s < n_syms; s++) {
		int bin = dechirp_peak_osr2(dec_r, dec_i, pay_start + s * sym2, n_dec, n_sym, 0,
					    ref_r, ref_i, re_tmp, im_tmp, NULL, NULL);
		if (bin < 0) bin = 0;
		/* Compensate tiny residual timing offset measured from preamble bin */
		int corr_bin = (bin - b_pre + (int)n_sym) % (int)n_sym;
		rx_syms[s] = (uint16_t)corr_bin;
		if (rx_syms[s] != (expected_syms[s] & (uint16_t)(n_sym - 1u)))
			sym_errs++;
	}
	out->symbol_errors = sym_errs;

	if (expected_ota && uid && sf == SELFTEST_LORA_SF && n_syms == SELFTEST_LORA_N_SYMS) {
		selftest_lora_decode_symbols(rx_syms, out->ota);
		uint8_t check[SELFTEST_LORA_OTA_BYTES];
		memcpy(check, out->ota, sizeof(check));
		uint16_t rx_crc = (uint16_t)((((uint16_t)(check[0] >> 2) & 0x3fu) << 8) | check[7]);
		check[0] &= 0x03u;
		uint16_t init = (uint16_t)((((uint16_t)uid[4] << 8) | uid[5]) ^ 3u) & 0x3fffu;
		uint16_t calc_crc = selftest_elrs_crc14(check, 7u, init);
		out->crc_ok = (rx_crc == calc_crc);

		int berr = 0;
		for (size_t i = 0; i < SELFTEST_LORA_OTA_BYTES; i++)
			berr += popcount8((uint8_t)(out->ota[i] ^ expected_ota[i]));
		out->bit_errors = berr;
		out->total_bits = SELFTEST_LORA_OTA_BYTES * 8;
		out->ber = (double)berr / (double)out->total_bits;
		out->decode_ok = (out->sync_ok && out->crc_ok && sym_errs == 0 && berr == 0);
	} else {
		int berr = 0;
		for (size_t s = 0; s < n_syms; s++) {
			uint16_t diff = (uint16_t)(rx_syms[s] ^ expected_syms[s]);
			for (int b = 0; b < sf; b++) berr += (diff >> b) & 1;
		}
		out->crc_ok = (sym_errs == 0);
		out->bit_errors = berr;
		out->total_bits = (int)(n_syms * (size_t)sf);
		out->ber = (double)berr / (double)out->total_bits;
		out->decode_ok = (out->sync_ok && sym_errs == 0);
	}

	free(dec_r); free(dec_i); free(ref_r); free(ref_i); free(re_tmp); free(im_tmp);
	return 0;
}

/* =========================================================================
 * 6. Band Evaluation, Synthetic Loopback Channel & Report Formatting
 * ========================================================================= */
void selftest_evaluate_band(struct selftest_band_result *res, const struct selftest_limits *lim)
{
	if (!res || !lim) return;
	res->pass = 1;
	res->fail_reason[0] = '\0';

	if (!res->lpbk_guard_verified || !res->epa_off) {
		res->pass = 0;
		snprintf(res->fail_reason, sizeof(res->fail_reason), "LPBK guard or ePA-off check failed");
		return;
	}
	if (!isfinite(res->cw_snr_db) || !isfinite(res->imrr_db) ||
	    !isfinite(res->lo_leakage_db) || !isfinite(res->flatness_db) ||
	    !isfinite(res->esb_ber) || !isfinite(res->lora_ber)) {
		res->pass = 0;
		snprintf(res->fail_reason, sizeof(res->fail_reason), "non-finite RF metric");
		return;
	}
	if (!isfinite(lim->min_cw_snr_db) || !isfinite(lim->min_imrr_db) ||
	    !isfinite(lim->max_lo_leakage_db) || !isfinite(lim->max_flatness_db) ||
	    !isfinite(lim->max_esb_ber) || !isfinite(lim->max_lora_ber)) {
		res->pass = 0;
		snprintf(res->fail_reason, sizeof(res->fail_reason), "non-finite RF limit");
		return;
	}
	if (res->cw_snr_db < lim->min_cw_snr_db) {
		res->pass = 0;
		snprintf(res->fail_reason, sizeof(res->fail_reason),
			 "cw_snr_db %.2f < %.2f", res->cw_snr_db, lim->min_cw_snr_db);
		return;
	}
	if (res->imrr_db < lim->min_imrr_db) {
		res->pass = 0;
		snprintf(res->fail_reason, sizeof(res->fail_reason),
			 "imrr_db %.2f < %.2f", res->imrr_db, lim->min_imrr_db);
		return;
	}
	if (res->lo_leakage_db > lim->max_lo_leakage_db) {
		res->pass = 0;
		snprintf(res->fail_reason, sizeof(res->fail_reason),
			 "lo_leakage_db %.2f > %.2f", res->lo_leakage_db, lim->max_lo_leakage_db);
		return;
	}
	if (res->flatness_db > lim->max_flatness_db) {
		res->pass = 0;
		snprintf(res->fail_reason, sizeof(res->fail_reason),
			 "flatness_db %.2f > %.2f", res->flatness_db, lim->max_flatness_db);
		return;
	}
	if ((lim->require_esb_decode && !res->esb_decode_ok) || res->esb_ber > lim->max_esb_ber) {
		res->pass = 0;
		snprintf(res->fail_reason, sizeof(res->fail_reason),
			 "esb_decode_ok=%d esb_ber=%.6f", res->esb_decode_ok, res->esb_ber);
		return;
	}
	if ((lim->require_lora_decode && !res->lora_decode_ok) || res->lora_ber > lim->max_lora_ber) {
		res->pass = 0;
		snprintf(res->fail_reason, sizeof(res->fail_reason),
			 "lora_decode_ok=%d lora_ber=%.6f", res->lora_decode_ok, res->lora_ber);
		return;
	}
}

static int dump_raw14_file(const char *dump_dir, uint32_t band, const char *tag,
			   const float *iq, size_t n_samples)
{
	if (!dump_dir || !*dump_dir) return 0;
	char path[512];
	int wn = snprintf(path, sizeof(path), "%s/band%u_%s.iq", dump_dir, band, tag);
	if (wn < 0 || (size_t)wn >= sizeof(path)) return -1;

	size_t aligned = (n_samples / 2048u) * 2048u;
	if (aligned == 0u) return -1;
	uint32_t *words = malloc(aligned * sizeof(uint32_t));
	if (!words) return -1;
	selftest_pack_raw14(iq, aligned, words);

	FILE *f = fopen(path, "wb");
	if (!f) {
		free(words);
		return -1;
	}
	size_t nw = fwrite(words, sizeof(uint32_t), aligned, f);
	fclose(f);
	free(words);
	return (nw == aligned) ? 0 : -1;
}

int selftest_run_synthetic_band(uint32_t band, const struct selftest_guard_state *guard,
				const struct selftest_limits *lim,
				enum selftest_impairment impair,
				const char *dump_dir,
				struct selftest_band_result *out,
				char *err, size_t err_len)
{
	if (!out || !lim || band > 2u) {
		set_err(err, err_len, "invalid band or arguments");
		return -1;
	}
	memset(out, 0, sizeof(*out));
	out->band = band;
	out->freq_mhz = band_default_freq_mhz(band);

	/* Mandatory fail-closed 'LPBK' safety check before generating any test signal */
	if (selftest_guard_verify(guard, err, err_len) != 0) {
		out->lpbk_guard_verified = 0;
		out->epa_off = 0;
		out->pass = 0;
		snprintf(out->fail_reason, sizeof(out->fail_reason), "%s",
			 (err && err[0]) ? err : "LPBK guard verification failed");
		return -1;
	}
	out->lpbk_guard_verified = 1;
	out->epa_off = 1;

	const double fs_rx = 40.0e6;
	struct st_rng rng = { .state = 0x517cc1b727220a95ull ^ ((uint64_t)(band + 1u) * 0x9e3779b97f4a7c15ull),
			      .has_spare = 0, .spare = 0.0 };

	/* Nominal per-band on-die loopback model calibrated to docs/tx-sdr.md measurements */
	double iq_gain_eps = (impair == SELFTEST_IMPAIR_IQ) ? 0.35 : (0.004 + 0.001 * (double)band);
	double iq_phase_rad = (impair == SELFTEST_IMPAIR_IQ) ? 0.25 : (0.002 + 0.0005 * (double)band);
	double dc_amp = (impair == SELFTEST_IMPAIR_DC) ? 0.22 : (0.0022 + 0.0008 * (double)band);
	double noise_sigma = (impair == SELFTEST_IMPAIR_NOISE) ? 0.08 : 0.0006;

	/* --- Stage 1: CW Tone (+1.25 MHz @ 40 Msps, N = 8192) --- */
	{
		const size_t n_cw = 8192u;
		const double f_tone = 1.25e6;
		const double amp = 0.55;
		float *iq = calloc(2u * n_cw, sizeof(float));
		if (!iq) { set_err(err, err_len, "OOM in CW stage"); return -1; }
		for (size_t i = 0; i < n_cw; i++) {
			double ph = 2.0 * M_PI * f_tone * (double)i / fs_rx;
			double xi = amp * cos(ph);
			double xq = amp * sin(ph);
			/* Apply realistic I/Q imbalance + DC/LO leakage + AWGN */
			double yi = xi + xq * sin(iq_phase_rad) + dc_amp + noise_sigma * st_rng_gauss(&rng);
			double yq = xq * (1.0 + iq_gain_eps) * cos(iq_phase_rad) - 0.5 * dc_amp +
				    noise_sigma * st_rng_gauss(&rng);
			iq[2 * i] = (float)yi;
			iq[2 * i + 1] = (float)yq;
		}
		struct selftest_cw_metrics cw = { 0 };
		if (selftest_analyze_cw_f32(iq, n_cw, fs_rx, f_tone, &cw) != 0) {
			free(iq);
			set_err(err, err_len, "CW FFT analysis failed");
			return -1;
		}
		out->cw_snr_db = cw.cw_snr_db;
		out->imrr_db = cw.imrr_db;
		out->lo_leakage_db = cw.lo_leakage_db;
		dump_raw14_file(dump_dir, band, "cw", iq, n_cw);
		free(iq);
	}

	/* --- Stage 2: Multi-Tone Passband Flatness (-6..+6 MHz @ 40 Msps, N = 8192) --- */
	{
		const size_t n_mt = 8192u;
		float *iq = calloc(2u * n_mt, sizeof(float));
		if (!iq) { set_err(err, err_len, "OOM in flatness stage"); return -1; }
		double base_amp = 0.12;
		for (size_t i = 0; i < n_mt; i++) {
			double sr = noise_sigma * st_rng_gauss(&rng);
			double si = noise_sigma * st_rng_gauss(&rng);
			for (size_t t = 0; t < SELFTEST_FLATNESS_TONES; t++) {
				double f = FLATNESS_OFFSETS_HZ[t];
				/* Nominal MT7996 passband roll-off ~0.4 dB across ±6 MHz; tilt 7 dB when impaired */
				double tilt_db = (impair == SELFTEST_IMPAIR_FLATNESS)
						 ? (-7.0 * (fabs(f) / 6.0e6))
						 : (-0.35 * (fabs(f) / 6.0e6) * (fabs(f) / 6.0e6));
				double a = base_amp * pow(10.0, tilt_db / 20.0);
				double ph = 2.0 * M_PI * f * (double)i / fs_rx + 0.7 * (double)t;
				sr += a * cos(ph);
				si += a * sin(ph);
			}
			iq[2 * i] = (float)sr;
			iq[2 * i + 1] = (float)si;
		}
		double flat_db = 99.0;
		if (selftest_analyze_multitone_f32(iq, n_mt, fs_rx, FLATNESS_OFFSETS_HZ,
						   SELFTEST_FLATNESS_TONES, NULL, &flat_db) != 0) {
			free(iq);
			set_err(err, err_len, "Flatness FFT analysis failed");
			return -1;
		}
		out->flatness_db = flat_db;
		free(iq);
	}

	/* --- Stage 3: Closed-Loop ESB GFSK Packet (1 Mbps, ch 43 = +1.0 MHz IF @ 40 Msps) --- */
	{
		/* 128 slices @ 40 Msps = 262,144 samples = 6.55 ms:
		 * 2.5 ms quiet noise prefix (primes w1700k-esbd burst detector!) + 2 valid ESB bursts */
		const size_t n_scene = 128u * 2048u;
		const double esb_if = 1.0e6;
		const double esb_br = 1.0e6;
		const double esb_dev = 160.0e3;
		float *scene = calloc(2u * n_scene, sizeof(float));
		float *burst = calloc(2u * 16384u, sizeof(float));
		if (!scene || !burst) {
			free(scene); free(burst);
			set_err(err, err_len, "OOM in ESB stage");
			return -1;
		}
		double esb_noise = 0.0025;
		for (size_t i = 0; i < n_scene; i++) {
			scene[2 * i]     = (float)(esb_noise * st_rng_gauss(&rng));
			scene[2 * i + 1] = (float)(esb_noise * st_rng_gauss(&rng));
		}

		for (uint8_t k = 0; k < 2u; k++) {
			uint8_t bits[SELFTEST_ESB_TOTAL_BITS + 16] = {0};
			uint8_t pid = (uint8_t)(1u + k);
			size_t nb = selftest_esb_build_bits(SELFTEST_ESB_ADDR, SELFTEST_ESB_PAYLOAD,
							    SELFTEST_ESB_PAYLOAD_LEN, pid, 1u,
							    bits, sizeof(bits));
			if (impair == SELFTEST_IMPAIR_ESB_CORRUPT) {
				/* Flip 4 payload bits without updating CRC -> guaranteed BER & CRC fail */
				for (size_t f = 0; f < 4u; f++)
					bits[8u + 40u + 9u + 16u + f * 7u] ^= 1u;
			}
			size_t blen = selftest_esb_modulate_f32(bits, nb, fs_rx, esb_br, esb_dev,
								esb_if, 0.25f, burst, 16384u);
			size_t start = 100000u + (size_t)k * 40000u; /* 2.5 ms and 3.5 ms */
			for (size_t i = 0; i < blen && start + i < n_scene; i++) {
				scene[2 * (start + i)]     += burst[2 * i];
				scene[2 * (start + i) + 1] += burst[2 * i + 1];
			}
		}

		struct selftest_esb_result eres;
		/* Demodulate the first burst window (pid = 1) */
		selftest_esb_demod_f32(scene + 2u * 96000u, 24000u, fs_rx, esb_br, esb_if,
				       SELFTEST_ESB_ADDR, SELFTEST_ESB_PAYLOAD,
				       SELFTEST_ESB_PAYLOAD_LEN, 1u, 1u, &eres);
		out->esb_decode_ok = eres.decode_ok;
		out->esb_crc_ok = eres.crc_ok;
		out->esb_bit_errors = eres.bit_errors;
		out->esb_total_bits = eres.total_bits;
		out->esb_ber = eres.ber;

		dump_raw14_file(dump_dir, band, "esb", scene, n_scene);
		free(scene);
		free(burst);
	}

	/* --- Stage 4: Closed-Loop LoRa SF7 / BW812.5kHz (ELRS L150 SYNC on ch 41 = -600 kHz IF) --- */
	{
		/* 224 slices @ 40 Msps = 458,752 samples = 11.47 ms:
		 * 2.5 ms quiet noise prefix (primes w1700k-elrsd!) + 5.87 ms SF7 burst + 3.1 ms suffix */
		const size_t n_scene = 224u * 2048u;
		const double lora_if = -600.0e3; /* 2441.4 MHz (ELRS v3 sync ch 41) relative to 2442.0 MHz LO */
		uint8_t ota[SELFTEST_LORA_OTA_BYTES];
		uint16_t syms[SELFTEST_LORA_N_SYMS];
		uint16_t tx_syms[SELFTEST_LORA_N_SYMS];

		selftest_lora_build_elrs_sync(SELFTEST_ELRS_UID, ota);
		selftest_lora_encode_symbols(ota, syms);
		memcpy(tx_syms, syms, sizeof(syms));
		if (impair == SELFTEST_IMPAIR_LORA_CORRUPT) {
			/* Corrupt 6 payload symbols -> breaks both symbol match and CRC-14 */
			for (size_t s = 0; s < 6u; s++)
				tx_syms[8u + s] = (uint16_t)((tx_syms[8u + s] + 37u) & 127u);
		}

		float *scene = calloc(2u * n_scene, sizeof(float));
		float *burst = calloc(2u * 260000u, sizeof(float));
		if (!scene || !burst) {
			free(scene); free(burst);
			set_err(err, err_len, "OOM in LoRa stage");
			return -1;
		}
		double lora_noise = 0.0025;
		for (size_t i = 0; i < n_scene; i++) {
			scene[2 * i]     = (float)(lora_noise * st_rng_gauss(&rng));
			scene[2 * i + 1] = (float)(lora_noise * st_rng_gauss(&rng));
		}

		size_t blen = selftest_lora_modulate_f32(tx_syms, SELFTEST_LORA_N_SYMS,
							 SELFTEST_LORA_SF, SELFTEST_LORA_N_PRE,
							 SELFTEST_LORA_SYNC_WORD,
							 fs_rx, SELFTEST_LORA_BW_HZ, lora_if,
							 0.25f, burst, 260000u);
		size_t start = 100000u; /* 2.5 ms quiet prefix */
		for (size_t i = 0; i < blen && start + i < n_scene; i++) {
			scene[2 * (start + i)]     += burst[2 * i];
			scene[2 * (start + i) + 1] += burst[2 * i + 1];
		}

		struct selftest_lora_result lres;
		selftest_lora_demod_f32(scene, n_scene, fs_rx, SELFTEST_LORA_BW_HZ, lora_if,
					SELFTEST_LORA_SF, SELFTEST_LORA_N_PRE,
					SELFTEST_LORA_SYNC_WORD,
					syms, SELFTEST_LORA_N_SYMS, ota, SELFTEST_ELRS_UID, &lres);
		out->lora_decode_ok = lres.decode_ok;
		out->lora_crc_ok = lres.crc_ok;
		out->lora_symbol_errors = lres.symbol_errors;
		out->lora_bit_errors = lres.bit_errors;
		out->lora_total_bits = lres.total_bits;
		out->lora_ber = lres.ber;

		dump_raw14_file(dump_dir, band, "lora", scene, n_scene);
		free(scene);
		free(burst);
	}

	selftest_evaluate_band(out, lim);
	return 0;
}

static void json_escape(const char *src, char *dst, size_t cap)
{
	size_t j = 0;
	if (!dst || cap == 0u) return;
	if (!src) { dst[0] = '\0'; return; }
	for (size_t i = 0; src[i] != '\0' && j + 2u < cap; i++) {
		unsigned char c = (unsigned char)src[i];
		if (c == '"' || c == '\\') {
			if (j + 3u >= cap) break;
			dst[j++] = '\\';
			dst[j++] = (char)c;
		} else if (c >= 0x20u && c < 0x7fu) {
			dst[j++] = (char)c;
		} else {
			dst[j++] = ' ';
		}
	}
	dst[j] = '\0';
}

static double json_safe_num(double v)
{
	return isfinite(v) ? v : 0.0;
}

int selftest_format_json(const struct selftest_report *rep, char *buf, size_t cap)
{
	if (!rep || !buf || cap < 64u) return -1;
	char err_esc[200];
	char mode_esc[32];
	json_escape(rep->err, err_esc, sizeof(err_esc));
	json_escape(rep->tx_mode[0] ? rep->tx_mode : "unknown", mode_esc, sizeof(mode_esc));

	size_t off = 0;
	int n = snprintf(buf + off, cap - off,
			 "{\"ok\":%s,\"pass\":%s,\"synthetic\":%s,\"tx_mode\":\"%s\","
			 "\"lpbk_guard_verified\":%s,\"epa_off\":%s,\"err\":\"%s\","
			 "\"limits\":{\"min_cw_snr_db\":%.2f,\"min_imrr_db\":%.2f,"
			 "\"max_lo_leakage_db\":%.2f,\"max_flatness_db\":%.2f,"
			 "\"max_esb_ber\":%.6f,\"max_lora_ber\":%.6f},\"bands\":[",
			 rep->ok ? "true" : "false",
			 rep->pass ? "true" : "false",
			 rep->synthetic ? "true" : "false",
			 mode_esc,
			 rep->lpbk_guard_verified ? "true" : "false",
			 rep->epa_off ? "true" : "false",
			 err_esc,
			 json_safe_num(rep->limits.min_cw_snr_db),
			 json_safe_num(rep->limits.min_imrr_db),
			 json_safe_num(rep->limits.max_lo_leakage_db),
			 json_safe_num(rep->limits.max_flatness_db),
			 json_safe_num(rep->limits.max_esb_ber),
			 json_safe_num(rep->limits.max_lora_ber));
	if (n < 0 || (size_t)n >= cap - off) return -1;
	off += (size_t)n;

	for (int i = 0; i < rep->n_bands && i < SELFTEST_MAX_BANDS; i++) {
		const struct selftest_band_result *b = &rep->bands[i];
		char reason_esc[160];
		json_escape(b->fail_reason, reason_esc, sizeof(reason_esc));
		n = snprintf(buf + off, cap - off,
			     "%s{\"band\":%u,\"freq_mhz\":%.1f,"
			     "\"cw_snr_db\":%.2f,\"imrr_db\":%.2f,"
			     "\"lo_leakage_db\":%.2f,\"flatness_db\":%.2f,"
			     "\"esb_decode_ok\":%s,\"esb_crc_ok\":%s,"
			     "\"esb_bit_errors\":%d,\"esb_total_bits\":%d,\"esb_ber\":%.6f,"
			     "\"lora_decode_ok\":%s,\"lora_crc_ok\":%s,"
			     "\"lora_symbol_errors\":%d,\"lora_bit_errors\":%d,"
			     "\"lora_total_bits\":%d,\"lora_ber\":%.6f,"
			     "\"lpbk_guard_verified\":%s,\"epa_off\":%s,"
			     "\"pass\":%s,\"fail_reason\":\"%s\"}",
			     i > 0 ? "," : "",
			     b->band, json_safe_num(b->freq_mhz),
			     json_safe_num(b->cw_snr_db), json_safe_num(b->imrr_db),
			     json_safe_num(b->lo_leakage_db), json_safe_num(b->flatness_db),
			     b->esb_decode_ok ? "true" : "false",
			     b->esb_crc_ok ? "true" : "false",
			     b->esb_bit_errors, b->esb_total_bits, json_safe_num(b->esb_ber),
			     b->lora_decode_ok ? "true" : "false",
			     b->lora_crc_ok ? "true" : "false",
			     b->lora_symbol_errors, b->lora_bit_errors,
			     b->lora_total_bits, json_safe_num(b->lora_ber),
			     b->lpbk_guard_verified ? "true" : "false",
			     b->epa_off ? "true" : "false",
			     b->pass ? "true" : "false",
			     reason_esc);
		if (n < 0 || (size_t)n >= cap - off) return -1;
		off += (size_t)n;
	}

	n = snprintf(buf + off, cap - off, "]}\n");
	if (n < 0 || (size_t)n >= cap - off) return -1;
	off += (size_t)n;
	return (int)off;
}

void selftest_print_summary(const struct selftest_report *rep)
{
	if (!rep) return;
	printf("W1700K On-Die Loopback RF Self-Test (%s, mode=%s, LPBK=%s, ePA=%s): %s\n",
	       rep->synthetic ? "synthetic" : "hardware",
	       rep->tx_mode[0] ? rep->tx_mode : "unknown",
	       rep->lpbk_guard_verified ? "VERIFIED" : "UNVERIFIED",
	       rep->epa_off ? "OFF (0 mW)" : "UNSAFE",
	       rep->pass ? "PASS" : "FAIL");
	if (rep->err[0])
		printf("  ERROR: %s\n", rep->err);
	for (int i = 0; i < rep->n_bands && i < SELFTEST_MAX_BANDS; i++) {
		const struct selftest_band_result *b = &rep->bands[i];
		printf("  Band %u (%.1f MHz): SNR=%.2f dB | IMRR=%.2f dB | LO=%.2f dBc | Flat=%.2f dB | "
		       "ESB=%s(ber=%.4f) | LoRa=%s(ber=%.4f) -> %s",
		       b->band, b->freq_mhz,
		       b->cw_snr_db, b->imrr_db, b->lo_leakage_db, b->flatness_db,
		       b->esb_decode_ok ? "OK" : "FAIL", b->esb_ber,
		       b->lora_decode_ok ? "OK" : "FAIL", b->lora_ber,
		       b->pass ? "PASS" : "FAIL");
		if (b->fail_reason[0])
			printf(" (%s)", b->fail_reason);
		printf("\n");
	}
}
