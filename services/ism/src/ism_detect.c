// SPDX-License-Identifier: MIT
/*
 * Wideband 256-pt FFT Burst Energy Detector, Sliding-Overlap Ring & Worker Dispatcher.
 */
#include "ism_detect.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define ISM_OPEN_RATIO      6.3f   /* +8.0 dB above bin noise floor to open burst */
#define ISM_KEEP_RATIO      2.5f   /* +4.0 dB to keep burst open */
#define ISM_QUIET_CLOSE     5      /* consecutive quiet looks before closing burst */
#define ISM_PRIME_LOOKS     16
#define ISM_WIDE_WIN        10u    /* 10 consecutive BLE channels = 20 MHz Wi-Fi OFDM span */
#define ISM_WIDE_MIN_CNT    8u     /* >= 8/10 active channels in 20 MHz -> wideband Wi-Fi */
#define ISM_WIDE_SPIKE_MUL  10.0f  /* allow narrowband burst >= +10 dB above Wi-Fi median */
#define ISM_DDC_CHUNK_IN    32768u /* max wideband samples per incremental DDC flush */
#define ISM_DDC_CHUNK_OUT   (ISM_DDC_CHUNK_IN / 4u + 16u)

/* ---- Radix-2 DIT FFT ------------------------------------------------------------------------ */

static void fft_init(struct ism_detector *det)
{
	uint32_t n = det->n_fft;
	uint32_t log2n = 0;

	while ((1u << log2n) < n)
		log2n++;
	det->log2_n = log2n;

	for (uint32_t i = 0; i < n; i++) {
		uint32_t r = 0;

		for (uint32_t b = 0; b < log2n; b++)
			r = (r << 1) | ((i >> b) & 1u);
		det->bitrev[i] = (uint16_t)r;

		/* 4-term Blackman-Harris window (-92 dB sidelobes) */
		double x = 2.0 * M_PI * (double)i / (double)(n - 1u);

		det->win[i] = (float)(0.35875 - 0.48829 * cos(x) +
				      0.14128 * cos(2.0 * x) - 0.01168 * cos(3.0 * x));
	}
	for (uint32_t k = 0; k < n / 2u; k++) {
		double ang = -2.0 * M_PI * (double)k / (double)n;

		det->tw_re[k] = (float)cos(ang);
		det->tw_im[k] = (float)sin(ang);
	}
}

static void fft_exec(const struct ism_detector *det, float *re, float *im)
{
	uint32_t n = det->n_fft;

	for (uint32_t i = 0; i < n; i++) {
		uint32_t j = det->bitrev[i];

		if (i < j) {
			float tr = re[i], ti = im[i];

			re[i] = re[j];
			im[i] = im[j];
			re[j] = tr;
			im[j] = ti;
		}
	}

	for (uint32_t len = 2u; len <= n; len <<= 1) {
		uint32_t half = len >> 1;
		uint32_t step = n / len;

		for (uint32_t i = 0; i < n; i += len) {
			for (uint32_t j = 0; j < half; j++) {
				float wr = det->tw_re[j * step];
				float wi = det->tw_im[j * step];
				uint32_t u = i + j;
				uint32_t v = u + half;
				float vr = re[v] * wr - im[v] * wi;
				float vi = re[v] * wi + im[v] * wr;

				re[v] = re[u] - vr;
				im[v] = im[u] - vi;
				re[u] += vr;
				im[u] += vi;
			}
		}
	}
}

static int freq_to_fft_bin(uint32_t freq_mhz, uint32_t lo_mhz, uint32_t fs_hz, uint32_t n_fft)
{
	double df = ((double)freq_mhz - (double)lo_mhz) * 1e6;
	double half_bw = (double)fs_hz * 0.46;

	if (fabs(df) > half_bw)
		return -1;
	long bin = lround(df * (double)n_fft / (double)fs_hz);

	if (bin < 0)
		bin += (long)n_fft;
	if (bin < 0 || bin >= (long)n_fft)
		return -1;
	return (int)bin;
}

static float power_to_dbm(float pwr, uint32_t n_fft)
{
	/* Approximate dBm calibration for 14-bit MT7996 scale (full-scale ~ -10 dBm) */
	if (!isfinite(pwr) || pwr <= 0.0f || n_fft == 0u)
		return -110.0f;
	double norm = (double)pwr / ((double)n_fft * (double)n_fft * 8192.0 * 8192.0);

	if (!isfinite(norm) || norm < 1e-12)
		return -110.0f;
	float db = (float)(10.0 * log10(norm) - 10.0);

	if (!isfinite(db) || db < -115.0f)
		db = -115.0f;
	if (db > 0.0f)
		db = 0.0f;
	return db;
}

/* ---- Burst Job Execution & Worker Pool ------------------------------------------------------ */

static size_t detector_stride(const struct ism_detector *det)
{
	/* ~38.4 us @ 160 Msps (26k FFTs/s, matches esb_detect.c); ~25.6 us @ 80/40 Msps */
	if (det->fs_hz >= 120000000u)
		return 6144u;
	if (det->fs_hz >= 60000000u)
		return 2048u;
	return 1024u;
}

static void execute_job(struct ism_detector *det, struct ism_burst_job *job)
{
	if (!job || !job->bb_re || !job->bb_im || job->n_bb == 0)
		return;

	if (det->engine_mu)
		pthread_mutex_lock(det->engine_mu);

	if (job->proto == ISM_PROTO_BLE && det->ble) {
		if (job->channel < ISM_BLE_NCH) {
			det->ble->ch_stats[job->channel].bursts++;
			det->ble->ch_stats[job->channel].noise_dbm = job->noise_dbm;
		}
		ism_ble_demod_bb(det->ble, job->bb_re, job->bb_im, job->n_bb,
				 ISM_BB_RATE_HZ, job->channel,
				 job->rssi_dbm, job->noise_dbm,
				 job->now_ms, job->ts_ns);
	} else if (job->proto == ISM_PROTO_ZIGBEE && det->zb) {
		if (job->channel >= ISM_ZB_CH_MIN && job->channel <= ISM_ZB_CH_MAX) {
			size_t zi = (size_t)(job->channel - ISM_ZB_CH_MIN);

			det->zb->ch_stats[zi].bursts++;
			det->zb->ch_stats[zi].noise_dbm = job->noise_dbm;
		}
		ism_zb_demod_bb(det->zb, job->bb_re, job->bb_im, job->n_bb,
				ISM_BB_RATE_HZ, job->channel,
				job->rssi_dbm, job->noise_dbm,
				job->now_ms, job->ts_ns);
	}

	if (det->engine_mu)
		pthread_mutex_unlock(det->engine_mu);

	free(job->bb_re);
	free(job->bb_im);
	job->bb_re = NULL;
	job->bb_im = NULL;
}

static void *worker_main(void *arg)
{
	struct ism_detector *det = (struct ism_detector *)arg;

	for (;;) {
		struct ism_burst_job job;

		pthread_mutex_lock(&det->q_mu);
		while (det->q_count == 0 && !det->stop_workers)
			pthread_cond_wait(&det->q_not_empty, &det->q_mu);
		if (det->q_count == 0 && det->stop_workers) {
			pthread_mutex_unlock(&det->q_mu);
			break;
		}
		job = det->queue[det->q_head];
		det->q_head = (det->q_head + 1u) % ISM_JOB_QUEUE_LEN;
		det->q_count--;
		pthread_mutex_unlock(&det->q_mu);

		execute_job(det, &job);
	}
	return NULL;
}

static void submit_job(struct ism_detector *det, struct ism_burst_job *job)
{
	if (!det->threaded || !det->workers_started) {
		execute_job(det, job);
		return;
	}
	pthread_mutex_lock(&det->q_mu);
	if (det->q_count >= ISM_JOB_QUEUE_LEN) {
		pthread_mutex_unlock(&det->q_mu);
		atomic_fetch_add(&det->bursts_dropped, 1u);
		free(job->bb_re);
		free(job->bb_im);
		job->bb_re = NULL;
		job->bb_im = NULL;
		return;
	}
	det->queue[det->q_tail] = *job;
	det->q_tail = (det->q_tail + 1u) % ISM_JOB_QUEUE_LEN;
	det->q_count++;
	pthread_cond_signal(&det->q_not_empty);
	pthread_mutex_unlock(&det->q_mu);
}

/* ---- Incremental Ring Extraction & DDC into Open Burst Buffer ------------------------------- */

static void copy_ring_segment(const int16_t *ring, uint64_t abs_start,
			      size_t count, int16_t *dst)
{
	size_t off = (size_t)(abs_start & ISM_WB_RING_MASK);
	size_t first = ISM_WB_RING_SAMPLES - off;

	if (first > count)
		first = count;
	memcpy(dst, ring + off * 2u, first * 2u * sizeof(int16_t));
	if (count > first)
		memcpy(dst + first * 2u, ring, (count - first) * 2u * sizeof(int16_t));
}

static int ensure_bb_space(struct ism_ch_open *op, size_t need_more)
{
	if (op->bb_len + need_more <= op->bb_cap)
		return 0;
	size_t ncap = op->bb_cap ? op->bb_cap : ISM_BURST_BB_INIT;

	while (ncap < op->bb_len + need_more && ncap < ISM_BURST_BB_MAX)
		ncap *= 2u;
	if (ncap > ISM_BURST_BB_MAX)
		ncap = ISM_BURST_BB_MAX;
	if (ncap <= op->bb_cap)
		return 0;
	float *nre = realloc(op->bb_re, ncap * sizeof(float));

	if (!nre)
		return -1;
	op->bb_re = nre;
	float *nim = realloc(op->bb_im, ncap * sizeof(float));

	if (!nim)
		return -1;
	op->bb_im = nim;
	op->bb_cap = ncap;
	return 0;
}

static void flush_open_segment(struct ism_detector *det, struct ism_ch_open *op,
			       uint64_t upto_abs)
{
	if (!op->open || !op->bb_re || !op->bb_im)
		return;
	if (upto_abs <= op->flushed_abs)
		return;
	/* Never read older than what is still live in the wideband ring */
	uint64_t oldest_abs = (det->total_samples > ISM_WB_RING_SAMPLES)
				      ? (det->total_samples - ISM_WB_RING_SAMPLES)
				      : 0u;
	if (op->flushed_abs < oldest_abs)
		op->flushed_abs = oldest_abs;

	while (op->flushed_abs < upto_abs && op->bb_len < ISM_BURST_BB_MAX) {
		uint64_t rem = upto_abs - op->flushed_abs;
		size_t chunk = (rem > ISM_DDC_CHUNK_IN) ? ISM_DDC_CHUNK_IN : (size_t)rem;
		size_t est_out = chunk / (op->ddc0.decim ? op->ddc0.decim : 1u) + 8u;

		if (ensure_bb_space(op, est_out) != 0)
			break;
		size_t space = op->bb_cap - op->bb_len;

		if (space == 0)
			break;

		copy_ring_segment(det->ring0, op->flushed_abs, chunk, det->ddc_tmp0);
		size_t got = ism_ddc_process_i16(&op->ddc0, det->ddc_tmp0, chunk,
						 op->bb_re + op->bb_len,
						 op->bb_im + op->bb_len,
						 space);
		if (det->dual_rx && det->ring1 && det->ddc_tmp1 && det->mrc_re1 && det->mrc_im1 && got > 0) {
			copy_ring_segment(det->ring1, op->flushed_abs, chunk, det->ddc_tmp1);
			size_t got1 = ism_ddc_process_i16(&op->ddc1, det->ddc_tmp1, chunk,
							  det->mrc_re1, det->mrc_im1,
							  got < ISM_DDC_CHUNK_OUT ? got : ISM_DDC_CHUNK_OUT);
			size_t mrc_n = got < got1 ? got : got1;

			if (mrc_n >= 16u)
				ism_ddc_mrc_combine(op->bb_re + op->bb_len, op->bb_im + op->bb_len,
						    det->mrc_re1, det->mrc_im1, mrc_n);
		}
		op->bb_len += got;
		op->flushed_abs += chunk;
		if (got == 0 && chunk >= op->ddc0.decim)
			break;
	}
}

static void close_and_dispatch(struct ism_detector *det, struct ism_ch_open *op,
			       enum ism_burst_proto proto, uint8_t ch,
			       uint64_t end_abs, uint64_t now_ms, uint64_t ts_ns)
{
	if (!op->open)
		return;
	flush_open_segment(det, op, end_abs);
	if (proto == ISM_PROTO_BLE && det->open_ble_cnt > 0)
		det->open_ble_cnt--;
	else if (proto == ISM_PROTO_ZIGBEE && det->open_zb_cnt > 0)
		det->open_zb_cnt--;
	if (op->bb_re && op->bb_im && op->bb_len >= 128u) {
		/* Shrink baseband arrays to exact captured length before queuing to bound RAM */
		float *shr_re = realloc(op->bb_re, op->bb_len * sizeof(float));
		float *shr_im = realloc(op->bb_im, op->bb_len * sizeof(float));

		if (shr_re)
			op->bb_re = shr_re;
		if (shr_im)
			op->bb_im = shr_im;
		struct ism_burst_job job;

		memset(&job, 0, sizeof(job));
		job.proto = proto;
		job.channel = ch;
		job.rssi_dbm = power_to_dbm(op->peak_pwr, det->n_fft);
		job.noise_dbm = power_to_dbm(op->noise_pwr, det->n_fft);
		job.now_ms = now_ms;
		job.ts_ns = ts_ns;
		job.n_bb = op->bb_len;
		job.bb_re = op->bb_re;
		job.bb_im = op->bb_im;
		op->bb_re = NULL;
		op->bb_im = NULL;
		op->bb_len = 0;
		op->bb_cap = 0;
		op->open = 0;
		atomic_fetch_add(&det->bursts_detected, 1u);
		submit_job(det, &job);
	} else {
		free(op->bb_re);
		free(op->bb_im);
		op->bb_re = NULL;
		op->bb_im = NULL;
		op->bb_len = 0;
		op->bb_cap = 0;
		op->open = 0;
	}
}

static void update_channel_burst(struct ism_detector *det, struct ism_ch_open *op,
				 enum ism_burst_proto proto, uint8_t ch,
				 uint32_t freq_mhz, int center_bin,
				 uint64_t cur_abs, uint64_t now_ms, uint64_t ts_ns)
{
	if (center_bin < 0)
		return;
	uint32_t n = det->n_fft;
	uint32_t b0 = ((uint32_t)center_bin + n - 1u) & (n - 1u);
	uint32_t b1 = (uint32_t)center_bin;
	uint32_t b2 = ((uint32_t)center_bin + 1u) & (n - 1u);

	float pwr = det->fft_pwr[b0] + det->fft_pwr[b1] + det->fft_pwr[b2];
	float flr = det->bin_floor[b0] + det->bin_floor[b1] + det->bin_floor[b2];

	if (flr < 1e-3f)
		flr = 1e-3f;

	if (!op->open) {
		int center_ok = (proto == ISM_PROTO_ZIGBEE) || (det->fft_pwr[b1] >= 0.20f * pwr);

		if (pwr > flr * ISM_OPEN_RATIO && center_ok) {
			if ((proto == ISM_PROTO_BLE && det->open_ble_cnt >= ISM_MAX_OPEN_BLE) ||
			    (proto == ISM_PROTO_ZIGBEE && det->open_zb_cnt >= ISM_MAX_OPEN_ZB)) {
				atomic_fetch_add(&det->bursts_dropped, 1u);
				return;
			}
			op->bb_re = malloc(ISM_BURST_BB_INIT * sizeof(float));
			op->bb_im = malloc(ISM_BURST_BB_INIT * sizeof(float));
			if (!op->bb_re || !op->bb_im) {
				free(op->bb_re);
				free(op->bb_im);
				op->bb_re = NULL;
				op->bb_im = NULL;
				return;
			}
			op->open = 1;
			op->bb_cap = ISM_BURST_BB_INIT;
			if (proto == ISM_PROTO_BLE)
				det->open_ble_cnt++;
			else
				det->open_zb_cnt++;
			op->quiet_cnt = 0;
			op->bb_len = 0;
			op->peak_pwr = pwr;
			op->noise_pwr = flr;
			/* Pre-trigger lookback strictly exceeds FFT stride (51.2 us @ 160M, 51.2 us @ 80M,
			 * 76.8 us @ 40M) so full BLE preamble + Access Address are never clipped. */
			uint64_t guard = (uint64_t)detector_stride(det) + 2048u;

			op->start_abs = (cur_abs > guard) ? (cur_abs - guard) : 0u;
			op->flushed_abs = op->start_abs;
			double off_hz = ((double)freq_mhz - (double)det->lo_mhz) * 1e6;

			ism_ddc_init(&op->ddc0, det->fs_hz, off_hz);
			ism_ddc_init(&op->ddc1, det->fs_hz, off_hz);
		}
	} else {
		if (pwr > op->peak_pwr)
			op->peak_pwr = pwr;
		if (pwr > flr * ISM_KEEP_RATIO) {
			op->quiet_cnt = 0;
		} else {
			op->quiet_cnt++;
		}
		/* Incrementally drain ring before ring wraps around (~1.0 ms @ 160 Msps) */
		if (cur_abs >= op->flushed_abs + (ISM_WB_RING_SAMPLES / 2u))
			flush_open_segment(det, op, cur_abs);

		/* Close on quiet tail OR when baseband buffer is full */
		if (op->quiet_cnt >= ISM_QUIET_CLOSE || op->bb_len >= ISM_BURST_BB_MAX - 512u) {
			close_and_dispatch(det, op, proto, ch, cur_abs, now_ms, ts_ns);
		}
	}
}

/* ---- Public Detector API -------------------------------------------------------------------- */

int ism_detector_init(struct ism_detector *det,
		      uint32_t fs_hz, uint32_t lo_mhz, int dual_rx, int threaded,
		      pthread_mutex_t *engine_mu,
		      struct ism_ble_engine *ble, struct ism_zb_engine *zb)
{
	if (!det)
		return -1;
	memset(det, 0, sizeof(*det));
	det->fs_hz = fs_hz ? fs_hz : ISM_DEFAULT_RATE_HZ;
	det->lo_mhz = lo_mhz ? lo_mhz : ISM_DEFAULT_LO_MHZ;
	det->dual_rx = dual_rx ? 1 : 0;
	det->threaded = threaded ? 1 : 0;
	det->engine_mu = engine_mu;
	det->ble = ble;
	det->zb = zb;
	atomic_store(&det->filter_mask, ISM_FILTER_ALL);

	if (det->fs_hz >= 120000000u)
		det->n_fft = 256u;
	else if (det->fs_hz >= 60000000u)
		det->n_fft = 128u;
	else
		det->n_fft = 64u;

	fft_init(det);
	for (uint32_t i = 0; i < det->n_fft; i++)
		det->bin_floor[i] = 1.0f;

	for (uint8_t ch = 0; ch < ISM_BLE_NCH; ch++)
		det->ble_bin[ch] = freq_to_fft_bin(ism_ble_ch_to_freq_mhz(ch),
						   det->lo_mhz, det->fs_hz, det->n_fft);
	for (uint8_t i = 0; i < ISM_ZB_NCH; i++)
		det->zb_bin[i] = freq_to_fft_bin(ism_zb_ch_to_freq_mhz((uint8_t)(ISM_ZB_CH_MIN + i)),
						 det->lo_mhz, det->fs_hz, det->n_fft);

	det->ring0 = calloc(ISM_WB_RING_SAMPLES * 2u, sizeof(int16_t));
	det->ddc_tmp0 = malloc(ISM_DDC_CHUNK_IN * 2u * sizeof(int16_t));
	if (!det->ring0 || !det->ddc_tmp0)
		goto fail;

	if (det->dual_rx) {
		det->ring1 = calloc(ISM_WB_RING_SAMPLES * 2u, sizeof(int16_t));
		det->ddc_tmp1 = malloc(ISM_DDC_CHUNK_IN * 2u * sizeof(int16_t));
		det->mrc_re1 = malloc(ISM_DDC_CHUNK_OUT * sizeof(float));
		det->mrc_im1 = malloc(ISM_DDC_CHUNK_OUT * sizeof(float));
		if (!det->ring1 || !det->ddc_tmp1 || !det->mrc_re1 || !det->mrc_im1)
			goto fail;
	}

	if (pthread_mutex_init(&det->q_mu, NULL) != 0)
		goto fail;
	if (pthread_cond_init(&det->q_not_empty, NULL) != 0) {
		pthread_mutex_destroy(&det->q_mu);
		goto fail;
	}

	if (det->threaded) {
		for (size_t i = 0; i < ISM_NUM_WORKERS; i++) {
			if (pthread_create(&det->workers[i], NULL, worker_main, det) != 0) {
				pthread_mutex_lock(&det->q_mu);
				det->stop_workers = 1;
				pthread_cond_broadcast(&det->q_not_empty);
				pthread_mutex_unlock(&det->q_mu);
				for (size_t j = 0; j < i; j++)
					pthread_join(det->workers[j], NULL);
				pthread_cond_destroy(&det->q_not_empty);
				pthread_mutex_destroy(&det->q_mu);
				goto fail;
			}
		}
		det->workers_started = 1;
	}
	return 0;

fail:
	free(det->ring0);
	free(det->ring1);
	free(det->ddc_tmp0);
	free(det->ddc_tmp1);
	free(det->mrc_re1);
	free(det->mrc_im1);
	memset(det, 0, sizeof(*det));
	return -1;
}

void ism_detector_destroy(struct ism_detector *det)
{
	if (!det)
		return;
	if (det->workers_started) {
		pthread_mutex_lock(&det->q_mu);
		det->stop_workers = 1;
		pthread_cond_broadcast(&det->q_not_empty);
		pthread_mutex_unlock(&det->q_mu);
		for (size_t i = 0; i < ISM_NUM_WORKERS; i++)
			pthread_join(det->workers[i], NULL);
		det->workers_started = 0;
	}
	/* Free any queued jobs */
	while (det->q_count > 0) {
		struct ism_burst_job *j = &det->queue[det->q_head];

		free(j->bb_re);
		free(j->bb_im);
		det->q_head = (det->q_head + 1u) % ISM_JOB_QUEUE_LEN;
		det->q_count--;
	}
	for (size_t i = 0; i < ISM_BLE_NCH; i++) {
		free(det->ble_open[i].bb_re);
		free(det->ble_open[i].bb_im);
	}
	for (size_t i = 0; i < ISM_ZB_NCH; i++) {
		free(det->zb_open[i].bb_re);
		free(det->zb_open[i].bb_im);
	}
	pthread_cond_destroy(&det->q_not_empty);
	pthread_mutex_destroy(&det->q_mu);
	free(det->ring0);
	free(det->ring1);
	free(det->ddc_tmp0);
	free(det->ddc_tmp1);
	free(det->mrc_re1);
	free(det->mrc_im1);
	memset(det, 0, sizeof(*det));
}

static void run_fft_look(struct ism_detector *det, uint64_t look_end_abs,
			 uint64_t now_ms, uint64_t ts_ns)
{
	uint32_t n = det->n_fft;

	if (look_end_abs < n)
		return;
	uint64_t start = look_end_abs - n;

	for (uint32_t i = 0; i < n; i++) {
		size_t ridx = (size_t)((start + i) & ISM_WB_RING_MASK);
		float w = det->win[i];

		det->fft_re[i] = (float)det->ring0[ridx * 2u] * w;
		det->fft_im[i] = (float)det->ring0[ridx * 2u + 1u] * w;
	}
	fft_exec(det, det->fft_re, det->fft_im);

	/* Compute power & update robust lower-quartile noise floor */
	for (uint32_t b = 0; b < n; b++) {
		float p = det->fft_re[b] * det->fft_re[b] + det->fft_im[b] * det->fft_im[b];

		det->fft_pwr[b] = p;
		if (det->prime_looks < ISM_PRIME_LOOKS) {
			if (det->prime_looks == 0)
				det->bin_floor[b] = p + 1.0f;
			else
				det->bin_floor[b] = 0.75f * det->bin_floor[b] + 0.25f * (p + 1.0f);
		} else {
			/* Asymmetric lower-quartile step: pulls down 3x faster than up */
			if (p < det->bin_floor[b])
				det->bin_floor[b] *= 0.94f;
			else
				det->bin_floor[b] *= 1.02f;
			if (det->bin_floor[b] < 1.0f)
				det->bin_floor[b] = 1.0f;
		}
	}
	if (det->prime_looks < ISM_PRIME_LOOKS) {
		det->prime_looks++;
		return;
	}

	/* Detect flat 20 MHz Wi-Fi OFDM spans across the 40 RF-ordered 2 MHz BLE slots
	 * (2402..2480 MHz) so wideband Wi-Fi does not open bogus narrowband DDC bursts. */
	float rf_snr[ISM_BLE_NCH];
	uint8_t rf_wide[ISM_BLE_NCH];
	float rf_wide_lvl[ISM_BLE_NCH];

	memset(rf_snr, 0, sizeof(rf_snr));
	memset(rf_wide, 0, sizeof(rf_wide));
	memset(rf_wide_lvl, 0, sizeof(rf_wide_lvl));
	for (uint8_t ch = 0; ch < ISM_BLE_NCH; ch++) {
		if (det->ble_bin[ch] < 0)
			continue;
		uint32_t b1 = (uint32_t)det->ble_bin[ch];
		uint32_t b0 = (b1 + n - 1u) & (n - 1u);
		uint32_t b2 = (b1 + 1u) & (n - 1u);
		float pwr = det->fft_pwr[b0] + det->fft_pwr[b1] + det->fft_pwr[b2];
		float flr = det->bin_floor[b0] + det->bin_floor[b1] + det->bin_floor[b2];

		if (flr < 1e-3f)
			flr = 1e-3f;
		uint8_t rfi = ism_ble_ch_to_rf_index(ch);

		if (rfi < ISM_BLE_NCH)
			rf_snr[rfi] = pwr / flr;
	}
	for (size_t s = 0; s + ISM_WIDE_WIN <= ISM_BLE_NCH; s++) {
		float vals[ISM_WIDE_WIN];
		size_t act = 0;

		for (size_t k = 0; k < ISM_WIDE_WIN; k++) {
			if (rf_snr[s + k] > ISM_OPEN_RATIO)
				vals[act++] = rf_snr[s + k];
		}
		if (act >= ISM_WIDE_MIN_CNT) {
			/* Insertion-sort to get exact median (unlike mean, a strong narrowband BLE/Zigbee
			 * spike inside the 20 MHz span cannot pull the median up and suppress itself!). */
			for (size_t a = 1u; a < act; a++) {
				float key = vals[a];
				size_t b = a;

				while (b > 0u && vals[b - 1u] > key) {
					vals[b] = vals[b - 1u];
					b--;
				}
				vals[b] = key;
			}
			float med = vals[act / 2u];

			for (size_t k = 0; k < ISM_WIDE_WIN; k++) {
				rf_wide[s + k] = 1u;
				if (med > rf_wide_lvl[s + k])
					rf_wide_lvl[s + k] = med;
			}
		}
	}

	uint32_t fmask = atomic_load(&det->filter_mask);

	if (fmask & ISM_FILTER_BLE) {
		/* First update already-open BLE channels; then open highest-SNR new candidates first
		 * so strong real bursts are never starved by weaker adjacent spillover. */
		uint8_t cand_ch[ISM_BLE_NCH];
		float cand_snr[ISM_BLE_NCH];
		size_t n_cand = 0;

		for (uint8_t ch = 0; ch < ISM_BLE_NCH; ch++) {
			if (det->ble_open[ch].open) {
				update_channel_burst(det, &det->ble_open[ch], ISM_PROTO_BLE, ch,
						     ism_ble_ch_to_freq_mhz(ch), det->ble_bin[ch],
						     look_end_abs, now_ms, ts_ns);
			} else if (det->ble_bin[ch] >= 0) {
				uint8_t rfi = ism_ble_ch_to_rf_index(ch);
				float snr = (rfi < ISM_BLE_NCH) ? rf_snr[rfi] : 0.0f;

				if (snr > ISM_OPEN_RATIO) {
					/* Skip flat 20 MHz Wi-Fi unless narrowband spike >= +10 dB above Wi-Fi */
					if (rfi < ISM_BLE_NCH && rf_wide[rfi] &&
					    snr < rf_wide_lvl[rfi] * ISM_WIDE_SPIKE_MUL)
						continue;
					cand_ch[n_cand] = ch;
					cand_snr[n_cand] = snr;
					n_cand++;
				}
			}
		}
		for (size_t i = 0; i < n_cand && det->open_ble_cnt < ISM_MAX_OPEN_BLE; i++) {
			size_t best = i;

			for (size_t j = i + 1u; j < n_cand; j++)
				if (cand_snr[j] > cand_snr[best])
					best = j;
			uint8_t ch = cand_ch[best];
			float sn = cand_snr[best];

			cand_ch[best] = cand_ch[i];
			cand_snr[best] = cand_snr[i];
			cand_ch[i] = ch;
			cand_snr[i] = sn;
			update_channel_burst(det, &det->ble_open[ch], ISM_PROTO_BLE, ch,
					     ism_ble_ch_to_freq_mhz(ch), det->ble_bin[ch],
					     look_end_abs, now_ms, ts_ns);
		}
	}
	if (fmask & ISM_FILTER_ZIGBEE) {
		uint8_t cand_i[ISM_ZB_NCH];
		float cand_snr[ISM_ZB_NCH];
		size_t n_cand = 0;

		for (uint8_t i = 0; i < ISM_ZB_NCH; i++) {
			uint8_t zch = (uint8_t)(ISM_ZB_CH_MIN + i);

			if (det->zb_open[i].open) {
				update_channel_burst(det, &det->zb_open[i], ISM_PROTO_ZIGBEE, zch,
						     ism_zb_ch_to_freq_mhz(zch), det->zb_bin[i],
						     look_end_abs, now_ms, ts_ns);
			} else if (det->zb_bin[i] >= 0) {
				uint32_t b1 = (uint32_t)det->zb_bin[i];
				uint32_t b0 = (b1 + n - 1u) & (n - 1u);
				uint32_t b2 = (b1 + 1u) & (n - 1u);
				float pwr = det->fft_pwr[b0] + det->fft_pwr[b1] + det->fft_pwr[b2];
				float flr = det->bin_floor[b0] + det->bin_floor[b1] + det->bin_floor[b2];

				if (flr < 1e-3f)
					flr = 1e-3f;
				float snr = pwr / flr;

				if (snr > ISM_OPEN_RATIO) {
					uint32_t f_mhz = ism_zb_ch_to_freq_mhz(zch);
					size_t rfi = (f_mhz >= 2402u) ? (size_t)((f_mhz - 2402u) / 2u) : 0u;

					if (rfi < ISM_BLE_NCH && rf_wide[rfi] &&
					    snr < rf_wide_lvl[rfi] * ISM_WIDE_SPIKE_MUL)
						continue;
					cand_i[n_cand] = i;
					cand_snr[n_cand] = snr;
					n_cand++;
				}
			}
		}
		for (size_t k = 0; k < n_cand && det->open_zb_cnt < ISM_MAX_OPEN_ZB; k++) {
			size_t best = k;

			for (size_t j = k + 1u; j < n_cand; j++)
				if (cand_snr[j] > cand_snr[best])
					best = j;
			uint8_t idx = cand_i[best];
			float sn = cand_snr[best];

			cand_i[best] = cand_i[k];
			cand_snr[best] = cand_snr[k];
			cand_i[k] = idx;
			cand_snr[k] = sn;
			uint8_t zch = (uint8_t)(ISM_ZB_CH_MIN + idx);

			update_channel_burst(det, &det->zb_open[idx], ISM_PROTO_ZIGBEE, zch,
					     ism_zb_ch_to_freq_mhz(zch), det->zb_bin[idx],
					     look_end_abs, now_ms, ts_ns);
		}
	}
}

void ism_detector_feed_i16(struct ism_detector *det,
			   const int16_t *iq0, const int16_t *iq1,
			   size_t n_samples, uint64_t now_ms, uint64_t ts_ns)
{
	if (!det || !det->ring0 || !iq0 || n_samples == 0)
		return;

	size_t stride = detector_stride(det);
	size_t pos = 0;

	while (pos < n_samples) {
		size_t step = n_samples - pos;

		if (step > stride)
			step = stride;
		/* Write into circular wideband ring */
		size_t off = (size_t)(det->total_samples & ISM_WB_RING_MASK);
		size_t first = ISM_WB_RING_SAMPLES - off;

		if (first > step)
			first = step;
		memcpy(det->ring0 + off * 2u, iq0 + pos * 2u, first * 2u * sizeof(int16_t));
		if (step > first)
			memcpy(det->ring0, iq0 + (pos + first) * 2u, (step - first) * 2u * sizeof(int16_t));

		if (det->dual_rx && det->ring1 && iq1) {
			memcpy(det->ring1 + off * 2u, iq1 + pos * 2u, first * 2u * sizeof(int16_t));
			if (step > first)
				memcpy(det->ring1, iq1 + (pos + first) * 2u, (step - first) * 2u * sizeof(int16_t));
		}

		det->total_samples += step;
		pos += step;

		/* Run 1 FFT look per stride (~38.4 us @ 160M, ~25.6 us @ 80M/40M) */
		if ((det->total_samples % stride) < step && det->total_samples >= det->n_fft)
			run_fft_look(det, det->total_samples, now_ms, ts_ns);
	}
	atomic_fetch_add(&det->slices_processed, 1u);
}

void ism_detector_reset_open(struct ism_detector *det)
{
	if (!det)
		return;
	for (uint8_t ch = 0; ch < ISM_BLE_NCH; ch++) {
		if (det->ble_open[ch].open) {
			free(det->ble_open[ch].bb_re);
			free(det->ble_open[ch].bb_im);
			memset(&det->ble_open[ch], 0, sizeof(det->ble_open[ch]));
		}
	}
	for (uint8_t i = 0; i < ISM_ZB_NCH; i++) {
		if (det->zb_open[i].open) {
			free(det->zb_open[i].bb_re);
			free(det->zb_open[i].bb_im);
			memset(&det->zb_open[i], 0, sizeof(det->zb_open[i]));
		}
	}
	det->open_ble_cnt = 0;
	det->open_zb_cnt = 0;
}

void ism_detector_flush(struct ism_detector *det, uint64_t now_ms, uint64_t ts_ns)
{
	if (!det)
		return;
	for (uint8_t ch = 0; ch < ISM_BLE_NCH; ch++) {
		if (det->ble_open[ch].open)
			close_and_dispatch(det, &det->ble_open[ch], ISM_PROTO_BLE, ch,
					   det->total_samples, now_ms, ts_ns);
	}
	for (uint8_t i = 0; i < ISM_ZB_NCH; i++) {
		if (det->zb_open[i].open)
			close_and_dispatch(det, &det->zb_open[i], ISM_PROTO_ZIGBEE,
					   (uint8_t)(ISM_ZB_CH_MIN + i),
					   det->total_samples, now_ms, ts_ns);
	}
}
