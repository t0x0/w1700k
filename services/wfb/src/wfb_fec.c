// SPDX-License-Identifier: MIT
/*
 * Pure C11 GF(2^8) (0x11d) Systematic Cauchy Reed-Solomon FEC Encoder/Decoder
 * and bounded sliding-window block reassembler (k <= 32, n <= 64, zero per-packet malloc).
 */
#include "wfb.h"

#include <string.h>

static uint8_t gf_exp[512];
static uint8_t gf_log[256];
static uint8_t gf_inv[256];
static int gf_ready;

void wfb_fec_init_tables(void)
{
	if (gf_ready)
		return;
	uint16_t x = 1u;

	memset(gf_log, 0, sizeof(gf_log));
	for (int i = 0; i < 255; i++) {
		gf_exp[i] = (uint8_t)x;
		gf_exp[i + 255] = (uint8_t)x;
		gf_log[x] = (uint8_t)i;
		x <<= 1;
		if (x & 0x100u)
			x ^= 0x11du;
	}
	gf_exp[510] = gf_exp[0];
	gf_exp[511] = gf_exp[1];
	gf_inv[0] = 0;
	for (int i = 1; i < 256; i++)
		gf_inv[i] = gf_exp[255 - gf_log[i]];
	gf_ready = 1;
}

static inline uint8_t gf_mul(uint8_t a, uint8_t b)
{
	if (a == 0 || b == 0)
		return 0;
	return gf_exp[(unsigned)gf_log[a] + (unsigned)gf_log[b]];
}

static void gf_mul_add_region(uint8_t *dst, const uint8_t *src, uint8_t coeff, size_t len)
{
	if (coeff == 0 || len == 0)
		return;
	if (coeff == 1u) {
		for (size_t i = 0; i < len; i++)
			dst[i] ^= src[i];
		return;
	}
	uint8_t mul_tbl[256];
	unsigned lc = gf_log[coeff];

	mul_tbl[0] = 0;
	for (int x = 1; x < 256; x++)
		mul_tbl[x] = gf_exp[lc + (unsigned)gf_log[x]];
	for (size_t i = 0; i < len; i++)
		dst[i] ^= mul_tbl[src[i]];
}

/* Systematic Cauchy encoding matrix entry E[row][col]:
 *   row < k  : identity (1 if row == col else 0)
 *   row >= k : 1 / (row ^ col) in GF(2^8)  (disjoint sets -> guaranteed invertible!)
 */
static uint8_t fec_matrix_at(uint8_t k, uint8_t row, uint8_t col)
{
	if (row < k)
		return (row == col) ? 1u : 0u;
	return gf_inv[(uint8_t)(row ^ col)];
}

int wfb_fec_encode(uint8_t k, uint8_t n,
		   const uint8_t *const *data_shards,
		   uint8_t *const *parity_shards,
		   size_t shard_len)
{
	if (k == 0 || k > WFB_FEC_MAX_K || n < k || n > WFB_FEC_MAX_N)
		return -1;
	if (!data_shards || (n > k && !parity_shards))
		return -1;
	wfb_fec_init_tables();

	uint8_t m = (uint8_t)(n - k);

	for (uint8_t p = 0; p < m; p++) {
		uint8_t *out = parity_shards[p];

		if (!out)
			return -1;
		memset(out, 0, shard_len);
		uint8_t row = (uint8_t)(k + p);

		for (uint8_t j = 0; j < k; j++) {
			if (!data_shards[j])
				return -1;
			gf_mul_add_region(out, data_shards[j], fec_matrix_at(k, row, j), shard_len);
		}
	}
	return 0;
}

int wfb_fec_decode(uint8_t k, uint8_t n,
		   const uint8_t *rx_indices,
		   const uint8_t *const *rx_shards,
		   uint8_t *const *out_data,
		   size_t shard_len)
{
	if (k == 0 || k > WFB_FEC_MAX_K || n < k || n > WFB_FEC_MAX_N)
		return -1;
	if (!rx_indices || !rx_shards || !out_data)
		return -1;
	wfb_fec_init_tables();

	/* Validate unique shard indices < n and record direct data shard positions */
	uint64_t used_mask = 0;
	int direct_pos[WFB_FEC_MAX_K];

	for (uint8_t i = 0; i < k; i++)
		direct_pos[i] = -1;
	for (uint8_t i = 0; i < k; i++) {
		uint8_t idx = rx_indices[i];

		if (idx >= n || !rx_shards[i] || !out_data[i])
			return -1;
		if (used_mask & (1ull << idx))
			return -1;
		used_mask |= (1ull << idx);
		if (idx < k)
			direct_pos[idx] = (int)i;
	}

	/* Build augmented k x k matrix A and inverse I */
	uint8_t a[WFB_FEC_MAX_K][WFB_FEC_MAX_K];
	uint8_t inv[WFB_FEC_MAX_K][WFB_FEC_MAX_K];

	for (uint8_t r = 0; r < k; r++) {
		uint8_t row_id = rx_indices[r];

		for (uint8_t c = 0; c < k; c++) {
			a[r][c] = fec_matrix_at(k, row_id, c);
			inv[r][c] = (r == c) ? 1u : 0u;
		}
	}

	/* Gauss-Jordan elimination over GF(2^8) */
	for (uint8_t col = 0; col < k; col++) {
		uint8_t piv = col;

		while (piv < k && a[piv][col] == 0)
			piv++;
		if (piv >= k)
			return -1; /* singular (impossible for valid Cauchy indices) */
		if (piv != col) {
			for (uint8_t c = 0; c < k; c++) {
				uint8_t tmp = a[col][c];

				a[col][c] = a[piv][c];
				a[piv][c] = tmp;

				tmp = inv[col][c];
				inv[col][c] = inv[piv][c];
				inv[piv][c] = tmp;
			}
		}
		uint8_t scale = gf_inv[a[col][col]];

		if (scale != 1u) {
			for (uint8_t c = 0; c < k; c++) {
				a[col][c] = gf_mul(a[col][c], scale);
				inv[col][c] = gf_mul(inv[col][c], scale);
			}
		}
		for (uint8_t r = 0; r < k; r++) {
			if (r == col || a[r][col] == 0)
				continue;
			uint8_t factor = a[r][col];

			for (uint8_t c = 0; c < k; c++) {
				a[r][c] ^= gf_mul(factor, a[col][c]);
				inv[r][c] ^= gf_mul(factor, inv[col][c]);
			}
		}
	}

	/* Reconstruct each original data shard 0..k-1 */
	for (uint8_t d = 0; d < k; d++) {
		if (direct_pos[d] >= 0) {
			const uint8_t *src = rx_shards[direct_pos[d]];

			if (out_data[d] != src && shard_len > 0)
				memcpy(out_data[d], src, shard_len);
			continue;
		}
		memset(out_data[d], 0, shard_len);
		for (uint8_t j = 0; j < k; j++)
			gf_mul_add_region(out_data[d], rx_shards[j], inv[d][j], shard_len);
	}
	return 0;
}

/* ---- Bounded Sliding-Window FEC Block Reassembler -------------------------------------------- */

void wfb_fec_rx_reset(struct wfb_fec_rx *rx, uint8_t k, uint8_t n)
{
	if (!rx)
		return;
	if (k == 0 || k > WFB_FEC_MAX_K)
		k = 8u;
	if (n < k || n > WFB_FEC_MAX_N)
		n = k;
	wfb_fec_init_tables();
	rx->k = k;
	rx->n = n;
	rx->have_base = 0;
	rx->base_block = 0;
	for (size_t i = 0; i < WFB_FEC_WINDOW; i++) {
		rx->ring[i].in_use = 0;
		rx->ring[i].completed = 0;
		rx->ring[i].rx_count = 0;
		rx->ring[i].seen_mask = 0;
		rx->ring[i].max_len = 0;
	}
}

static void emit_incomplete_block(struct wfb_fec_rx *rx, struct wfb_fec_block *b,
				  wfb_fec_emit_fn emit, void *emit_ctx)
{
	if (!b->in_use || b->completed)
		return;
	/* Emit any data shards (< k) we did receive in ascending shard order */
	int pos_for_idx[WFB_FEC_MAX_K];

	for (uint8_t i = 0; i < rx->k; i++)
		pos_for_idx[i] = -1;
	for (uint8_t i = 0; i < b->rx_count; i++) {
		if (b->rx_idx[i] < rx->k)
			pos_for_idx[b->rx_idx[i]] = (int)i;
	}
	uint8_t lost = 0;

	for (uint8_t d = 0; d < rx->k; d++) {
		if (pos_for_idx[d] >= 0) {
			if (emit)
				emit(emit_ctx, b->shards[pos_for_idx[d]], b->rx_len[pos_for_idx[d]]);
		} else {
			lost++;
		}
	}
	rx->fec_lost += lost;
	rx->blocks_lost++;
	b->completed = 1;
	b->in_use = 0;
}

static void complete_block(struct wfb_fec_rx *rx, struct wfb_fec_block *b,
			   wfb_fec_emit_fn emit, void *emit_ctx)
{
	int direct[WFB_FEC_MAX_K];
	uint8_t missing = 0;

	for (uint8_t i = 0; i < rx->k; i++)
		direct[i] = -1;
	for (uint8_t i = 0; i < b->rx_count; i++) {
		if (b->rx_idx[i] < rx->k)
			direct[b->rx_idx[i]] = (int)i;
	}
	for (uint8_t d = 0; d < rx->k; d++) {
		if (direct[d] < 0)
			missing++;
	}

	if (missing == 0) {
		/* Fast path: all k data shards arrived directly, zero GF math */
		for (uint8_t d = 0; d < rx->k; d++) {
			if (emit)
				emit(emit_ctx, b->shards[direct[d]], b->rx_len[direct[d]]);
		}
		rx->blocks_ok++;
		b->completed = 1;
		return;
	}

	/* Erasure recovery path: zero-pad shorter shards to max_len and invert Cauchy submatrix */
	const uint8_t *rx_ptrs[WFB_FEC_MAX_K];
	uint8_t *out_ptrs[WFB_FEC_MAX_K];
	size_t slen = b->max_len;

	for (uint8_t i = 0; i < rx->k; i++) {
		if (b->rx_len[i] < slen)
			memset(b->shards[i] + b->rx_len[i], 0, slen - b->rx_len[i]);
		rx_ptrs[i] = b->shards[i];
		out_ptrs[i] = rx->scratch[i];
	}

	if (wfb_fec_decode(rx->k, rx->n, b->rx_idx, rx_ptrs, out_ptrs, slen) == 0) {
		for (uint8_t d = 0; d < rx->k; d++) {
			if (emit) {
				size_t elen = (direct[d] >= 0) ? b->rx_len[direct[d]] : slen;

				emit(emit_ctx, out_ptrs[d], elen);
			}
		}
		rx->fec_recovered += missing;
		rx->blocks_ok++;
		b->completed = 1;
	} else {
		emit_incomplete_block(rx, b, emit, emit_ctx);
	}
}

void wfb_fec_rx_flush(struct wfb_fec_rx *rx, wfb_fec_emit_fn emit, void *emit_ctx)
{
	if (!rx || !rx->have_base)
		return;
	for (uint64_t i = 0; i < WFB_FEC_WINDOW; i++) {
		struct wfb_fec_block *b = &rx->ring[(rx->base_block + i) % WFB_FEC_WINDOW];

		if (b->in_use && b->block_idx == rx->base_block + i && !b->completed)
			emit_incomplete_block(rx, b, emit, emit_ctx);
		b->in_use = 0;
		b->completed = 0;
	}
	rx->have_base = 0;
}

int wfb_fec_rx_push(struct wfb_fec_rx *rx, uint64_t block_idx, uint8_t frag_idx,
		    const uint8_t *data, size_t len,
		    wfb_fec_emit_fn emit, void *emit_ctx)
{
	if (!rx || !data || len == 0 || len > WFB_MAX_SHARD_SIZE)
		return -1;
	if (rx->k == 0 || rx->k > WFB_FEC_MAX_K || rx->n < rx->k || rx->n > WFB_FEC_MAX_N)
		return -1;
	if (frag_idx >= rx->n)
		return -1;

	if (!rx->have_base) {
		rx->have_base = 1;
		rx->base_block = block_idx;
	}

	/* Handle large backward jump (e.g. transmitter restarted without key epoch change) */
	if (rx->base_block > WFB_FEC_WINDOW && block_idx < rx->base_block - WFB_FEC_WINDOW) {
		wfb_fec_rx_flush(rx, emit, emit_ctx);
		rx->have_base = 1;
		rx->base_block = block_idx;
	} else if (block_idx < rx->base_block) {
		/* Stale shard behind sliding window */
		return 0;
	}

	/* Advance sliding window if block_idx is ahead */
	if (block_idx >= rx->base_block && block_idx - rx->base_block >= WFB_FEC_WINDOW) {
		uint64_t new_base = block_idx - (WFB_FEC_WINDOW - 1u);

		if (new_base - rx->base_block >= WFB_FEC_WINDOW) {
			wfb_fec_rx_flush(rx, emit, emit_ctx);
			rx->have_base = 1;
			rx->base_block = new_base;
		} else {
			while (rx->base_block < new_base) {
				struct wfb_fec_block *old = &rx->ring[rx->base_block % WFB_FEC_WINDOW];

				if (old->in_use && old->block_idx == rx->base_block && !old->completed)
					emit_incomplete_block(rx, old, emit, emit_ctx);
				old->in_use = 0;
				old->completed = 0;
				rx->base_block++;
			}
		}
	}

	struct wfb_fec_block *b = &rx->ring[block_idx % WFB_FEC_WINDOW];

	if (!b->in_use || b->block_idx != block_idx) {
		b->block_idx = block_idx;
		b->seen_mask = 0;
		b->max_len = 0;
		b->rx_count = 0;
		b->completed = 0;
		b->in_use = 1;
	}

	if (b->completed)
		return 0;
	if (b->seen_mask & (1ull << frag_idx)) {
		rx->dup_shards++;
		return 0;
	}
	if (b->rx_count >= rx->k)
		return 0;

	b->seen_mask |= (1ull << frag_idx);
	uint8_t slot = b->rx_count++;

	b->rx_idx[slot] = frag_idx;
	b->rx_len[slot] = (uint16_t)len;
	memcpy(b->shards[slot], data, len);
	if (len > b->max_len)
		b->max_len = len;

	if (b->rx_count == rx->k) {
		/* Flush any older incomplete blocks before emitting this completed block in order */
		while (rx->base_block < block_idx) {
			struct wfb_fec_block *old = &rx->ring[rx->base_block % WFB_FEC_WINDOW];

			if (old->in_use && old->block_idx == rx->base_block && !old->completed)
				emit_incomplete_block(rx, old, emit, emit_ctx);
			old->in_use = 0;
			old->completed = 0;
			rx->base_block++;
		}
		complete_block(rx, b, emit, emit_ctx);
		/* Slide base forward past already-completed blocks */
		while (rx->ring[rx->base_block % WFB_FEC_WINDOW].in_use &&
		       rx->ring[rx->base_block % WFB_FEC_WINDOW].block_idx == rx->base_block &&
		       rx->ring[rx->base_block % WFB_FEC_WINDOW].completed) {
			rx->ring[rx->base_block % WFB_FEC_WINDOW].in_use = 0;
			rx->base_block++;
		}
	}
	return 1;
}
