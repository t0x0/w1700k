/* SPDX-License-Identifier: MIT */
/*
 * Pure-C11 binary RPC packer/unpacker matching upstream pothosware/SoapyRemote
 * (SoapyRPCPacker.cpp / SoapyRPCUnpacker.cpp, SoapyRPCVersion = 0x000400).
 */
#define _GNU_SOURCE
#include "soapy_rpc.h"

#include <errno.h>
#include <float.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static inline void put_be32(uint8_t *dst, uint32_t v)
{
	dst[0] = (uint8_t)(v >> 24);
	dst[1] = (uint8_t)(v >> 16);
	dst[2] = (uint8_t)(v >> 8);
	dst[3] = (uint8_t)v;
}

static inline void put_be64(uint8_t *dst, uint64_t v)
{
	put_be32(dst, (uint32_t)(v >> 32));
	put_be32(dst + 4, (uint32_t)v);
}

static inline uint32_t get_be32(const uint8_t *src)
{
	return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
	       ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

static inline uint64_t get_be64(const uint8_t *src)
{
	return ((uint64_t)get_be32(src) << 32) | (uint64_t)get_be32(src + 4);
}

int soapy_send_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t sent = 0;

	while (sent < len) {
		size_t chunk = len - sent;

		if (chunk > SOAPY_RPC_SOCKET_BUFFMAX)
			chunk = SOAPY_RPC_SOCKET_BUFFMAX;
		ssize_t n = send(fd, p + sent, chunk, MSG_NOSIGNAL);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		sent += (size_t)n;
	}
	return 0;
}

int soapy_recv_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t got = 0;

	while (got < len) {
		size_t chunk = len - got;

		if (chunk > SOAPY_RPC_SOCKET_BUFFMAX)
			chunk = SOAPY_RPC_SOCKET_BUFFMAX;
		ssize_t n = recv(fd, p + got, chunk, 0);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		got += (size_t)n;
	}
	return 0;
}

void soapy_kwargs_free(struct soapy_kwargs *kw)
{
	if (!kw)
		return;
	for (size_t i = 0; i < kw->count; i++) {
		free(kw->items[i].key);
		free(kw->items[i].val);
	}
	free(kw->items);
	kw->items = NULL;
	kw->count = 0;
}

const char *soapy_kwargs_find(const struct soapy_kwargs *kw, const char *key)
{
	if (!kw || !key)
		return NULL;
	for (size_t i = 0; i < kw->count; i++) {
		if (kw->items[i].key && strcmp(kw->items[i].key, key) == 0)
			return kw->items[i].val ? kw->items[i].val : "";
	}
	return NULL;
}

/* ---- Packer ---------------------------------------------------------------------------------- */

static int packer_ensure(struct soapy_packer *p, size_t add)
{
	if (p->err)
		return -1;
	if (add > SOAPY_RPC_MAX_PACKET_BYTES || p->size > SOAPY_RPC_MAX_PACKET_BYTES - add) {
		p->err = -1;
		return -1;
	}
	size_t need = p->size + add;

	if (need <= p->cap)
		return 0;
	size_t new_cap = p->cap ? p->cap * 2U : 512U;

	while (new_cap < need)
		new_cap *= 2U;
	uint8_t *nb = realloc(p->buf, new_cap);

	if (!nb) {
		p->err = -1;
		return -1;
	}
	p->buf = nb;
	p->cap = new_cap;
	return 0;
}

static void pack_bytes(struct soapy_packer *p, const void *data, size_t len)
{
	if (len == 0)
		return;
	if (packer_ensure(p, len) != 0)
		return;
	memcpy(p->buf + p->size, data, len);
	p->size += len;
}

static void pack_u8(struct soapy_packer *p, uint8_t b)
{
	if (packer_ensure(p, 1U) != 0)
		return;
	p->buf[p->size++] = b;
}

void soapy_packer_init(struct soapy_packer *p, uint32_t remote_version)
{
	memset(p, 0, sizeof(*p));
	soapy_packer_reset(p, remote_version);
}

void soapy_packer_reset(struct soapy_packer *p, uint32_t remote_version)
{
	p->size = 0;
	p->remote_version = remote_version;
	p->err = 0;
	/* Reserve 12-byte SoapyRPCHeader filled on send(). */
	if (packer_ensure(p, SOAPY_RPC_HDR_BYTES) == 0) {
		memset(p->buf, 0, SOAPY_RPC_HDR_BYTES);
		p->size = SOAPY_RPC_HDR_BYTES;
	}
}

void soapy_packer_free(struct soapy_packer *p)
{
	free(p->buf);
	p->buf = NULL;
	p->size = 0;
	p->cap = 0;
	p->err = 0;
}

int soapy_packer_send(struct soapy_packer *p, int fd)
{
	uint8_t trl[SOAPY_RPC_TRL_BYTES];

	if (p->err || p->size < SOAPY_RPC_HDR_BYTES)
		return -1;
	put_be32(trl, SOAPY_RPC_TRAILER_WORD);
	pack_bytes(p, trl, sizeof(trl));
	if (p->err)
		return -1;

	put_be32(p->buf + 0, SOAPY_RPC_HEADER_WORD);
	put_be32(p->buf + 4, SOAPY_RPC_VERSION);
	put_be32(p->buf + 8, (uint32_t)p->size);
	return soapy_send_all(fd, p->buf, p->size);
}

void soapy_pack_void(struct soapy_packer *p)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_VOID);
}

void soapy_pack_char(struct soapy_packer *p, int8_t v)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_CHAR);
	pack_u8(p, (uint8_t)v);
}

void soapy_pack_bool(struct soapy_packer *p, bool v)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_BOOL);
	pack_u8(p, v ? 1U : 0U);
}

void soapy_pack_int32(struct soapy_packer *p, int32_t v)
{
	uint8_t b[4];

	pack_u8(p, (uint8_t)SOAPY_REMOTE_INT32);
	put_be32(b, (uint32_t)v);
	pack_bytes(p, b, 4U);
}

void soapy_pack_int64(struct soapy_packer *p, int64_t v)
{
	uint8_t b[8];

	pack_u8(p, (uint8_t)SOAPY_REMOTE_INT64);
	put_be64(b, (uint64_t)v);
	pack_bytes(p, b, 8U);
}

void soapy_pack_float64(struct soapy_packer *p, double v)
{
	int exp = 0;
	double x = isfinite(v) ? frexp(v, &exp) : 0.0;
	int64_t man = (int64_t)ldexp(x, DBL_MANT_DIG);

	pack_u8(p, (uint8_t)SOAPY_REMOTE_FLOAT64);
	soapy_pack_int32(p, (int32_t)exp);
	soapy_pack_int64(p, man);
}

void soapy_pack_complex128(struct soapy_packer *p, double re, double im)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_COMPLEX128);
	soapy_pack_float64(p, re);
	soapy_pack_float64(p, im);
}

void soapy_pack_string_len(struct soapy_packer *p, const char *s, size_t len)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_STRING);
	soapy_pack_int32(p, (int32_t)len);
	if (len > 0 && s)
		pack_bytes(p, s, len);
}

void soapy_pack_string(struct soapy_packer *p, const char *s)
{
	if (!s)
		s = "";
	soapy_pack_string_len(p, s, strlen(s));
}

void soapy_pack_range(struct soapy_packer *p, const struct soapy_range *r)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_RANGE);
	soapy_pack_float64(p, r->minimum);
	soapy_pack_float64(p, r->maximum);
	if (p->remote_version >= SOAPY_RPC_VERSION)
		soapy_pack_float64(p, r->step);
}

void soapy_pack_range_list(struct soapy_packer *p, const struct soapy_range *rs, size_t n)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_RANGE_LIST);
	soapy_pack_int32(p, (int32_t)n);
	for (size_t i = 0; i < n; i++)
		soapy_pack_range(p, &rs[i]);
}

void soapy_pack_string_list(struct soapy_packer *p, const char *const *strs, size_t n)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_STRING_LIST);
	soapy_pack_int32(p, (int32_t)n);
	for (size_t i = 0; i < n; i++)
		soapy_pack_string(p, strs[i]);
}

void soapy_pack_float64_list(struct soapy_packer *p, const double *vals, size_t n)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_FLOAT64_LIST);
	soapy_pack_int32(p, (int32_t)n);
	for (size_t i = 0; i < n; i++)
		soapy_pack_float64(p, vals[i]);
}

void soapy_pack_kwargs_pairs(struct soapy_packer *p, const char *const *keys,
			     const char *const *vals, size_t n)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_KWARGS);
	soapy_pack_int32(p, (int32_t)n);
	for (size_t i = 0; i < n; i++) {
		soapy_pack_string(p, keys[i]);
		soapy_pack_string(p, vals[i]);
	}
}

void soapy_pack_kwargs_list_begin(struct soapy_packer *p, size_t n)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_KWARGS_LIST);
	soapy_pack_int32(p, (int32_t)n);
}

void soapy_pack_size_list(struct soapy_packer *p, const size_t *vals, size_t n)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_SIZE_LIST);
	soapy_pack_int32(p, (int32_t)n);
	for (size_t i = 0; i < n; i++)
		soapy_pack_int32(p, (int32_t)vals[i]);
}

void soapy_pack_arg_info(struct soapy_packer *p, const struct soapy_arg_info *ai)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_ARG_INFO);
	soapy_pack_string(p, ai->key);
	soapy_pack_string(p, ai->value);
	soapy_pack_string(p, ai->name);
	soapy_pack_string(p, ai->description);
	soapy_pack_string(p, ai->units);
	soapy_pack_int32(p, (int32_t)ai->type);
	soapy_pack_range(p, &ai->range);
	soapy_pack_string_list(p, ai->options, ai->num_options);
	soapy_pack_string_list(p, ai->option_names, ai->num_option_names);
}

void soapy_pack_arg_info_list(struct soapy_packer *p, const struct soapy_arg_info *list, size_t n)
{
	pack_u8(p, (uint8_t)SOAPY_REMOTE_ARG_INFO_LIST);
	soapy_pack_int32(p, (int32_t)n);
	for (size_t i = 0; i < n; i++)
		soapy_pack_arg_info(p, &list[i]);
}

void soapy_pack_exception(struct soapy_packer *p, const char *msg)
{
	soapy_packer_reset(p, p->remote_version);
	pack_u8(p, (uint8_t)SOAPY_REMOTE_EXCEPTION);
	soapy_pack_string(p, msg ? msg : "error");
}

void soapy_pack_exceptionf(struct soapy_packer *p, const char *fmt, ...)
{
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	soapy_pack_exception(p, msg);
}

/* ---- Unpacker -------------------------------------------------------------------------------- */

void soapy_unpacker_free(struct soapy_unpacker *u)
{
	free(u->buf);
	u->buf = NULL;
	u->payload_len = 0;
	u->off = 0;
}

int soapy_unpacker_recv(struct soapy_unpacker *u, int fd)
{
	uint8_t hdr[SOAPY_RPC_HDR_BYTES];

	memset(u, 0, sizeof(*u));
	if (soapy_recv_all(fd, hdr, sizeof(hdr)) != 0)
		return -1;
	uint32_t word = get_be32(hdr + 0);
	uint32_t ver = get_be32(hdr + 4);
	uint32_t total = get_be32(hdr + 8);

	if (word != SOAPY_RPC_HEADER_WORD)
		return -2;
	if (total <= SOAPY_RPC_HDR_BYTES + SOAPY_RPC_TRL_BYTES ||
	    total > SOAPY_RPC_MAX_PACKET_BYTES)
		return -2;

	size_t rem = (size_t)total - SOAPY_RPC_HDR_BYTES;
	uint8_t *buf = malloc(rem);

	if (!buf)
		return -2;
	if (soapy_recv_all(fd, buf, rem) != 0) {
		free(buf);
		return -1;
	}
	uint32_t trl = get_be32(buf + rem - SOAPY_RPC_TRL_BYTES);

	if (trl != SOAPY_RPC_TRAILER_WORD) {
		free(buf);
		return -2;
	}
	u->buf = buf;
	u->payload_len = rem - SOAPY_RPC_TRL_BYTES;
	u->off = 0;
	u->remote_version = ver;
	return 0;
}

static int unpack_raw(struct soapy_unpacker *u, void *dst, size_t len)
{
	if (len > u->payload_len - u->off)
		return -2;
	if (len > 0 && dst)
		memcpy(dst, u->buf + u->off, len);
	u->off += len;
	return 0;
}

static int unpack_expect_type(struct soapy_unpacker *u, enum soapy_remote_type expected)
{
	uint8_t tag = 0;

	if (unpack_raw(u, &tag, 1U) != 0)
		return -2;
	return (tag == (uint8_t)expected) ? 0 : -2;
}

int soapy_unpack_call(struct soapy_unpacker *u, int32_t *call_out)
{
	if (unpack_expect_type(u, SOAPY_REMOTE_CALL) != 0)
		return -2;
	return soapy_unpack_int32(u, call_out);
}

int soapy_unpack_char(struct soapy_unpacker *u, int8_t *out)
{
	uint8_t v = 0;

	if (unpack_expect_type(u, SOAPY_REMOTE_CHAR) != 0)
		return -2;
	if (unpack_raw(u, &v, 1U) != 0)
		return -2;
	*out = (int8_t)v;
	return 0;
}

int soapy_unpack_bool(struct soapy_unpacker *u, bool *out)
{
	uint8_t v = 0;

	if (unpack_expect_type(u, SOAPY_REMOTE_BOOL) != 0)
		return -2;
	if (unpack_raw(u, &v, 1U) != 0)
		return -2;
	*out = (v != 0);
	return 0;
}

int soapy_unpack_int32(struct soapy_unpacker *u, int32_t *out)
{
	uint8_t b[4];

	if (unpack_expect_type(u, SOAPY_REMOTE_INT32) != 0)
		return -2;
	if (unpack_raw(u, b, 4U) != 0)
		return -2;
	*out = (int32_t)get_be32(b);
	return 0;
}

int soapy_unpack_int64(struct soapy_unpacker *u, int64_t *out)
{
	uint8_t b[8];

	if (unpack_expect_type(u, SOAPY_REMOTE_INT64) != 0)
		return -2;
	if (unpack_raw(u, b, 8U) != 0)
		return -2;
	*out = (int64_t)get_be64(b);
	return 0;
}

int soapy_unpack_float64(struct soapy_unpacker *u, double *out)
{
	int32_t exp = 0;
	int64_t man = 0;

	if (unpack_expect_type(u, SOAPY_REMOTE_FLOAT64) != 0)
		return -2;
	if (soapy_unpack_int32(u, &exp) != 0 || soapy_unpack_int64(u, &man) != 0)
		return -2;
	int64_t shift = (int64_t)exp - (int64_t)DBL_MANT_DIG;

	if (shift < -2048)
		shift = -2048;
	else if (shift > 2048)
		shift = 2048;
	*out = ldexp((double)man, (int)shift);
	return 0;
}

int soapy_unpack_complex128(struct soapy_unpacker *u, double *re, double *im)
{
	if (unpack_expect_type(u, SOAPY_REMOTE_COMPLEX128) != 0)
		return -2;
	if (soapy_unpack_float64(u, re) != 0 || soapy_unpack_float64(u, im) != 0)
		return -2;
	return 0;
}

int soapy_unpack_string(struct soapy_unpacker *u, char **out)
{
	int32_t slen = 0;

	*out = NULL;
	if (unpack_expect_type(u, SOAPY_REMOTE_STRING) != 0)
		return -2;
	if (soapy_unpack_int32(u, &slen) != 0)
		return -2;
	if (slen < 0 || (size_t)slen > u->payload_len - u->off)
		return -2;
	char *s = malloc((size_t)slen + 1U);

	if (!s)
		return -2;
	if (unpack_raw(u, s, (size_t)slen) != 0) {
		free(s);
		return -2;
	}
	s[slen] = '\0';
	*out = s;
	return 0;
}

int soapy_unpack_kwargs(struct soapy_unpacker *u, struct soapy_kwargs *out)
{
	int32_t count = 0;

	memset(out, 0, sizeof(*out));
	if (unpack_expect_type(u, SOAPY_REMOTE_KWARGS) != 0)
		return -2;
	if (soapy_unpack_int32(u, &count) != 0)
		return -2;
	if (count < 0 || (uint32_t)count > SOAPY_RPC_MAX_LIST_ELEMS)
		return -2;
	if (count == 0)
		return 0;
	out->items = calloc((size_t)count, sizeof(*out->items));
	if (!out->items)
		return -2;
	for (int32_t i = 0; i < count; i++) {
		if (soapy_unpack_string(u, &out->items[i].key) != 0 ||
		    soapy_unpack_string(u, &out->items[i].val) != 0) {
			out->count = (size_t)i + 1U;
			soapy_kwargs_free(out);
			return -2;
		}
		out->count = (size_t)i + 1U;
	}
	return 0;
}

int soapy_unpack_size_list(struct soapy_unpacker *u, size_t **out, size_t *count_out)
{
	int32_t count = 0;

	*out = NULL;
	*count_out = 0;
	if (unpack_expect_type(u, SOAPY_REMOTE_SIZE_LIST) != 0)
		return -2;
	if (soapy_unpack_int32(u, &count) != 0)
		return -2;
	if (count < 0 || (uint32_t)count > SOAPY_RPC_MAX_LIST_ELEMS)
		return -2;
	if (count == 0)
		return 0;
	size_t *arr = calloc((size_t)count, sizeof(*arr));

	if (!arr)
		return -2;
	for (int32_t i = 0; i < count; i++) {
		int32_t v = 0;

		if (soapy_unpack_int32(u, &v) != 0 || v < 0) {
			free(arr);
			return -2;
		}
		arr[i] = (size_t)v;
	}
	*out = arr;
	*count_out = (size_t)count;
	return 0;
}
