/* SPDX-License-Identifier: MIT */
/*
 * Pure-C11 binary RPC packer/unpacker wire-compatible with upstream
 * pothosware/SoapyRemote (SoapyRPCVersion = 0x000400).
 */
#ifndef W1700K_SOAPY_RPC_H
#define W1700K_SOAPY_RPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SOAPY_RPC_VERSION 0x000400U
#define SOAPY_RPC_HEADER_WORD 0x53525043U	/* "SRPC" */
#define SOAPY_RPC_TRAILER_WORD 0x43505253U	/* "CPRS" */
#define SOAPY_RPC_HDR_BYTES 12U
#define SOAPY_RPC_TRL_BYTES 4U
#define SOAPY_RPC_SOCKET_BUFFMAX 4096U
#define SOAPY_RPC_MAX_PACKET_BYTES (1024U * 1024U)	/* 1 MiB DoS cap */
#define SOAPY_RPC_MAX_LIST_ELEMS 4096U

#define SOAPY_SDR_TX 0
#define SOAPY_SDR_RX 1

#define SOAPY_SDR_TIMEOUT (-1)
#define SOAPY_SDR_STREAM_ERROR (-2)
#define SOAPY_SDR_CORRUPTION (-3)
#define SOAPY_SDR_OVERFLOW (-4)
#define SOAPY_SDR_NOT_SUPPORTED (-5)
#define SOAPY_SDR_TIME_ERROR (-6)
#define SOAPY_SDR_UNDERFLOW (-7)

#define SOAPY_SDR_END_BURST (1 << 1)
#define SOAPY_SDR_HAS_TIME (1 << 2)
#define SOAPY_SDR_END_ABRUPT (1 << 3)
#define SOAPY_SDR_ONE_PACKET (1 << 4)
#define SOAPY_SDR_MORE_FRAGMENTS (1 << 5)
#define SOAPY_SDR_WAIT_TRIGGER (1 << 6)

#define SOAPY_REMOTE_DEFAULT_PORT 55132
#define SOAPY_REMOTE_DEFAULT_MTU 1500U
#define SOAPY_REMOTE_DEFAULT_WINDOW (42U * 1024U * 1024U)
#define SOAPY_REMOTE_PROTO_HDR_BYTES 48U	/* IPv6 + UDP */
#define SOAPY_REMOTE_DGRAM_HDR_BYTES 24U

enum soapy_remote_type {
	SOAPY_REMOTE_CHAR = 0,
	SOAPY_REMOTE_BOOL = 1,
	SOAPY_REMOTE_INT32 = 2,
	SOAPY_REMOTE_INT64 = 3,
	SOAPY_REMOTE_FLOAT64 = 4,
	SOAPY_REMOTE_COMPLEX128 = 5,
	SOAPY_REMOTE_STRING = 6,
	SOAPY_REMOTE_RANGE = 7,
	SOAPY_REMOTE_RANGE_LIST = 8,
	SOAPY_REMOTE_STRING_LIST = 9,
	SOAPY_REMOTE_FLOAT64_LIST = 10,
	SOAPY_REMOTE_KWARGS = 11,
	SOAPY_REMOTE_KWARGS_LIST = 12,
	SOAPY_REMOTE_EXCEPTION = 13,
	SOAPY_REMOTE_VOID = 14,
	SOAPY_REMOTE_CALL = 15,
	SOAPY_REMOTE_SIZE_LIST = 16,
	SOAPY_REMOTE_ARG_INFO = 17,
	SOAPY_REMOTE_ARG_INFO_LIST = 18,
	SOAPY_REMOTE_TYPE_MAX = 19,
};

enum soapy_remote_call {
	/* factory */
	SOAPY_REMOTE_FIND = 0,
	SOAPY_REMOTE_MAKE = 1,
	SOAPY_REMOTE_UNMAKE = 2,
	SOAPY_REMOTE_HANGUP = 3,

	/* logger */
	SOAPY_REMOTE_GET_SERVER_ID = 20,
	SOAPY_REMOTE_START_LOG_FORWARDING = 21,
	SOAPY_REMOTE_STOP_LOG_FORWARDING = 22,

	/* identification */
	SOAPY_REMOTE_GET_DRIVER_KEY = 100,
	SOAPY_REMOTE_GET_HARDWARE_KEY = 101,
	SOAPY_REMOTE_GET_HARDWARE_INFO = 102,

	/* channels */
	SOAPY_REMOTE_SET_FRONTEND_MAPPING = 200,
	SOAPY_REMOTE_GET_FRONTEND_MAPPING = 201,
	SOAPY_REMOTE_GET_NUM_CHANNELS = 202,
	SOAPY_REMOTE_GET_FULL_DUPLEX = 203,
	SOAPY_REMOTE_GET_CHANNEL_INFO = 204,

	/* stream */
	SOAPY_REMOTE_SETUP_STREAM = 300,
	SOAPY_REMOTE_CLOSE_STREAM = 301,
	SOAPY_REMOTE_ACTIVATE_STREAM = 302,
	SOAPY_REMOTE_DEACTIVATE_STREAM = 303,
	SOAPY_REMOTE_GET_STREAM_FORMATS = 304,
	SOAPY_REMOTE_GET_NATIVE_STREAM_FORMAT = 305,
	SOAPY_REMOTE_GET_STREAM_ARGS_INFO = 306,
	SOAPY_REMOTE_SETUP_STREAM_BYPASS = 307,

	/* antenna */
	SOAPY_REMOTE_LIST_ANTENNAS = 500,
	SOAPY_REMOTE_SET_ANTENNA = 501,
	SOAPY_REMOTE_GET_ANTENNA = 502,

	/* corrections */
	SOAPY_REMOTE_HAS_FREQUENCY_CORRECTION = 503,
	SOAPY_REMOTE_SET_FREQUENCY_CORRECTION = 504,
	SOAPY_REMOTE_GET_FREQUENCY_CORRECTION = 505,
	SOAPY_REMOTE_HAS_DC_OFFSET_MODE = 600,
	SOAPY_REMOTE_SET_DC_OFFSET_MODE = 601,
	SOAPY_REMOTE_GET_DC_OFFSET_MODE = 602,
	SOAPY_REMOTE_HAS_DC_OFFSET = 603,
	SOAPY_REMOTE_SET_DC_OFFSET = 604,
	SOAPY_REMOTE_GET_DC_OFFSET = 605,
	SOAPY_REMOTE_HAS_IQ_BALANCE_MODE = 606,
	SOAPY_REMOTE_SET_IQ_BALANCE_MODE = 607,
	SOAPY_REMOTE_GET_IQ_BALANCE_MODE = 608,
	SOAPY_REMOTE_HAS_IQ_BALANCE_MODE_AUTO = 609,
	SOAPY_REMOTE_SET_IQ_BALANCE_MODE_AUTO = 610,
	SOAPY_REMOTE_GET_IQ_BALANCE_MODE_AUTO = 611,

	/* gain */
	SOAPY_REMOTE_LIST_GAINS = 700,
	SOAPY_REMOTE_SET_GAIN_MODE = 701,
	SOAPY_REMOTE_GET_GAIN_MODE = 702,
	SOAPY_REMOTE_SET_GAIN = 703,
	SOAPY_REMOTE_SET_GAIN_ELEMENT = 704,
	SOAPY_REMOTE_GET_GAIN = 705,
	SOAPY_REMOTE_GET_GAIN_ELEMENT = 706,
	SOAPY_REMOTE_GET_GAIN_RANGE = 707,
	SOAPY_REMOTE_GET_GAIN_RANGE_ELEMENT = 708,
	SOAPY_REMOTE_HAS_GAIN_MODE = 709,

	/* frequency */
	SOAPY_REMOTE_SET_FREQUENCY = 800,
	SOAPY_REMOTE_SET_FREQUENCY_COMPONENT = 801,
	SOAPY_REMOTE_GET_FREQUENCY = 802,
	SOAPY_REMOTE_GET_FREQUENCY_COMPONENT = 803,
	SOAPY_REMOTE_LIST_FREQUENCIES = 804,
	SOAPY_REMOTE_GET_FREQUENCY_RANGE = 805,
	SOAPY_REMOTE_GET_FREQUENCY_RANGE_COMPONENT = 806,
	SOAPY_REMOTE_GET_FREQUENCY_ARGS_INFO = 807,

	/* sample rate & bandwidth */
	SOAPY_REMOTE_SET_SAMPLE_RATE = 900,
	SOAPY_REMOTE_GET_SAMPLE_RATE = 901,
	SOAPY_REMOTE_LIST_SAMPLE_RATES = 902,
	SOAPY_REMOTE_SET_BANDWIDTH = 903,
	SOAPY_REMOTE_GET_BANDWIDTH = 904,
	SOAPY_REMOTE_LIST_BANDWIDTHS = 905,
	SOAPY_REMOTE_GET_BANDWIDTH_RANGE = 906,
	SOAPY_REMOTE_GET_SAMPLE_RATE_RANGE = 907,

	/* clocking & time */
	SOAPY_REMOTE_SET_MASTER_CLOCK_RATE = 1000,
	SOAPY_REMOTE_GET_MASTER_CLOCK_RATE = 1001,
	SOAPY_REMOTE_LIST_CLOCK_SOURCES = 1002,
	SOAPY_REMOTE_SET_CLOCK_SOURCE = 1003,
	SOAPY_REMOTE_GET_CLOCK_SOURCE = 1004,
	SOAPY_REMOTE_LIST_TIME_SOURCES = 1005,
	SOAPY_REMOTE_SET_TIME_SOURCE = 1006,
	SOAPY_REMOTE_GET_TIME_SOURCE = 1007,
	SOAPY_REMOTE_GET_MASTER_CLOCK_RATES = 1008,
	SOAPY_REMOTE_SET_REF_CLOCK_RATE = 1009,
	SOAPY_REMOTE_GET_REF_CLOCK_RATE = 1010,
	SOAPY_REMOTE_GET_REF_CLOCK_RATES = 1011,
	SOAPY_REMOTE_HAS_HARDWARE_TIME = 1100,
	SOAPY_REMOTE_GET_HARDWARE_TIME = 1101,
	SOAPY_REMOTE_SET_HARDWARE_TIME = 1102,
	SOAPY_REMOTE_SET_COMMAND_TIME = 1103,

	/* sensors */
	SOAPY_REMOTE_LIST_SENSORS = 1200,
	SOAPY_REMOTE_READ_SENSOR = 1201,
	SOAPY_REMOTE_LIST_CHANNEL_SENSORS = 1202,
	SOAPY_REMOTE_READ_CHANNEL_SENSOR = 1203,
	SOAPY_REMOTE_GET_SENSOR_INFO = 1204,
	SOAPY_REMOTE_GET_CHANNEL_SENSOR_INFO = 1205,

	/* registers */
	SOAPY_REMOTE_WRITE_REGISTER = 1300,
	SOAPY_REMOTE_READ_REGISTER = 1301,
	SOAPY_REMOTE_LIST_REGISTER_INTERFACES = 1302,

	/* settings */
	SOAPY_REMOTE_WRITE_SETTING = 1400,
	SOAPY_REMOTE_READ_SETTING = 1401,
	SOAPY_REMOTE_GET_SETTING_INFO = 1402,
	SOAPY_REMOTE_WRITE_CHANNEL_SETTING = 1403,
	SOAPY_REMOTE_READ_CHANNEL_SETTING = 1404,
	SOAPY_REMOTE_GET_CHANNEL_SETTING_INFO = 1405,

	/* gpio & uart */
	SOAPY_REMOTE_LIST_GPIO_BANKS = 1500,
	SOAPY_REMOTE_LIST_UARTS = 1801,
};

enum soapy_arg_info_type {
	SOAPY_ARG_BOOL = 0,
	SOAPY_ARG_INT = 1,
	SOAPY_ARG_FLOAT = 2,
	SOAPY_ARG_STRING = 3,
};

struct soapy_range {
	double minimum;
	double maximum;
	double step;
};

struct soapy_kwarg {
	char *key;
	char *val;
};

struct soapy_kwargs {
	struct soapy_kwarg *items;
	size_t count;
};

struct soapy_arg_info {
	const char *key;
	const char *value;
	const char *name;
	const char *description;
	const char *units;
	enum soapy_arg_info_type type;
	struct soapy_range range;
	const char *const *options;
	size_t num_options;
	const char *const *option_names;
	size_t num_option_names;
};

struct soapy_packer {
	uint8_t *buf;
	size_t size;
	size_t cap;
	uint32_t remote_version;
	int err;
};

struct soapy_unpacker {
	uint8_t *buf;
	size_t payload_len;	/* excludes 12B header and 4B trailer */
	size_t off;
	uint32_t remote_version;
};

/* Kwargs helpers */
void soapy_kwargs_free(struct soapy_kwargs *kw);
const char *soapy_kwargs_find(const struct soapy_kwargs *kw, const char *key);

/* Packer API */
void soapy_packer_init(struct soapy_packer *p, uint32_t remote_version);
void soapy_packer_reset(struct soapy_packer *p, uint32_t remote_version);
void soapy_packer_free(struct soapy_packer *p);
int soapy_packer_send(struct soapy_packer *p, int fd);

void soapy_pack_void(struct soapy_packer *p);
void soapy_pack_char(struct soapy_packer *p, int8_t v);
void soapy_pack_bool(struct soapy_packer *p, bool v);
void soapy_pack_int32(struct soapy_packer *p, int32_t v);
void soapy_pack_int64(struct soapy_packer *p, int64_t v);
void soapy_pack_float64(struct soapy_packer *p, double v);
void soapy_pack_complex128(struct soapy_packer *p, double re, double im);
void soapy_pack_string(struct soapy_packer *p, const char *s);
void soapy_pack_string_len(struct soapy_packer *p, const char *s, size_t len);
void soapy_pack_range(struct soapy_packer *p, const struct soapy_range *r);
void soapy_pack_range_list(struct soapy_packer *p, const struct soapy_range *rs, size_t n);
void soapy_pack_string_list(struct soapy_packer *p, const char *const *strs, size_t n);
void soapy_pack_float64_list(struct soapy_packer *p, const double *vals, size_t n);
void soapy_pack_kwargs_pairs(struct soapy_packer *p, const char *const *keys,
			     const char *const *vals, size_t n);
void soapy_pack_kwargs_list_begin(struct soapy_packer *p, size_t n);
void soapy_pack_size_list(struct soapy_packer *p, const size_t *vals, size_t n);
void soapy_pack_arg_info(struct soapy_packer *p, const struct soapy_arg_info *ai);
void soapy_pack_arg_info_list(struct soapy_packer *p, const struct soapy_arg_info *list, size_t n);
void soapy_pack_exception(struct soapy_packer *p, const char *msg);
void soapy_pack_exceptionf(struct soapy_packer *p, const char *fmt, ...);

/* Unpacker API: returns 0 on success, -1 on EOF/closed, -2 on protocol/bounds error */
void soapy_unpacker_free(struct soapy_unpacker *u);
int soapy_unpacker_recv(struct soapy_unpacker *u, int fd);
int soapy_unpack_call(struct soapy_unpacker *u, int32_t *call_out);
int soapy_unpack_char(struct soapy_unpacker *u, int8_t *out);
int soapy_unpack_bool(struct soapy_unpacker *u, bool *out);
int soapy_unpack_int32(struct soapy_unpacker *u, int32_t *out);
int soapy_unpack_int64(struct soapy_unpacker *u, int64_t *out);
int soapy_unpack_float64(struct soapy_unpacker *u, double *out);
int soapy_unpack_complex128(struct soapy_unpacker *u, double *re, double *im);
int soapy_unpack_string(struct soapy_unpacker *u, char **out);
int soapy_unpack_kwargs(struct soapy_unpacker *u, struct soapy_kwargs *out);
int soapy_unpack_size_list(struct soapy_unpacker *u, size_t **out, size_t *count_out);

/* Low-level socket helpers */
int soapy_send_all(int fd, const void *buf, size_t len);
int soapy_recv_all(int fd, void *buf, size_t len);

#endif /* W1700K_SOAPY_RPC_H */
