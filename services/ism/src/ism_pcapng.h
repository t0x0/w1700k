// SPDX-License-Identifier: MIT
/*
 * Dual-LinkType PCAPng Block Builder & Bounded /work/captures/ism/ Ring Recorder.
 *
 * Interface 0: LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (256)
 * Interface 1: LINKTYPE_IEEE802_15_4_WITHFCS (195)
 */
#ifndef ISM_PCAPNG_H
#define ISM_PCAPNG_H

#include "ism.h"

#include <stdio.h>

#define ISM_DLT_BLE_LL_PHDR     256u
#define ISM_DLT_IEEE802_15_4    195u
#define ISM_PCAPNG_PREAMBLE_MAX 512u
#define ISM_PCAPNG_EPB_MAX      1024u
#define ISM_CAP_MAX_FILES       64u

struct ism_cap_file_info {
	char     name[128];
	uint64_t bytes;
	int64_t  mtime;
};

struct ism_cap_recorder {
	char     dir[256];
	uint64_t max_dir_bytes;
	uint64_t max_file_bytes;
	int      active;
	FILE    *fp;
	char     cur_name[128];
	uint64_t cur_bytes;
	uint64_t cur_pkts;
	uint64_t total_written_bytes;
};

/* Validate capture filename strictly (rejects .., /, \, leading '.', control chars, >127 B). */
int ism_cap_filename_valid(const char *name);

/* Build PCAPng preamble: SHB + IDB 0 (DLT 256 BLE) + IDB 1 (DLT 195 IEEE 802.15.4). */
size_t ism_pcapng_build_preamble(uint8_t *out, size_t cap);

/* Build PCAPng Enhanced Packet Block (EPB) for BLE (IDB 0, DLT 256 with 10-byte PHDR). */
size_t ism_pcapng_build_ble_epb(uint8_t *out, size_t cap, const struct ism_ble_pkt *pkt);

/* Build PCAPng Enhanced Packet Block (EPB) for IEEE 802.15.4 (IDB 1, DLT 195 WITHFCS). */
size_t ism_pcapng_build_zb_epb(uint8_t *out, size_t cap, const struct ism_zb_pkt *pkt);

/* Recorder lifecycle (tmpfs /work/captures/ism/ with bounded size cap, zero NAND writes) */
void ism_cap_init(struct ism_cap_recorder *rec, const char *dir, uint64_t max_dir_bytes);
void ism_cap_close(struct ism_cap_recorder *rec);
int  ism_cap_start(struct ism_cap_recorder *rec, const char *label, char *err, size_t err_cap);
void ism_cap_stop(struct ism_cap_recorder *rec);
void ism_cap_write_block(struct ism_cap_recorder *rec, const uint8_t *blk, size_t len);
size_t ism_cap_list(const struct ism_cap_recorder *rec,
		    struct ism_cap_file_info *out, size_t max_out, uint64_t *total_bytes_out);
int  ism_cap_delete(struct ism_cap_recorder *rec, const char *name, char *err, size_t err_cap);
int  ism_cap_resolve_path(const struct ism_cap_recorder *rec, const char *name,
			  char *out_path, size_t out_cap);

#endif /* ISM_PCAPNG_H */
