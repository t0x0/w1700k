/* SPDX-License-Identifier: MIT */
/*
 * Linker script for AN7581 8-core RV32IMAC Q15 DDC coprocessor firmware.
 * Runs identity-mapped from AN7581_RSV_NPU_BIN_BASE (0x84000000).
 * Raw binary (.text + .rodata + .data) is enforced strictly < 16 KiB.
 */
ENTRY(_start)

SECTIONS {
	. = 0x84000000;

	.text : {
		KEEP(*(.text.entry))
		*(.text .text.*)
	}

	.rodata : ALIGN(4) {
		*(.rodata .rodata.* .srodata .srodata.*)
	}

	.data : ALIGN(4) {
		*(.data .data.* .sdata .sdata.*)
	}

	__image_end = .;
	ASSERT((__image_end - 0x84000000) < 0x4000,
	       "w1700k_npu_ddc raw image exceeds 16 KiB budget")

	. = ALIGN(4);
	__bss_start = .;
	.bss (NOLOAD) : {
		*(.bss .bss.* .sbss .sbss.*)
		*(COMMON)
	}
	. = ALIGN(4);
	__bss_end = .;

	/DISCARD/ : {
		*(.comment)
		*(.note .note.*)
		*(.eh_frame*)
	}
}
