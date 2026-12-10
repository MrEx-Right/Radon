/* Radon 2 — flat, position-independent injection blob (rn2-inject.bin). */
ENTRY(__rn2_blob_entry)
SECTIONS
{
    . = 0;
    .blob : {
        KEEP(*(.blobhdr))
        *(.text .text.*)
        *(.rodata .rodata.*)
        *(.data .data.*)
        . = ALIGN(16);
    }
    __blob_file_end = .;
    .bss (NOLOAD) : {
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
    }
    __blob_mem_end = .;
    /DISCARD/ : {
        *(.note*) *(.comment) *(.eh_frame*) *(.gnu.hash) *(.dynsym)
        *(.dynstr) *(.dynamic) *(.interp) *(.rela*) *(.got*) *(.plt*)
    }
}
