/* AN385 test layout. These addresses belong to QEMU, not an Infineon BSP.
 * boot.S programs matching MPU boundaries. 24 KiB provisionally available,
 * except for the diagnostic baseline key generator, the entire image must fit in the first 20,000 bytes of RAM. */
ENTRY(Reset)
baseline = DEFINED(kg_reference);
compact = DEFINED(kg_compact);
ASSERT(!(baseline && compact), "ambiguous keygen layout")
MEMORY {
  CODE (rx) : ORIGIN = 0,          LENGTH = 768K
  INPUT (r) : ORIGIN = 0x000c0000, LENGTH = 32K
  RAM  (rw) : ORIGIN = 0x20000000, LENGTH = baseline ? 65536 : 20000
}
ASSERT(degree == 512 || degree == 1024, "unsupported FN-DSA degree")
key = ORIGIN(INPUT);
params = key + 16 * degree;
mode = params + 104;
ASSERT(mode + 4 <= ORIGIN(INPUT) + LENGTH(INPUT), "fixture too large")
sig_size = baseline || compact ? (degree == 512 ? 2242 : 4162) : (degree == 512 ? 666 : 1280);
expanded_bytes = 16 * degree;
slot_access = degree == 512 ? 0x13020019 : 0x1302001b;
signed_output = workspace + 12 * degree;
signed_bytes = degree == 512 ? 666 : 1280;
top = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS {
  .text : {
    KEEP(*(.vectors))
    *(.text .text.*)
    *(.rodata .rodata.*)
  } > CODE
  .ARM.exidx : { *(.ARM.exidx*) } > CODE
  .data : { *(.data .data.*) } > RAM AT> CODE
  ASSERT(SIZEOF(.data) == 0, "unexpected writable initializers")
  .bss (NOLOAD) : {
    zero_start = .;
    *(.bss .bss.* COMMON)
    . = ALIGN(8);
    workspace = .;
    . += (baseline ? 48 : (compact ? 8 : 12)) * degree;
    signature = .;
    . += compact ? 8 * degree : sig_size;
    . = ALIGN(4);
    inputs = .;
    . += 104; /* mu and seed */
    report = .;
    . += 32;
    . = ALIGN(32);
    guard = .;
    . += 32;
    stack_floor = .;
  } > RAM
  static_size = stack_floor - ORIGIN(RAM);
  ASSERT(stack_floor + (compact ? 3072 : 4096) <= top, "insufficient reserved stack")
  /DISCARD/ : { *(.comment) }
}
