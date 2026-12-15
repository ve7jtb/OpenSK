/* AN385 test layout. These addresses belong to QEMU, not an Infineon BSP.
 * boot.S programs matching MPU boundaries. 24 KiB provisionally available,
 * the entire image must fit in the first 20,000 bytes of RAM. */
ENTRY(Reset)
MEMORY {
  CODE (rx) : ORIGIN = 0,          LENGTH = 768K
  INPUT (r) : ORIGIN = 0x000c0000, LENGTH = 32K
  RAM  (rw) : ORIGIN = 0x20000000, LENGTH = 20000
}
ASSERT(degree == 512 || degree == 1024, "unsupported FN-DSA degree")
key = ORIGIN(INPUT);
params = key + 16 * degree;
mode = params + 104;
ASSERT(mode + 4 <= ORIGIN(INPUT) + LENGTH(INPUT), "fixture too large")
sig_size = degree == 512 ? 666 : 1280;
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
    . += 12 * degree;
    signature = .;
    . += sig_size;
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
  ASSERT(stack_floor + 4096 <= top, "insufficient reserved stack")
  /DISCARD/ : { *(.comment) }
}
