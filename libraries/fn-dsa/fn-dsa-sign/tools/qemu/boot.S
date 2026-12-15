// QEMU MPS2 AN385. No semihosting. Reset exits QEMU with -no-reboot.
// Keep the reset path stackless to watermark the entire active stack.
.syntax unified
.cpu cortex-m3
.thumb
.section .vectors,"a",%progbits
.word top, Reset
.rept 13
.word Fault
.endr
.word Tick

.section .text.Reset,"ax",%progbits
.thumb_func
.global Reset
Reset:
    cpsid i
    ldr r4, =0x40004000       // CMSDK UART0, transmit only
    movs r0, #16
    str r0, [r4, #16]
    movs r0, #1
    str r0, [r4, #8]

    // Zero statics. A5 and 5A fills in separate runs distinguish
    // coincidental byte matches at the bottom of the stack.
    ldr r0, =zero_start
    ldr r1, =stack_floor
    movs r2, #0
1:  str r2, [r0], #4
    cmp r0, r1
    blo 1b
    ldr r5, =mode
    ldr r5, [r5]
    ldr r2, =0xa5a5a5a5
    tst r5, #2
    it ne
    mvnne r2, r2
    uxtb r9, r2
2:  str r2, [r0], #4
    cmp r0, sp
    blo 2b

    // No privileged background map. Eight MPU regions restrict this
    // large development board to the emulated image, RAM and two devices.
    ldr r0, =0xe000ed90
    ldr r1, [r0]
    ubfx r1, r1, #8, #8
    cmp r1, #8
    blo Fault
    adr r1, regions
    movs r2, #0
3:  ldm r1!, {r3,r4}
    str r2, [r0, #8]
    str r3, [r0, #12]
    str r4, [r0, #16]
    adds r2, #1
    cmp r2, #8
    blo 3b
    dsb
    movs r1, #1
    str r1, [r0, #4]
    dsb
    isb

    .ifdef PIPELINE
    cmp r5, #7
    beq normal
    .endif
    // Negative controls. A valid run must fault on these stores.
    cmp r5, #4
    blo normal
    ldr r0, =key
    cmp r5, #5
    it eq
    ldreq r0, =top
    cmp r5, #6
    it eq
    ldreq r0, =guard
    str r5, [r0]
    b Fault

.balign 4
regions:
    // RBAR, RASR. Read-only normal memory, RAM XN, device windows XN.
    .word 0,          0x0602c027   // 1 MiB minus two subregions = 768 KiB
    .word key,        0x1602001d   // 32 KiB for the key and public inputs
    .ifdef LARGE_RAM
    .word 0x20000000, 0x1303001f   // diagnostic baseline only, 64 KiB
    .word 0, 0
    .word 0, 0
    .else
    .word 0x20000000, 0x1303001b   // 16,384
    .word 0x20004000, 0x13038017   // + 3,584
    .word 0x20004e00, 0x13030009   // + 32 = 20,000
    .endif
    .word guard,      0x10000009   // deny 32 bytes above static buffers
    .word 0x40000000, 0x13010009   // timer 0
    .word 0x40004000, 0x13010009   // UART 0

normal:
    ldr r0, =params            // Copy only mu and seed into SRAM.
    ldr r1, =inputs
    movs r2, #26
4:  ldr r3, [r0], #4
    str r3, [r1], #4
    subs r2, #1
    bne 4b

    .ifdef PIPELINE
    mov r10, r5
    mov.w r8, #0
phase:
    // Keep the arena and input block. Reset the stack watermark,
    // interrupt counters and timer between operations.
    ldr r0, =stack_floor
    ldr r2, =0xa5a5a5a5
    tst r10, #2
    it ne
    mvnne r2, r2
phase_fill:
    str r2, [r0], #4
    cmp r0, sp
    blo phase_fill
    mov r5, r10
    ldr r4, =report
    movs r0, #0
    str r0, [r4, #8]
    str r0, [r4, #12]
    // Region 1 exposes exactly the emulated key slot during expansion.
    // Remove write access before entering the signer.
    ldr r0, =0xe000ed98
    movs r1, #1
    str r1, [r0]
    ldr r2, =slot_access
    cmp r8, #1
    it ne
    eorne r2, r2, #0x05000000
    dsb
    str r2, [r0, #8]
    dsb
    isb
    cmp r8, #2
    bne phase_ready
    cmp r10, #7
    bne phase_ready
    ldr r0, =key
    str r1, [r0]
    b Fault
phase_ready:
    .endif
    ldr r4, =report
    ldr r6, =0x40000000        // 32-bit timer 0, 25 MHz
    ldr r7, =0xe000e010        // SysTick
    mov r0, #-1
    str r0, [r6, #8]
    movs r0, #1
    str r0, [r6]
    tst r5, #1
    beq 5f
    movw r0, #24999            // interrupt every virtual millisecond
    str r0, [r7, #4]
    movs r0, #0
    str r0, [r7, #8]
    movs r0, #7
    str r0, [r7]
    cpsie i
5:  ldr r0, =degree
    ldr r1, =key
    ldr r2, =workspace
    ldr r3, =inputs
    ldr r5, [r6, #4]
    .ifdef PIPELINE
    cmp r8, #1
    beq expand_phase
    bhi sign_phase
    bl bench
    b measured
expand_phase:
    bl expand_guest
    b measured
sign_phase:
    bl sign_guest
measured:
    .else
    bl bench
    .endif
    ldr r1, [r6, #4]
    cpsid i
    movs r2, #0
    str r2, [r7]
    .ifdef PIPELINE
    str r2, [r6]
    ldr r3, =0xe000ed04
    mov.w r12, #0x02000000
    str r12, [r3]              // clear any pending SysTick
    .endif
    cmp r0, #1
    bne Fault
    subs r5, r5, r1
    str r5, [r4, #4]

    // Check the scratch wipe up to the output and stack restoration.
    ldr r0, =workspace
    ldr r1, =signature
    .ifdef PIPELINE
    cmp r8, #1
    it eq
    ldreq r1, =inputs
    it hi
    ldrhi r1, =signed_output
    .endif
6:  ldr r2, [r0], #4
    cmp r2, #0
    bne Fault
    cmp r0, r1
    blo 6b
    ldr r0, =stack_floor
    ldr r1, =top
    cmp r1, sp
    bne Fault
7:  ldrb r2, [r0]
    cmp r2, r9
    bne 8f
    adds r0, #1
    cmp r0, r1
    blo 7b
    b Fault
8:  subs r1, r1, r0
    str r1, [r4, #16]
    ldr r0, =static_size
    str r0, [r4, #20]
    ldr r0, =guard
    str r0, [r4, #24]
    ldr r0, =degree
    str r0, [r4, #28]
    .ifdef PIPELINE
    ldr r0, =0x4e45474b       // KGEN
    cmp r8, #1
    it eq
    ldreq r0, =0x44505845     // EXPD
    it hi
    ldrhi r0, =0x4e474953     // SIGN
    .else
    .ifdef KEYGEN
    ldr r0, =0x4e45474b       // KGEN
    .else
    ldr r0, =0x4e474953       // SIGN
    .endif
    .endif
    str r0, [r4]
    mov r0, r4
    movs r1, #32
    bl transmit
    ldr r0, =signature
    ldr r1, =sig_size
    .ifdef PIPELINE
    cmp r8, #1
    blo send_pair
    bhi send_signature
    ldr r0, =key
    ldr r1, =expanded_bytes
    bl transmit
    ldr r0, =inputs
    movs r1, #104
send_pair:
    bl transmit
    add.w r8, r8, #1
    b phase
send_signature:
    ldr r0, =signed_output
    ldr r1, =signed_bytes
    .endif
    bl transmit
    b shutdown

// No software saves. The architecture stacks the exception frame.
.thumb_func
Tick:
    ldr r0, =report
    ldr r1, [r0, #8]
    adds r1, #1
    str r1, [r0, #8]
    mov r2, sp
    ldr r1, =top
    subs r1, r1, r2
    ldr r2, [r0, #12]
    cmp r1, r2
    it hi
    strhi r1, [r0, #12]
    bx lr

.thumb_func
Fault:
    cpsid i
    ldr r0, =report
    ldr r1, =0x544c4146       // FALT
    str r1, [r0]
    ldr r1, =0xe000ed28
    ldr r2, [r1]             // CFSR
    str r2, [r0, #4]
    ldr r2, [r1, #12]        // MMFAR
    str r2, [r0, #8]
    movs r1, #12
    bl transmit
shutdown:
    ldr r0, =0xe000ed0c
    ldr r1, =0x05fa0004
    dsb
    str r1, [r0]             // SYSRESETREQ
    dsb
9:  b 9b

.thumb_func
transmit:
    ldr r2, =0x40004000
1:  ldr r3, [r2, #4]
    tst r3, #1
    bne 1b
    ldrb r3, [r0], #1
    str r3, [r2]
    subs r1, #1
    bne 1b
    bx lr
