    // Little-endian Thumb-2, AAPCS. r0 points at 25 even/odd lane pairs.
    // r1 initially points at the 24 split round constants. The scratch
    // frame holds a second state, five theta masks and two pointers.
    push.w {r4-r11, lr}
    sub sp, sp, #252
    add.w r3, r1, #192
    strd r1, r3, [sp, #240]
    mov r1, sp

    .macro column e,o,x
        ldrd \e, \o, [r0, #(8*\x)]
        .irp y,1,2,3,4
            ldrd r12, lr, [r0, #(8*\x + 40*\y)]
            eor \e, \e, r12
            eor \o, \o, lr
        .endr
    .endm

    // D[x] = C[x-1] XOR rot(C[x+1], 1).
    .macro theta x,ae,ao,be,bo
        eor r10, \ae, \bo, ror #31
        eor r11, \ao, \be
        strd r10, r11, [sp, #(200+8*\x)]
    .endm

    .macro lane e,o,i,n
        .if (\n & 1)
            ldrd \o, \e, [r0, #(8*\i)]
            ldrd lr, r12, [sp, #(200+8*(\i%5))]
        .else
            ldrd \e, \o, [r0, #(8*\i)]
            ldrd r12, lr, [sp, #(200+8*(\i%5))]
        .endif
        eor \e, \e, r12
        eor \o, \o, lr
        .if (((\n+1)/2)%32)
            ror \e, \e, #(32-(\n+1)/2)
        .endif
        .if (\n/2)
            ror \o, \o, #(32-\n/2)
        .endif
    .endm

    // Write a full row from the ten unmodified rho/pi words.
    .macro chi i,ae,ao,be,bo,ce,co
        bic r12, \ce, \be
        bic lr, \co, \bo
        eor r12, r12, \ae
        eor lr, lr, \ao
        strd r12, lr, [r1, #(8*(\i))]
    .endm

    .macro row j,i0,n0,i1,n1,i2,n2,i3,n3,i4,n4
        lane r2,r3,\i0,\n0
        lane r4,r5,\i1,\n1
        lane r6,r7,\i2,\n2
        lane r8,r9,\i3,\n3
        lane r10,r11,\i4,\n4
        chi \j+0,r2,r3,r4,r5,r6,r7
        chi \j+1,r4,r5,r6,r7,r8,r9
        chi \j+2,r6,r7,r8,r9,r10,r11
        chi \j+3,r8,r9,r10,r11,r2,r3
        chi \j+4,r10,r11,r2,r3,r4,r5
    .endm

2:
    // Visit columns in steps of two. Retain C[0] to close the cycle.
    column r2, r3, 0
    column r4, r5, 2
    theta 1, r2, r3, r4, r5
    column r6, r7, 4
    theta 3, r4, r5, r6, r7
    column r4, r5, 1
    theta 0, r6, r7, r4, r5
    column r6, r7, 3
    theta 2, r4, r5, r6, r7
    theta 4, r6, r7, r2, r3

    // Output base followed by five (source lane, rotate left) pairs.
    row  0, 0,0,  6,44, 12,43, 18,21, 24,14
    row  5, 3,28, 9,20, 10,3,  16,45, 22,61
    row 10, 1,1,  7,6,  13,25, 19,8,  20,18
    row 15, 4,27, 5,36, 11,10, 17,15, 23,56
    row 20, 2,62, 8,55, 14,39, 15,41, 21,2

    ldrd r4, r5, [sp, #240]
    ldrd r2, r3, [r1]
    ldrd r6, r7, [r4], #8
    eor r2, r2, r6
    eor r3, r3, r7
    strd r2, r3, [r1]
    str r4, [sp, #240]
    // Alternate source and destination. Round 24 lands in the caller.
    mov r2, r0
    mov r0, r1
    mov r1, r2
    cmp r4, r5
    bne 2b

    // Erase both the temporary state and theta masks.
    mov r0, sp
    movs r2, #0
    movs r3, #0
    movs r4, #0
    movs r5, #0
    .rept 15
        stmia r0!, {r2-r5}
    .endr
    add sp, sp, #252
    pop.w {r4-r11, pc}
    .purgem row
    .purgem chi
    .purgem lane
    .purgem theta
    .purgem column
