    // Little-endian Thumb-2, AAPCS. r0 points at 25 even/odd lane pairs.
    // r1 initially points at the 24 split round constants. The scratch
    // frame holds a second state, five theta masks and two pointers.
    push.w {r4-r11, lr}
    sub sp, sp, #252
    add.w r3, r1, #192
    strd r1, r3, [sp, #240]
    mov r1, sp

    // A[j] = ROTL64(stored[j], s[j]). Follow the 24-lane pi cycle
    // and absorb each rho rotation into the next lane's orientation.
    // Lane 0 is fixed. The cycle closes with a 40-bit offset at lane 3,
    // which chi corrects by forming its result in lane 0's orientation.
    .set .Ls0, 0
    .set .Ls3, 0
    .macro rho dst,src,n
        .set .Ls\dst, (.Ls\src+\n) & 63
    .endm
    rho 5, 3, 28
    rho 16, 5, 36
    rho 8, 16, 45
    rho 21, 8, 55
    rho 24, 21, 2
    rho 4, 24, 14
    rho 15, 4, 27
    rho 23, 15, 41
    rho 19, 23, 56
    rho 13, 19, 8
    rho 12, 13, 25
    rho 2, 12, 43
    rho 20, 2, 62
    rho 14, 20, 18
    rho 22, 14, 39
    rho 9, 22, 61
    rho 6, 9, 20
    rho 1, 6, 44
    rho 10, 1, 1
    rho 7, 10, 3
    rho 11, 7, 6
    rho 17, 11, 10
    rho 18, 17, 15
    rho _in3, 18, 21
    .purgem rho

    // Combine with a rotated bit-interleaved lane. An odd rotation
    // exchanges the even and odd words and rotates one an extra bit.
    .macro word op,d,a,b,n
        .if ((\n) & 31)
            \op \d, \a, \b, ror #(32-((\n) & 31))
        .else
            \op \d, \a, \b
        .endif
    .endm

    .macro combine op,de,do,ae,ao,be,bo,n
        .if ((\n) & 1)
            word \op,\de,\ae,\bo,(((\n)+65)/2)
            word \op,\do,\ao,\be,(((\n)+64)/2)
        .else
            word \op,\de,\ae,\be,(((\n)+64)/2)
            word \op,\do,\ao,\bo,(((\n)+64)/2)
        .endif
    .endm

    // Convert only at the permutation boundaries. All angles are
    // assembler constants. No standalone rotations in the round loop.
    .macro orient direction
        .irp j,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24
            .if .Ls\j
                ldrd r2, r3, [r0, #(8*\j)]
                .set .Lang, (64+\direction*.Ls\j)
                .if ((.Lang/2)&31)
                    ror r2, r2, #(32-((.Lang/2)&31))
                .endif
                .if (((.Lang+1)/2)&31)
                    ror r3, r3, #(32-(((.Lang+1)/2)&31))
                .endif
                .if (.Ls\j & 1)
                    strd r3, r2, [r0, #(8*\j)]
                .else
                    strd r2, r3, [r0, #(8*\j)]
                .endif
            .endif
        .endr
    .endm

    // C[x] uses the orientation of the first lane in the column.
    .macro column e,o,x,left,p,q,r,t
        .irp j,\x,\p,\q,\r,\t
            .set .Lmask\j, .Ls\left-.Ls\j
        .endr
        ldrd \e, \o, [r0, #(8*\x)]
        .irp j,\p,\q,\r,\t
            ldrd r12, lr, [r0, #(8*\j)]
            combine eor,\e,\o,\e,\o,r12,lr,(.Ls\j-.Ls\x)
        .endr
    .endm

    // D[x] = C[x-1] XOR rot(C[x+1], 1). Store D[x] in the orientation of C[x-1].
    .macro theta x,ae,ao,be,bo,left,right
        combine eor,r10,r11,\ae,\ao,\be,\bo,(.Ls\right+1-.Ls\left)
        strd r10, r11, [sp, #(200+8*\x)]
    .endm

    .macro lane e,o,i
        ldrd \e, \o, [r0, #(8*\i)]
        ldrd r12, lr, [sp, #(200+8*(\i%5))]
        combine eor,\e,\o,\e,\o,r12,lr,.Lmask\i
    .endm

    // Align B to C for (~B & C), then combine with A. Except at
    // lane 3, A already has the desired output orientation.
    .macro chi i,ae,ao,be,bo,ce,co,sa,sb,sc
        combine bic,r12,lr,\ce,\co,\be,\bo,(\sb-\sc)
        .if \i==3
            combine eor,r12,lr,r12,lr,\ae,\ao,(\sa-\sc)
            strd r12, lr, [r1, #(8*\i)]
        .elseif ((\sc-\sa) & 1)
            // Write the first result to lr so neither input is lost.
            combine eor,lr,r12,\ae,\ao,r12,lr,(\sc-\sa)
            strd lr, r12, [r1, #(8*\i)]
        .else
            combine eor,r12,lr,\ae,\ao,r12,lr,(\sc-\sa)
            strd r12, lr, [r1, #(8*\i)]
        .endif
    .endm

    .macro row a,b,c,d,e,i0,i1,i2,i3,i4
        lane r2,r3,\i0
        lane r4,r5,\i1
        lane r6,r7,\i2
        lane r8,r9,\i3
        lane r10,r11,\i4
        .set .LrotD, .Ls\d
        .if \d==3
            .set .LrotD, .Ls_in3
        .endif
        chi \a,r2,r3,r4,r5,r6,r7,.Ls\a,.Ls\b,.Ls\c
        chi \b,r4,r5,r6,r7,r8,r9,.Ls\b,.Ls\c,.LrotD
        chi \c,r6,r7,r8,r9,r10,r11,.Ls\c,.LrotD,.Ls\e
        chi \d,r8,r9,r10,r11,r2,r3,.LrotD,.Ls\e,.Ls\a
        chi \e,r10,r11,r2,r3,r4,r5,.Ls\e,.Ls\a,.Ls\b
    .endm

    orient -1
2:
    column r2, r3, 0,4,5,10,15,20
    column r4, r5, 2,1,7,12,17,22
    theta 1, r2, r3, r4, r5, 0,2
    column r6, r7, 4,3,9,14,19,24
    theta 3, r4, r5, r6, r7, 2,4
    column r4, r5, 1,0,6,11,16,21
    theta 0, r6, r7, r4, r5, 4,1
    column r6, r7, 3,2,8,13,18,23
    theta 2, r4, r5, r6, r7, 1,3
    theta 4, r6, r7, r2, r3, 3,0

    row 0,1,2,3,4,       0,6,12,18,24
    row 5,6,7,8,9,       3,9,10,16,22
    row 10,11,12,13,14,  1,7,13,19,20
    row 15,16,17,18,19,  4,5,11,17,23
    row 20,21,22,23,24,  2,8,14,15,21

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
    orient 1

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
    .purgem orient
    .purgem combine
    .purgem word
