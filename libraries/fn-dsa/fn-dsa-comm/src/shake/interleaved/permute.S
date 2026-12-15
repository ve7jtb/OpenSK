    // Little-endian Thumb-2, AAPCS. r0 points at 25 even/odd lane pairs.
    // r1 advances through 24 split round constants. Keep only five theta
    // masks on the stack. The constants end on a 256-byte boundary.
    push.w {r4-r11, lr}
    sub sp, sp, #40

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
    // Transfer five lanes at once. Use lr to exchange the two
    // halves on odd rotations, keeping the store order fixed.
    .macro rotate_pair j,e,o,direction
        .set .Lang, (64+\direction*.Ls\j)
        .if (.Lang & 1)
            mov lr, \e
            ror \e, \o, #(32-(((.Lang+1)/2)&31))%32
            ror \o, lr, #(32-((.Lang/2)&31))%32
        .elseif .Ls\j
            ror \e, \e, #(32-((.Lang/2)&31))
            ror \o, \o, #(32-((.Lang/2)&31))
        .endif
    .endm

    .macro orient direction
        mov r12, r0
        .macro rowpair a,b,c,d,e
            ldmia.w r12, {r2-r11}
            rotate_pair \a,r2,r3,\direction
            rotate_pair \b,r4,r5,\direction
            rotate_pair \c,r6,r7,\direction
            rotate_pair \d,r8,r9,\direction
            rotate_pair \e,r10,r11,\direction
            stmia.w r12!, {r2-r11}
        .endm
        rowpair 0,1,2,3,4
        rowpair 5,6,7,8,9
        rowpair 10,11,12,13,14
        // Lane 16 has orientation zero. The remaining eight lanes
        // stay rotated across calls (see CAPACITY_ROTATIONS).
        ldrd r2, r3, [r12]
        rotate_pair 15,r2,r3,\direction
        strd r2, r3, [r12]
        .purgem rowpair
    .endm

    // Pi sends (x,y) to (y,2x+3y) modulo 5. Each chi row reads
    // the five inputs with a common 2x+3y before storing any of them.
    // Give the output at (u,v) slot T(u,v)=(2u+v,2u+3v). Since
    // (2,3)T=(0,1), all five stores reuse exactly those input slots.
    // T*T is the identity, so the next round restores ordinary order.
    .macro layout odd
        .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24
            .set .Lx, \i%5
            .set .Ly, \i/5
            .set .Lslot, (2*.Lx+.Ly)%5 + 5*((2*.Lx+3*.Ly)%5)
            .if \odd
                .set .Lsrc\i, .Lslot
                .set .Ldst\i, \i
            .else
                .set .Lsrc\i, \i
                .set .Ldst\i, .Lslot
            .endif
        .endr
    .endm

    // Start all five parities with a single load of physical row 0.
    // In the alternate layout these are the logical diagonal lanes.
    // The seed lane also determines the orientation of each parity.
    .macro column e,o,x,left,p,q,r,t
        .irp j,\x,\p,\q,\r,\t
            .set .Lmask\j, .Lc\left-.Ls\j
            .if .Lsrc\j>=5
                ldrd r12, lr, [r0, #(8*.Lsrc\j)]
                combine eor,\e,\o,\e,\o,r12,lr,(.Ls\j-.Lc\x)
            .endif
        .endr
    .endm

    // D[x] = C[x-1] XOR rot(C[x+1], 1). Store D[x] in the orientation of C[x-1].
    .macro theta de,do,ae,ao,be,bo,left,right
        combine eor,\de,\do,\ae,\ao,\be,\bo,(.Lc\right+1-.Lc\left)
    .endm

    // Load the five D[x] pairs together. Each row consumes every
    // column mask exactly once, so replace each mask with its lane.
    // An odd relative rotation swaps the result registers. Naming
    // the halves here avoids a move and preserves both mask inputs.
    .macro mix e,o,i,me,mo
        .if (.Lmask\i & 1)
            \e .req \mo
            \o .req \me
        .else
            \e .req \me
            \o .req \mo
        .endif
        ldrd r12, lr, [r0, #(8*.Lsrc\i)]
        combine eor,\e,\o,r12,lr,\me,\mo,.Lmask\i
    .endm

    .macro lane e,o,i
        .set .Lpair, ((\i%5)+4)%5
        .if .Lodd
            .set .Lpair, ((\i%5)*3+2)%5
        .endif
        .if .Lpair==0
            mix \e,\o,\i,r2,r3
        .elseif .Lpair==1
            mix \e,\o,\i,r4,r5
        .elseif .Lpair==2
            mix \e,\o,\i,r6,r7
        .elseif .Lpair==3
            mix \e,\o,\i,r8,r9
        .else
            mix \e,\o,\i,r10,r11
        .endif
    .endm

    // Align B to C for (~B & C), then combine with A. Except at
    // lane 3, A already has the desired output orientation.
    .macro chi i,ae,ao,be,bo,ce,co,sa,sb,sc
        combine bic,r12,lr,\ce,\co,\be,\bo,(\sb-\sc)
        .if \i==3
            combine eor,r12,lr,r12,lr,\ae,\ao,(\sa-\sc)
            strd r12, lr, [r0, #(8*.Ldst\i)]
        .elseif ((\sc-\sa) & 1)
            // Write the first result to lr so neither input is lost.
            combine eor,lr,r12,\ae,\ao,r12,lr,(\sc-\sa)
            strd lr, r12, [r0, #(8*.Ldst\i)]
        .else
            combine eor,r12,lr,\ae,\ao,r12,lr,(\sc-\sa)
            .if \i==0
                // Chi computes lane zero last in its row. Its inputs
                // can now be reused for iota before the single store.
                ldrd r2, r3, [r1], #8
                eor r12, r12, r2
                eor lr, lr, r3
            .endif
            strd r12, lr, [r0, #(8*.Ldst\i)]
        .endif
    .endm

    // The first row already has all five masks in registers.
    // Consume the fifth mask before mix reuses r12 and lr.
    .macro first_lane e,o,i
        \e .req r10
        \o .req r11
        ldrd r10, r11, [r0, #(8*.Lsrc\i)]
        combine eor,r10,r11,r10,r11,r12,lr,.Lmask\i
    .endm

    .macro row a,b,c,d,e,i0,i1,i2,i3,i4
        .if \a
            ldmia.w sp, {r2-r11}
            lane ae,ao,\i0
            lane ee,eo,\i4
        .elseif .Lodd
            first_lane ee,eo,\i4
            lane ae,ao,\i0
        .else
            first_lane ae,ao,\i0
            lane ee,eo,\i4
        .endif
        lane be,bo,\i1
        lane ce,co,\i2
        lane de,do,\i3
        .set .LrotD, .Ls\d
        .if \d==3
            .set .LrotD, .Ls_in3
        .endif
        chi \b,be,bo,ce,co,de,do,.Ls\b,.Ls\c,.LrotD
        chi \c,ce,co,de,do,ee,eo,.Ls\c,.LrotD,.Ls\e
        chi \d,de,do,ee,eo,ae,ao,.LrotD,.Ls\e,.Ls\a
        chi \e,ee,eo,ae,ao,be,bo,.Ls\e,.Ls\a,.Ls\b
        chi \a,ae,ao,be,bo,ce,co,.Ls\a,.Ls\b,.Ls\c
        .irp name,ae,ao,be,bo,ce,co,de,do,ee,eo
            .unreq \name
        .endr
    .endm

    .macro round odd
        layout \odd
        ldmia.w r0, {r2-r11}
        .set .Lc0, .Ls0
        .if \odd
            // T(x,0) = (2x,2x), hence C0,C2,C4,C1,C3.
            .set .Lc1, .Ls6
            .set .Lc2, .Ls12
            .set .Lc3, .Ls18
            .set .Lc4, .Ls24
            column r2,r3,0,4,5,10,15,20
            column r4,r5,2,1,7,12,17,22
            column r6,r7,4,3,9,14,19,24
            column r8,r9,1,0,6,11,16,21
            column r10,r11,3,2,8,13,18,23
            .set .Lodd, 1
            theta r12,lr,r10,r11,r2,r3,3,0
            theta r2,r3,r2,r3,r4,r5,0,2
            theta r4,r5,r4,r5,r6,r7,2,4
            theta r6,r7,r6,r7,r8,r9,4,1
            theta r8,r9,r8,r9,r10,r11,1,3
        .else
            .set .Lc1, .Ls1
            .set .Lc2, .Ls2
            .set .Lc3, .Ls3
            .set .Lc4, .Ls4
            column r2,r3,0,4,5,10,15,20
            column r4,r5,1,0,6,11,16,21
            column r6,r7,2,1,7,12,17,22
            column r8,r9,3,2,8,13,18,23
            column r10,r11,4,3,9,14,19,24
            .set .Lodd, 0
            theta r12,lr,r10,r11,r4,r5,4,1
            theta r4,r5,r4,r5,r8,r9,1,3
            theta r8,r9,r8,r9,r2,r3,3,0
            theta r2,r3,r2,r3,r6,r7,0,2
            theta r6,r7,r6,r7,r10,r11,2,4
        .endif

        // Walk the parity cycle by twos. Save the first D in r12:lr,
        // then overwrite each left parity after its last use. Store
        // D1,D2,D3,D4,D0 (even) or D1,D3,D0,D2,D4 (odd) in one pass.
        stmia.w sp, {r2-r9,r12,lr}
        row 0,1,2,3,4,       0,6,12,18,24
        row 5,6,7,8,9,       3,9,10,16,22
        row 10,11,12,13,14,  1,7,13,19,20
        row 15,16,17,18,19,  4,5,11,17,23
        row 20,21,22,23,24,  2,8,14,15,21
    .endm

    orient -1
2:
    .rept 2
        round 0
        round 1
    .endr
    tst r1, #255
    bne 2b
    orient 1

    // Erase all five masks.
    mov r0, sp
    movs r2, #0
    movs r3, #0
    movs r4, #0
    movs r5, #0
    movs r6, #0
    stmia r0!, {r2-r6}
    stmia r0!, {r2-r6}
    add sp, sp, #40
    pop.w {r4-r11, pc}
    .purgem round
    .purgem layout
    .purgem row
    .purgem first_lane
    .purgem chi
    .purgem lane
    .purgem mix
    .purgem theta
    .purgem column
    .purgem rotate_pair
    .purgem orient
    .purgem combine
    .purgem word
