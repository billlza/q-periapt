/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Linux x86-64 System V ABI. Enter through the checked Rust dispatch.
 * rdi points to one or four consecutive states, rsi to 24 round constants.
 * Vector 5*y+x holds A[x,y]. No stack, calls or data-dependent addresses. */
#if !defined(__linux__) || !defined(__x86_64__) || defined(__ILP32__)
#error This permutation requires Linux x86-64 LP64
#endif
.intel_syntax noprefix
.text

.macro move_lane v, dst, src, delta, rotation
    vpxorq \v\dst, \v\src, \v\delta
    vprolq \v\dst, \v\dst, \rotation
.endm

.macro chi v, a, b, c, d, e
    vmovdqa64 \v\()25, \v\a
    vmovdqa64 \v\()26, \v\b
    vpternlogq \v\a, \v\b, \v\c, 0xd2
    vpternlogq \v\b, \v\c, \v\d, 0xd2
    vpternlogq \v\c, \v\d, \v\e, 0xd2
    vpternlogq \v\d, \v\e, \v\()25, 0xd2
    vpternlogq \v\e, \v\()25, \v\()26, 0xd2
.endm

.macro rounds v
    lea rax, [rsi + 24*8]
    .p2align 5
.Lround\@:
    /* Freeze five column parities C[0..4] in registers 25..29. */
    vmovdqa64 \v\()25, \v\()0
    vmovdqa64 \v\()26, \v\()1
    vmovdqa64 \v\()27, \v\()2
    vmovdqa64 \v\()28, \v\()3
    vmovdqa64 \v\()29, \v\()4
    vpternlogq \v\()25, \v\()5, \v\()10, 0x96
    vpternlogq \v\()26, \v\()6, \v\()11, 0x96
    vpternlogq \v\()27, \v\()7, \v\()12, 0x96
    vpternlogq \v\()28, \v\()8, \v\()13, 0x96
    vpternlogq \v\()29, \v\()9, \v\()14, 0x96
    vpternlogq \v\()25, \v\()15, \v\()20, 0x96
    vpternlogq \v\()26, \v\()16, \v\()21, 0x96
    vpternlogq \v\()27, \v\()17, \v\()22, 0x96
    vpternlogq \v\()28, \v\()18, \v\()23, 0x96
    vpternlogq \v\()29, \v\()19, \v\()24, 0x96

    /* Compute D[x] = C[x-1] XOR ROT(C[x+1], 1) in column order
     * 0,3,1,4,2. Reuse C[x+1] after its last unrotated use.
     * D[0..4] now occupy 30,27,28,29,25 respectively. */
    vprolq \v\()30, \v\()26, 1
    vpxorq \v\()30, \v\()30, \v\()29
    vprolq \v\()29, \v\()29, 1
    vpxorq \v\()29, \v\()29, \v\()27
    vprolq \v\()27, \v\()27, 1
    vpxorq \v\()27, \v\()27, \v\()25
    vprolq \v\()25, \v\()25, 1
    vpxorq \v\()25, \v\()25, \v\()28
    vprolq \v\()28, \v\()28, 1
    vpxorq \v\()28, \v\()28, \v\()26

    /* A[0,0] stays fixed. Walk pi backwards from word 21, applying the
     * source's theta correction as it moves. Register 31 saves word 21
     * until the last move. Each destination is dead before the write. */
    vpxorq \v\()0, \v\()0, \v\()30
    vmovdqa64 \v\()31, \v\()21
    move_lane \v, 21,  8, 29, 55
    move_lane \v,  8, 16, 27, 45
    move_lane \v, 16,  5, 30, 36
    move_lane \v,  5,  3, 29, 28
    move_lane \v,  3, 18, 29, 21
    move_lane \v, 18, 17, 28, 15
    move_lane \v, 17, 11, 27, 10
    move_lane \v, 11,  7, 28,  6
    move_lane \v,  7, 10, 30,  3
    move_lane \v, 10,  1, 27,  1
    move_lane \v,  1,  6, 27, 44
    move_lane \v,  6,  9, 25, 20
    move_lane \v,  9, 22, 28, 61
    move_lane \v, 22, 14, 25, 39
    move_lane \v, 14, 20, 30, 18
    move_lane \v, 20,  2, 28, 62
    move_lane \v,  2, 12, 28, 43
    move_lane \v, 12, 13, 29, 25
    move_lane \v, 13, 19, 25,  8
    move_lane \v, 19, 23, 29, 56
    move_lane \v, 23, 15, 30, 41
    move_lane \v, 15,  4, 25, 27
    move_lane \v,  4, 24, 25, 14
    move_lane \v, 24, 31, 27,  2

    chi \v, 0, 1, 2, 3, 4
    chi \v, 5, 6, 7, 8, 9
    chi \v, 10, 11, 12, 13, 14
    chi \v, 15, 16, 17, 18, 19
    chi \v, 20, 21, 22, 23, 24
    vpbroadcastq \v\()31, QWORD PTR [rsi]
    vpxorq \v\()0, \v\()0, \v\()31
    add rsi, 8
    cmp rsi, rax
    jne .Lround\@
.endm

.macro finish
    /* Clear the full architectural vector destinations, including 16..31. */
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
        vpxord xmm\i, xmm\i, xmm\i
    .endr
    vzeroupper
    ret
.endm

.p2align 5
.globl qpn_030_register_x1
.hidden qpn_030_register_x1
.type qpn_030_register_x1, @function
qpn_030_register_x1:
    .cfi_startproc
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24
        vmovq xmm\i, QWORD PTR [rdi + 8*\i]
    .endr
    rounds xmm
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24
        vmovq QWORD PTR [rdi + 8*\i], xmm\i
    .endr
    finish
    .cfi_endproc
.size qpn_030_register_x1, .-qpn_030_register_x1

/* A 4x4 transpose is its own inverse. Unaligned loads and stores cover
 * words 0..23. Word 24 of each state is accessed separately. */
.macro tile a, b, c, d
    vpunpcklqdq ymm25, ymm\a, ymm\b
    vpunpckhqdq ymm26, ymm\a, ymm\b
    vpunpcklqdq ymm27, ymm\c, ymm\d
    vpunpckhqdq ymm28, ymm\c, ymm\d
    vshufi64x2 ymm\a, ymm25, ymm27, 0
    vshufi64x2 ymm\b, ymm26, ymm28, 0
    vshufi64x2 ymm\c, ymm25, ymm27, 3
    vshufi64x2 ymm\d, ymm26, ymm28, 3
.endm

.macro io op, a, b, c, d
    .ifc \op,load
        vmovdqu64 ymm\a, [rdi + 8*\a]
        vmovdqu64 ymm\b, [rdi + 8*\a + 200]
        vmovdqu64 ymm\c, [rdi + 8*\a + 400]
        vmovdqu64 ymm\d, [rdi + 8*\a + 600]
    .endif
    tile \a, \b, \c, \d
    .ifc \op,store
        vmovdqu64 [rdi + 8*\a], ymm\a
        vmovdqu64 [rdi + 8*\a + 200], ymm\b
        vmovdqu64 [rdi + 8*\a + 400], ymm\c
        vmovdqu64 [rdi + 8*\a + 600], ymm\d
    .endif
.endm

.macro tiles op
    io \op, 0, 1, 2, 3
    io \op, 4, 5, 6, 7
    io \op, 8, 9, 10, 11
    io \op, 12, 13, 14, 15
    io \op, 16, 17, 18, 19
    io \op, 20, 21, 22, 23
.endm

.p2align 5
.globl qpn_030_register_x4
.hidden qpn_030_register_x4
.type qpn_030_register_x4, @function
qpn_030_register_x4:
    .cfi_startproc
    tiles load
    vmovq xmm24, [rdi + 192]
    vpinsrq xmm24, xmm24, [rdi + 392], 1
    vmovq xmm25, [rdi + 592]
    vpinsrq xmm25, xmm25, [rdi + 792], 1
    vinserti64x2 ymm24, ymm24, xmm25, 1
    rounds ymm
    tiles store
    vextracti64x2 xmm25, ymm24, 1
    vmovq [rdi + 192], xmm24
    vpextrq [rdi + 392], xmm24, 1
    vmovq [rdi + 592], xmm25
    vpextrq [rdi + 792], xmm25, 1
    finish
    .cfi_endproc
.size qpn_030_register_x4, .-qpn_030_register_x4
.section .note.GNU-stack,"",@progbits
