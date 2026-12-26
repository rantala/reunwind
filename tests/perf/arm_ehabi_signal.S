/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Armv7 Linux EABI. EHABI32 §6 describes the exception index entries.
   The one-instruction loop gives SIGALRM a known interrupted PC. */
#include <asm/unistd.h>
#define SA_SIGINFO 4  /* Linux UAPI asm-generic/signal-defs.h */
#define SA_RESTORER 0x04000000 /* Linux arch/arm/include/uapi/asm/signal.h */
#define SIGALRM 14          /* Linux Arm UAPI asm/signal.h */

.syntax unified
.text
.arm
.global _start
.type _start, %function
_start:
.fnstart
    mov lr, #0
.save {r4, lr}
    push {r4, lr}
    mov r0, #SIGALRM
    ldr r1, =action
    mov r2, #0
    mov r3, #8              /* Linux rt_sigaction kernel sigset size */
    mov r7, #__NR_rt_sigaction
    svc #0
    cmp r0, #0
    bne fail
    mov r0, #0              /* ITIMER_REAL, setitimer(2) */
    ldr r1, =timer
    mov r2, #0
    mov r7, #__NR_setitimer
    svc #0
    cmp r0, #0
    bne fail
    bl thumb_caller
fail:
    mov r0, #1
    mov r7, #__NR_exit
    svc #0
.fnend
.size _start, .-_start

.thumb
.thumb_func
.type thumb_caller, %function
thumb_caller:
.fnstart
.save {r4, lr}
    push {r4, lr}
    bl interrupted
    pop {r4, pc}
.fnend
.size thumb_caller, .-thumb_caller

#ifdef THUMB_INTERRUPTED
.thumb_func
#else
.arm
#endif
.type interrupted, %function
interrupted:
.fnstart
1:  b 1b
.fnend
.size interrupted, .-interrupted

.arm
.type handler, %function
handler:
.fnstart
.save {r4, lr}
    push {r4, lr}
    /* Linux arch/arm/include/asm/ucontext.h and uapi/asm/sigcontext.h:
       arm_pc is 92 bytes into the ucontext passed in r2. */
    ldr r0, [r2, #92]
    ldr r1, =interrupted
    bic r1, r1, #1
    cmp r0, r1
    bne fail
    bl handler_leaf
    mov r0, #0
    mov r7, #__NR_exit
    svc #0
.fnend
.size handler, .-handler

.type handler_leaf, %function
handler_leaf:
.fnstart
    ldr r0, =(80 * 1000 * 1000)
1:  subs r0, r0, #1
    bne 1b
    bx lr
.fnend
.size handler_leaf, .-handler_leaf

.type restorer, %function
restorer:
.fnstart
.cantunwind
    mov r7, #__NR_rt_sigreturn
    svc #0
.fnend
.size restorer, .-restorer
.ltorg

.section .rodata
.balign 4
/* rt_sigaction syscall ABI (Linux include/linux/signal_types.h). */
action:
    .word handler, SA_SIGINFO | SA_RESTORER, restorer, 0, 0
timer:
    .word 0, 0, 0, 250000   /* one-shot itimerval, 250 ms */
.section .note.GNU-stack,"",%progbits
