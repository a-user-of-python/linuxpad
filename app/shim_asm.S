// Gate 1 asm: syscall shim entry + guest entry (arm64, Apple ABI).
//
// x18: reserved by Apple. Guest is built -ffixed-x18 so it never allocates
// x18; neither stub below touches x18 except lp_enter_guest saving and
// restoring it around the whole guest run as belt-and-braces.

    .text
    .globl _lp_shim_entry
    .p2align 2
// Entered by branching from a per-site trampoline (not bl):
//   x0..x5 = Linux syscall args, x8 = syscall number,
//   x17 = guest return address (instruction after the patched svc),
//   x30 = guest's original link register (must be preserved: Linux svc
//         preserves everything except x0).
// Saves all caller-saved regs the C shim may clobber (x1..x15, x17, x30),
// moves x8 -> x6 (7th AAPCS arg), calls lp_shim, restores, returns to x17.
_lp_shim_entry:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    stp x1, x2, [sp, #-16]!
    stp x3, x4, [sp, #-16]!
    stp x5, x6, [sp, #-16]!
    stp x7, x8, [sp, #-16]!
    stp x9, x10, [sp, #-16]!
    stp x11, x12, [sp, #-16]!
    stp x13, x14, [sp, #-16]!
    stp x15, x17, [sp, #-16]!
    mov x6, x8
    bl _lp_shim
    ldp x15, x17, [sp], #16
    ldp x13, x14, [sp], #16
    ldp x11, x12, [sp], #16
    ldp x9, x10, [sp], #16
    ldp x7, x8, [sp], #16
    ldp x5, x6, [sp], #16
    ldp x3, x4, [sp], #16
    ldp x1, x2, [sp], #16
    ldp x29, x30, [sp], #16
    br x17

    .globl _lp_enter_guest
    .p2align 2
// void lp_enter_guest(void *entry /*x0*/, void *stack_top /*x1*/)
// Saves host callee-saved regs + x18, switches to the guest stack,
// zeroes frame/link regs like a fresh Linux process, jumps to entry.
// Normal exit never returns here: the exit syscall shim siglongjmps out.
_lp_enter_guest:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    str x18, [sp, #-16]!
    mov sp, x1
    mov x29, xzr
    mov x30, xzr
    br x0

    .globl _lp_jit26_prepare
    .p2align 2
// void *lp_jit26_prepare(void *address /*x0*/, size_t length /*x1*/)
// StikDebug universal.js TXM protocol: brk #0xf00d, command in x16.
// x16=1 prepare region; NULL address = debugger allocates RX mapping,
// returns its address in x0. Only call while CS_DEBUGGED with the
// universal script attached; unserviced brk raises SIGTRAP (guarded).
_lp_jit26_prepare:
    mov x16, #1
    brk #0xf00d
    ret

    .globl _lp_jit26_detach
    .p2align 2
// void lp_jit26_detach(void)  -- x16=0: debugger detaches, region stays.
_lp_jit26_detach:
    mov x16, #0
    brk #0xf00d
    ret
