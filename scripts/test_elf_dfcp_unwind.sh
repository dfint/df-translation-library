#!/bin/sh
# Compare unwinding through an ELF copy stub with and without an FDE.
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/probe.c" <<'C'
#include <stdint.h>
#include <stdio.h>
#include <unwind.h>

extern void probe_caller(void);
extern const char probe_return[];
static int reached_caller;

static _Unwind_Reason_Code inspect_frame(struct _Unwind_Context *frame, void *unused)
{
    (void)unused;
    if (_Unwind_GetIP(frame) == (uintptr_t)probe_return)
        reached_caller = 1;
    return _URC_NO_REASON;
}

void record_trace(void)
{
    _Unwind_Backtrace(inspect_frame, NULL);
}

int main(void)
{
    probe_caller();
    printf("%d\n", reached_caller);
    return 0;
}
C

cat > "$work/probe.S" <<'ASM'
.text
.globl probe_caller
.type probe_caller, @function
probe_caller:
    .cfi_startproc
    sub $8, %rsp
    .cfi_adjust_cfa_offset 8
    call probe_entry
.globl probe_return
probe_return:
    add $8, %rsp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
.size probe_caller, .-probe_caller

.type probe_entry, @function
probe_entry:
    .cfi_startproc
    sub $8, %rsp
    .cfi_adjust_cfa_offset 8
    jmp copy_stub
resume_entry:
    add $8, %rsp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
.size probe_entry, .-probe_entry

.section .dfcp,"ax",@progbits
.type copy_stub, @function
copy_stub:
#ifdef COPY_CFI
    .cfi_startproc
    .cfi_def_cfa_offset 16
#endif
    call record_trace
    jmp resume_entry
#ifdef COPY_CFI
    .cfi_endproc
#endif
.size copy_stub, .-copy_stub
.section .note.GNU-stack,"",@progbits
ASM

"${CC:-cc}" -O2 -fomit-frame-pointer -fasynchronous-unwind-tables "$work/probe.c" "$work/probe.S" -o "$work/no-cfi"
"${CC:-cc}" -O2 -fomit-frame-pointer -fasynchronous-unwind-tables -DCOPY_CFI \
    "$work/probe.c" "$work/probe.S" -o "$work/with-cfi"

without=$("$work/no-cfi")
with=$("$work/with-cfi")
printf 'Caller visible without stub CFI: %s\nCaller visible with stub CFI: %s\n' "$without" "$with"
test "$without" = 0 && test "$with" = 1
