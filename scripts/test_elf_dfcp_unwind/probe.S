.intel_syntax noprefix

.text
.globl probe_caller
.type probe_caller, @function
probe_caller:
    .cfi_startproc
    sub rsp, 8
    .cfi_adjust_cfa_offset 8
    call probe_entry
.globl probe_return
probe_return:
    add rsp, 8
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
.size probe_caller, .-probe_caller

.type probe_entry, @function
probe_entry:
    .cfi_startproc
    sub rsp, 8
    .cfi_adjust_cfa_offset 8
    jmp copy_stub
resume_entry:
    add rsp, 8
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
