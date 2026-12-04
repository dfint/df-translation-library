pub const STRING_SECTION_NAME = ".rodata";
pub const IDENT_VERSION = 1;

pub const C_STRING_CONSTRUCTOR_PREFIX =
    "\x41\x55" ++ // push r13
    "\x4c\x8d\x6f\x10" ++ // lea r13, [rdi+0x10]
    "\x41\x54" ++ // push r12
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x83\xec\x08" ++ // sub rsp, 0x8
    "\x4c\x89\x2f" ++ // mov QWORD PTR [rdi], r13
    "\x48\x85\xf6" ++ // test rsi, rsi
    "\x74\x72" ++ // je rel8 +0x72
    "\x48\x89\xfd" ++ // mov rbp, rdi
    "\x48\x89\xf7" ++ // mov rdi, rsi
    "\x49\x89\xf4" ++ // mov r12, rsi
    "\xe8"; // call rel32
