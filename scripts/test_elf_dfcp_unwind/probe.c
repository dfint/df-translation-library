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
