#ifndef _SANDBOX_H
#define _SANDBOX_H

#include "common.h"

// Individual detection indicators
#define SANDBOX_DEBUGGER     0x01  // PEB BeingDebugged / NtGlobalFlag
#define SANDBOX_VM_VENDOR    0x02  // CPUID hypervisor vendor (VMware/VBox/KVM/...)
#define SANDBOX_VM_PROCESS   0x04  // guest-tools processes running
#define SANDBOX_TIMING       0x08  // sleep returned far too early (time skipping)
#define SANDBOX_LOW_CPU      0x10  // < 2 logical processors
#define SANDBOX_LOW_RAM      0x20  // < 2 GB physical memory
#define SANDBOX_LOW_UPTIME   0x40  // system booted < 10 minutes ago

// Run all checks, return indicator bitmask
DWORD DetectSandbox(VOID);

// TRUE when the mask indicates a sandbox/analysis environment
// (any strong indicator, or two or more weak indicators)
BOOL IsSandboxed(DWORD dwMask);

// Print a breakdown of detected indicators (debug builds)
VOID SandboxReport(VOID);

#endif // _SANDBOX_H
