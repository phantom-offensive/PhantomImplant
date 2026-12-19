#ifndef _EDR_H
#define _EDR_H

#include "common.h"

// =============================================
// EDR vendor bit flags (returned by DetectEdr)
// =============================================
#define EDR_CROWDSTRIKE   0x0001
#define EDR_SENTINELONE   0x0002
#define EDR_CARBONBLACK   0x0004
#define EDR_DEFENDER      0x0008
#define EDR_CYLANCE       0x0010
#define EDR_ELASTIC       0x0020
#define EDR_SOPHOS        0x0040
#define EDR_TRENDMICRO    0x0080
#define EDR_MCAFEE        0x0100
#define EDR_CORTEX        0x0200
#define EDR_FORTIEDR      0x0400
#define EDR_TANIUM        0x0800

// Walk the PEB module list and return a bitmask of detected EDR/AV vendors.
DWORD DetectEdr(VOID);

// Last cached EDR bitmask (0 = none detected). Updated by DetectEdr().
DWORD GetEdrMask(VOID);

// Print a human-readable summary of detected EDR (debug builds only).
VOID EdrReport(VOID);

#endif // _EDR_H
