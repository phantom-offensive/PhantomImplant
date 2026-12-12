; Return-address-spoofing trampoline.
;
; Patch(PVOID Function, SIZE_T nArgs, PVOID r12_gadget, PVOID argN, ...)
;
; Plants the "call r12" gadget as the return address of Function so the call
; stack unwinds through a legitimate module, then jumps to Function. When
; Function returns, execution flows: Function -> gadget -> Fixup -> caller.

[BITS 64]

DEFAULT REL

GLOBAL Patch

section .text

Patch:
    sub rsp, 0x100

    ; Preserve nonvolatile registers
    mov [rsp + 0x8], rsi
    mov [rsp + 0x10], rdi
    mov [rsp + 0x18], r12

    ; r10 = Function, r12 = Fixup handler
    mov r10, rcx
    lea r12, Fixup

    sub rsp, 0x200

    ; Place the gadget as the return address
    mov [rsp], r8

    ; If no arguments, just make the call
    cmp rdx, 0
    je Do_Call

    ; r11 = nArgs
    mov r11, rdx

    ; Move the first four arguments into place
    cmp rdx, 4
    mov rcx, r9
    mov rdx, [rsp + 0x300 + 0x28]
    mov r8, [rsp + 0x300 + 0x30]
    mov r9, [rsp + 0x300 + 0x38]
    jle Do_Call

    ; Move remaining stack arguments down
    mov rax, rcx
    mov rcx, r11
    sub rcx, 0x4
    lea rsi, [rsp + 0x28 + 0x18 + 0x300]
    lea rdi, [rsp + 0x28]
    rep movsq

    mov rcx, rax

Do_Call:
    jmp r10

Fixup:
    ; Restore nonvolatile registers and stack frame
    mov rsi, [rsp + 0x200 + 0x8]
    mov rdi, [rsp + 0x200 + 0x10]
    mov r12, [rsp + 0x200 + 0x18]
    add rsp, 0x300
    ret
