option casemap:none

PUBLIC SigningKeysGetter
PUBLIC SigningKeys
PUBLIC SigningPatternCarrier
PUBLIC SignalPostStartupScreenComplete

EXTERN __imp_QueryPerformanceCounter:QWORD

.const
PostStartupScreenFunctionName BYTE "FEngineLoop::PreInitPostStartupScreen", 0
TimingScale REAL8 1.0
TimingBias REAL8 0.0

.data
ALIGN 8
SigningKeys QWORD 0123456789ABCDEFh
            DWORD 1
            DWORD 0
PostStartupScreenEndTime REAL8 0.0

.code
ALIGN 16
SigningKeysGetter PROC
    sub rsp, 28h
    lea rax, SigningKeys
    add rsp, 28h
    ret
    ; Leave enough unreachable space for the 24-byte in-place replacement.
    db 32 dup (0CCh)
SigningKeysGetter ENDP

ALIGN 16
SigningPatternCarrier PROC
    ; This function is never called. It gives the integration-test image the
    ; exact current call-site shape consumed by the production scanner.
    call SigningKeysGetter
    mov rdi, rax
    cmp dword ptr [rax + 8], esi
    je SigningPatternDone
    db 192 dup (090h)
SigningPatternDone:
    ret
SigningPatternCarrier ENDP

ALIGN 16
SignalPostStartupScreenComplete PROC FRAME
    push rsi
    .pushreg rsi
    sub rsp, 60h
    .allocstack 60h
    .endprolog

    xor esi, esi
    ; This unique RIP-relative reference anchors the production locator to this
    ; runtime function. The value itself is intentionally unused.
    lea rdx, PostStartupScreenFunctionName
    lea rcx, [rsp + 50h]
    call qword ptr [__imp_QueryPerformanceCounter]
    xorps xmm0, xmm0
    mov eax, esi
    cvtsi2sd xmm0, qword ptr [rsp + 50h]
    mulsd xmm0, qword ptr [TimingScale]
    addsd xmm0, qword ptr [TimingBias]
    movsd qword ptr [PostStartupScreenEndTime], xmm0

    add rsp, 60h
    pop rsi
    ret
SignalPostStartupScreenComplete ENDP

END
