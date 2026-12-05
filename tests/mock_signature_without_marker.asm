option casemap:none

PUBLIC SigningKeysGetter
PUBLIC SigningKeys
PUBLIC SigningPatternCarrier

.data
ALIGN 8
SigningKeys QWORD 0123456789ABCDEFh
            DWORD 1
            DWORD 0

.code
ALIGN 16
SigningKeysGetter PROC
    sub rsp, 28h
    lea rax, SigningKeys
    add rsp, 28h
    ret
    db 32 dup (0CCh)
SigningKeysGetter ENDP

ALIGN 16
SigningPatternCarrier PROC
    call SigningKeysGetter
    mov rdi, rax
    cmp dword ptr [rax + 8], esi
    je SigningPatternDone
    db 192 dup (090h)
SigningPatternDone:
    ret
SigningPatternCarrier ENDP

END
