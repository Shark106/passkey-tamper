_TEXT SEGMENT

PUBLIC __chkstk

__chkstk PROC
    push    rcx
    push    rax
    cmp     rax, 1000h
    lea     rcx, [rsp + 18h]
    jb      last_page

probe_loop:
    sub     rcx, 1000h
    test    byte ptr [rcx], 0
    sub     rax, 1000h
    cmp     rax, 1000h
    ja      probe_loop

last_page:
    sub     rcx, rax
    test    byte ptr [rcx], 0
    pop     rax
    pop     rcx
    ret

__chkstk ENDP

_TEXT ENDS
END
