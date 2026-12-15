# pxekit first-party BIOS test network boot program (hv.nbp).
#
# Loaded by the PXE ROM at 0000:7C00 and entered by a far call (Intel PXE 2.1,
# 2.4.9.1); the specification states no register contents, so none is assumed.
# Prints the marker through INT 10h teletype and on COM1 (polled), then halts.
# It touches neither disk nor network.
        .code16
        .text
        .globl  _start
_start:
        cli
        cld
        pushw   %cs
        popw    %ds                     # strings are addressed through CS
        xorw    %ax, %ax
        movw    %ax, %ss
        movw    $0x7c00, %sp            # stack grows down below the image

        # --- screen: INT 10h AH=0Eh teletype, page 0, colour 7 ---
        movw    $msg, %si
1:      lodsb
        testb   %al, %al
        jz      2f
        movb    $0x0e, %ah
        movw    $0x0007, %bx
        int     $0x10
        jmp     1b
2:
        # --- serial: COM1 115200 8N1, FIFO on, polled ---
        movw    $0x3f9, %dx
        xorb    %al, %al
        outb    %al, %dx                # interrupts off
        movb    $0x80, %al
        movw    $0x3fb, %dx
        outb    %al, %dx                # DLAB on
        movb    $1, %al
        movw    $0x3f8, %dx
        outb    %al, %dx                # divisor low = 1
        xorb    %al, %al
        incw    %dx
        outb    %al, %dx                # divisor high = 0
        movb    $0x03, %al
        movw    $0x3fb, %dx
        outb    %al, %dx                # 8N1, DLAB off
        movb    $0xc7, %al
        decw    %dx
        decw    %dx
        outb    %al, %dx                # 0x3FA FIFO enable and clear
        movb    $0x0b, %al
        movw    $0x3fc, %dx
        outb    %al, %dx                # DTR, RTS, OUT2

        movw    $msg, %si
3:      lodsb
        testb   %al, %al
        jz      done
        movb    %al, %ah
        movw    $0xffff, %cx            # bounded wait: no UART must not hang us
        movw    $0x3fd, %dx
4:      inb     %dx, %al
        testb   $0x20, %al              # THR empty
        loopz   4b
        movw    $0x3f8, %dx
        movb    %ah, %al
        outb    %al, %dx
        jmp     3b

done:   cli
5:      hlt
        jmp     5b

msg:    .asciz  "PXEKIT-NBP-BIOS-OK\r\n"
