/* PXEKIT-NBP-UEFI: harmless first-party UEFI x64 test network boot program.
 *
 * Prints a marker on ConOut and COM1, then stalls forever. Touches no disk or
 * network. Layouts follow UEFI 2.11 sections 4.2.1, 4.3, 7.1 and 12.4; the
 * calling convention is the Microsoft x64 ABI (section 2.3.4.2). The
 * _Static_asserts below pin every offset this file relies on. */
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short char16;
typedef unsigned long long uintn;
#define EFIAPI __attribute__((ms_abi))
#define MARKER "PXEKIT-NBP-UEFI-OK\r\n"

typedef struct {
    u64 Signature;
    u32 Revision;
    u32 HeaderSize;
    u32 CRC32;
    u32 Reserved;
} TableHeader;

typedef struct SimpleTextOut SimpleTextOut;
struct SimpleTextOut {
    void *Reset;
    uintn (EFIAPI *OutputString)(SimpleTextOut *This, const char16 *String);
    void *Rest[7]; /* TestString .. EnableCursor, Mode */
};

typedef struct {
    TableHeader Hdr;
    void *Fn[28]; /* RaiseTPL .. GetNextMonotonicCount, in spec order */
    uintn (EFIAPI *Stall)(uintn Microseconds);
} BootServices;

typedef struct {
    TableHeader Hdr;
    char16 *FirmwareVendor;
    u32 FirmwareRevision;
    void *ConsoleInHandle;
    void *ConIn;
    void *ConsoleOutHandle;
    SimpleTextOut *ConOut;
    void *StandardErrorHandle;
    SimpleTextOut *StdErr;
    void *RuntimeServices;
    BootServices *BootServices;
} SystemTable;

_Static_assert(sizeof(TableHeader) == 24, "EFI_TABLE_HEADER");
_Static_assert(__builtin_offsetof(SystemTable, ConOut) == 64, "ConOut");
_Static_assert(__builtin_offsetof(SystemTable, BootServices) == 96, "BootServices");
_Static_assert(__builtin_offsetof(SimpleTextOut, OutputString) == 8, "OutputString");
_Static_assert(__builtin_offsetof(BootServices, Stall) == 248, "Stall");

static const char marker[] = MARKER;
static const char16 marker16[] = u"" MARKER;

static void com1_write(const char *s)
{
    for (; *s; s++) {
        unsigned char lsr;
        unsigned spins = 0;
        do {
            __asm__ volatile("inb %1, %0" : "=a"(lsr) : "Nd"((unsigned short)0x3FD));
        } while (!(lsr & 0x20) && ++spins < 100000);
        __asm__ volatile("outb %0, %1" : : "a"((unsigned char)*s), "Nd"((unsigned short)0x3F8));
    }
}

EFIAPI uintn efi_main(void *ImageHandle, SystemTable *St)
{
    (void)ImageHandle;
    com1_write(marker);
    if (St && St->ConOut)
        St->ConOut->OutputString(St->ConOut, marker16);
    for (;;)
        St->BootServices->Stall(1000000);
}
