/****************************************************************************************
 * Manual VEH Registration - Corrected Version
 * Based on @mannyfreddy's article and rxwx's BOF implementation
 ****************************************************************************************/

//https://www.unknowncheats.me/forum/c-and-c-/567151-vectored-exception-handlers-x64-windows.html
//https://bruteratel.com/research/2024/10/20/Exception-Junction/
//https://gist.github.com/rxwx/fec434dd551eb57390833b7e029a61b1
//https://github.com/rad9800/misc/blob/main/bypasses/ClearVeh.c
//https://mannyfreddy.gitbook.io/ya-boy-manny

#include "HostileHeader.h"

#define STATUS_ACCESS_VIOLATION          ((DWORD   )0xC0000005L)
#define EXCEPTION_ACCESS_VIOLATION          STATUS_ACCESS_VIOLATION

#define STATUS_SINGLE_STEP               ((DWORD   )0x80000004L) 
#define EXCEPTION_SINGLE_STEP               STATUS_SINGLE_STEP

typedef LONG(NTAPI* PVECTORED_EXCEPTION_HANDLER)(
    struct _EXCEPTION_POINTERS* ExceptionInfo
    );
// Correct structure definitions based on rxwx's implementation
typedef struct _VECTORED_HANDLER_ENTRY
{
    LIST_ENTRY Entry;           // 0x00: 16 bytes
    DWORD64* Refs;                 // 0x10: 8 bytes
    ULONG Reserved;             // 0x18: 4 bytes
    ULONG Padding;              // 0x1C: 4 bytes
    PVECTORED_EXCEPTION_HANDLER Handler;  // 0x20: 8 bytes
} VECTORED_HANDLER_ENTRY, * PVECTORED_HANDLER_ENTRY;

typedef struct _RTL_SRWLOCK 
{
    PVOID Ptr;
} RTL_SRWLOCK, * PRTL_SRWLOCK;

typedef RTL_SRWLOCK SRWLOCK, * PSRWLOCK;
// The handler list structure - SRWLOCK followed by LIST_ENTRY
typedef struct _VECTORED_HANDLER_LIST
{
    PSRWLOCK SrwLock;           // Lock at offset 0
    LIST_ENTRY HandlerList;     // LIST_ENTRY at offset 8 (Flink at +8, Blink at +16)
} VECTORED_HANDLER_LIST, * PVECTORED_HANDLER_LIST;

typedef struct _EXCEPTION_POINTERS
{
    PEXCEPTION_RECORD ExceptionRecord;
    PCONTEXT ContextRecord;
} EXCEPTION_POINTERS, * PEXCEPTION_POINTERS;

typedef struct _MPEB
{
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    union {
        BOOLEAN BitField;
        struct {
            BOOLEAN ImageUsesLargePages : 1;
            BOOLEAN IsProtectedProcess : 1;
            BOOLEAN IsImageDynamicallyRelocated : 1;
            BOOLEAN SkipPatchingUser32Forwarders : 1;
            BOOLEAN IsPackagedProcess : 1;
            BOOLEAN IsAppContainer : 1;
            BOOLEAN IsProtectedProcessLight : 1;
            BOOLEAN IsLongPathAwareProcess : 1;
        };
    };
    HANDLE Mutant;
    PVOID ImageBaseAddress;
    PPEB_LDR_DATA Ldr;
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
    PVOID SubSystemData;
    PVOID ProcessHeap;
    PRTL_CRITICAL_SECTION FastPebLock;
    PSLIST_HEADER AtlThunkSListPtr;
    PVOID IFEOKey;
    union {
        ULONG CrossProcessFlags;
        struct {
            ULONG ProcessInJob : 1;
            ULONG ProcessInitializing : 1;
            ULONG ProcessUsingVEH : 1;
            ULONG ProcessUsingVCH : 1;
            ULONG ProcessUsingFTH : 1;
            ULONG ProcessPreviouslyThrottled : 1;
            ULONG ProcessCurrentlyThrottled : 1;
            ULONG ProcessImagesHotPatched : 1;
            ULONG ReservedBits0 : 24;
        };
    };
} MPEB, * MPPEB;

typedef NTSYSCALLAPI
NTSTATUS
NTAPI
NtWriteFileLoc(
    _In_ HANDLE FileHandle,
    _In_opt_ HANDLE Event,
    _In_opt_ PIO_APC_ROUTINE ApcRoutine,
    _In_opt_ PVOID ApcContext,
    _Out_ PIO_STATUS_BLOCK IoStatusBlock,
    _In_reads_bytes_(Length) PVOID Buffer,
    _In_ ULONG Length,
    _In_opt_ PLARGE_INTEGER ByteOffset,
    _In_opt_ PULONG Key
); typedef NtWriteFileLoc* PNtWriteFileLoc;

typedef NTSYSAPI
PVOID
NTAPI
RtlEncodePointerLoc(
    _In_opt_ PVOID Ptr
); typedef RtlEncodePointerLoc* PRTLEncodePointerLoc;

typedef NTSYSCALLAPI
NTSTATUS
NTAPI
NtProtectVirtualMemoryLoc(
    _In_ HANDLE ProcessHandle,
    _Inout_ PVOID* BaseAddress,
    _Inout_ PSIZE_T RegionSize,
    _In_ ULONG NewProtection,
    _Out_ PULONG OldProtection
); typedef NtProtectVirtualMemoryLoc* PNTProtectVirtualMemoryLoc;

typedef NTSYSCALLAPI
NTSTATUS
NTAPI
NtDelayExecutionLoc(
    _In_ BOOLEAN Alertable,
    _In_ PLARGE_INTEGER DelayInterval
); typedef NtDelayExecutionLoc* PNtDelayExecutionLoc;

volatile int g_handlerCalled = 0;

__declspec(noinline) LONG MyCustomHandler(PEXCEPTION_POINTERS ExceptionInfo)
{
    g_handlerCalled = 1;

    if (ExceptionInfo->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION)
    {
        ExceptionInfo->ContextRecord->Rip += 2;  // Skip past the mov instruction
        ExceptionInfo->ContextRecord->Rax = 0;   // Set a dummy value
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

__declspec(noinline) CHAR* WriteSimpleTextToConsole(CHAR* const buffer)
{
    HANDLE p_std_out = ((PPEB)__readgsqword(0x60))->ProcessParameters->StandardOutput;
    IO_STATUS_BLOCK io_status_Block;

    LARGE_INTEGER offset;
    offset.HighPart = -1;
    offset.LowPart = 0xffffffff;

    INT size = StringLengthA(buffer);

    PNtWriteFileLoc p_nt_write = (PNtWriteFileLoc)GetProcedureAddressNt("NtWriteFile\0");

    NTSTATUS n = p_nt_write(p_std_out,
        NULL,
        NULL,
        NULL,
        &io_status_Block,
        buffer,
        (ULONG)size,
        &offset,
        NULL);

    if (NT_SUCCESS(n))
        return buffer;
    return NULL;
}

__declspec(noinline)  void PrintHex64(UINT64 val)
{
    char buf[32] = "0x";
    char* hex = "0123456789ABCDEF";
    for (int i = 15; i >= 0; i--) {
        buf[17 - i] = hex[(val >> (i * 4)) & 0xF];
    }
    buf[18] = '\n';
    buf[19] = 0;
    WriteSimpleTextToConsole(buf);
}

// Find the LdrpVectorHandlerList by searching for LEA RCX pattern in RtlRemoveVectoredExceptionHandler
// This is more reliable than RtlAddVectoredExceptionHandler
__declspec(noinline) PVOID FindHandlerList()
{
    PBYTE pFunc = (PBYTE)GetProcedureAddressNt("RtlRemoveVectoredExceptionHandler\0");

    PrintHex64((UINT64)pFunc);
    if (!pFunc)
    {
        WriteSimpleTextToConsole("[-] Failed to get RtlRemoveVectoredExceptionHandler\n");
        return NULL;
    }

    // Search for: 4C 8D 25 xx xx xx xx (lea r12, [rip+offset])
    // This pattern loads the address of LdrpVectorHandlerList
    for (DWORD i = 0; i < 100; i++) {
        // Look for LEA r12, [rip+disp32] = 4C 8D 25
        if (pFunc[i] == 0x4C && pFunc[i + 1] == 0x8D && pFunc[i + 2] == 0x25) {
            int offset = *(int*)(pFunc + i + 3);
            PBYTE nextInstr = pFunc + i + 7;
            PVOID pVehList = nextInstr + offset;
            return pVehList;
        }
    }

    // Alternative: Search using RtlAddVectoredExceptionHandler
    pFunc = (PBYTE)GetProcedureAddressNt("RtlAddVectoredExceptionHandler\0");
    if (!pFunc) return NULL;


    // RtlpAddVectoredHandler is at offset 0x10
    PBYTE pRtlpAdd = pFunc + 0x10;
    int count = 0;

    for (DWORD i = 0; i < 200; i++)
    {
        // Look for LEA RCX, [rip+disp32] = 48 8D 0D
        if (pRtlpAdd[i] == 0x48 && pRtlpAdd[i + 1] == 0x8D && pRtlpAdd[i + 2] == 0x0D) 
        {
            count++;
            // We want the second occurrence
            if (count == 2) 
            {
                int offset = *(int*)(pRtlpAdd + i + 3);
                PBYTE nextInstr = pRtlpAdd + i + 7;
                PVOID pVehList = nextInstr + offset;
                return pVehList;
            }
        }
    }

    return NULL;
}

extern unsigned char _interlockedbittestandset(long* a,long b);

// Set the ProcessUsingVEH bit in PEB->CrossProcessFlags
__declspec(noinline) void SetProcessUsingVEH() 
{
    MPPEB peb = (MPPEB)NtCurrentPeb();

    // Use interlocked operation to safely set the bit
    // Bit 2 = ProcessUsingVEH (0x4)
    _interlockedbittestandset((LONG*)&peb->CrossProcessFlags, 2);
    WriteSimpleTextToConsole("CrossProcessFlags AFTER: ");
    PrintHex64((UINT64)peb->CrossProcessFlags);
}

__declspec(noinline) BOOL ManuallyAddVEH(PVOID pHandlerList, PVECTORED_EXCEPTION_HANDLER handler)
{
    PNTProtectVirtualMemoryLoc virtual_memory_loc = GetProcedureAddressNt("NtProtectVirtualMemory\0");
    PRTLEncodePointerLoc rtl_encode_pointer_loc = (PRTLEncodePointerLoc)GetProcedureAddressNt("RtlEncodePointer\0");
    DWORD dwOld = 0;
    static DWORD64 refCount = 1;  // Reference count, must persist

    // The handler list structure:
    // offset 0: SRWLOCK* (pointer to lock)
    // offset 8: LIST_ENTRY.Flink (FirstExceptionHandler - points to first entry or back to self)
    // offset 16: LIST_ENTRY.Blink (LastExceptionHandler - points to last entry or back to self)

    PVECTORED_HANDLER_LIST vehList = (PVECTORED_HANDLER_LIST)pHandlerList;
    PLIST_ENTRY pListHead = &vehList->HandlerList;  // Address of the LIST_ENTRY within the structure
    PrintHex64((UINT64)pListHead);

    // Check if list is empty (Flink points to itself)
    BOOL isEmpty = (vehList->HandlerList.Flink == pListHead);
    PrintHex64((UINT64)vehList->HandlerList.Flink);
    // Set ProcessUsingVEH flag in PEB if list was empty
    if (isEmpty) {
        SetProcessUsingVEH();
    }

    SIZE_T sizeAlloc = (SIZE_T)sizeof(VECTORED_HANDLER_ENTRY);
    // Allocate new entry on the heap
    PVECTORED_HANDLER_ENTRY newEntry = (PVECTORED_HANDLER_ENTRY)MallocCustom(&sizeAlloc);

    if (!newEntry)
    {
        WriteSimpleTextToConsole("[-] Failed to allocate VEH entry\n");
        return FALSE;
    }

    WriteSimpleTextToConsole("[+] Allocated entry\n");


    PVOID encodedHandler = rtl_encode_pointer_loc(handler);
    // Initialize the entry
    WriteSimpleTextToConsole("Raw handler: ");
    PrintHex64((UINT64)handler);
    WriteSimpleTextToConsole("Encoded handler: ");
    PrintHex64((UINT64)encodedHandler);

    newEntry->Refs = &refCount;
    newEntry->Reserved = 0;
    newEntry->Handler = (PVECTORED_EXCEPTION_HANDLER)encodedHandler;

    sizeAlloc = (SIZE_T)sizeof(LIST_ENTRY);
    // Make the handler list writable
    // The mrdata section in ntdll is typically read-only
    PVOID baseAddress = pListHead;
    virtual_memory_loc(
        NtCurrentProcess(), // Handle to process (or (HANDLE)-1)
        &baseAddress,        // IN OUT: Pointer to the base address
        &sizeAlloc,         // IN OUT: Pointer to the size
        PAGE_READWRITE,      // New protection constant
        &dwOld          // OUT: Old protection
    );


    if (isEmpty)
    {
        newEntry->Entry.Flink = pListHead;
        newEntry->Entry.Blink = pListHead;
        vehList->HandlerList.Flink = (PLIST_ENTRY)newEntry;
        vehList->HandlerList.Blink = (PLIST_ENTRY)newEntry;
    }
    else
    {
        PLIST_ENTRY oldFirst = vehList->HandlerList.Flink;
        newEntry->Entry.Flink = oldFirst;
        newEntry->Entry.Blink = pListHead;
        // Update the old first entry's Blink to point to our new entry
        // This requires writing to the entry which is on the heap (should be writable)
        oldFirst->Blink = (PLIST_ENTRY)newEntry;
        // Update list head's Flink to point to new entry
        vehList->HandlerList.Flink = (PLIST_ENTRY)newEntry;
    }

    (void)virtual_memory_loc(
        NtCurrentProcess(), // Handle to process (or (HANDLE)-1)
        &baseAddress,        // IN OUT: Pointer to the base address
        &sizeAlloc,         // IN OUT: Pointer to the size
        dwOld,      // New protection constant
        &dwOld          // OUT: Old protection
    );

    // Verify the entry
    PVECTORED_HANDLER_ENTRY firstEntry = (PVECTORED_HANDLER_ENTRY)vehList->HandlerList.Flink;

    return TRUE;
}

__declspec(noinline) void DumpHandlerList(PVOID pHandlerList)
{
    PVECTORED_HANDLER_LIST vehList = (PVECTORED_HANDLER_LIST)pHandlerList;
    PLIST_ENTRY pListHead = &vehList->HandlerList;

    if (vehList->HandlerList.Flink == pListHead) 
    {
        return;
    }

    int count = 0;
    for (PLIST_ENTRY current = vehList->HandlerList.Flink;current != pListHead && count < 10;current = current->Flink)
    {
        PVECTORED_HANDLER_ENTRY entry = (PVECTORED_HANDLER_ENTRY)current;
    }
}

__declspec(noinline) VOID NtSleep(ULONG milliseconds)
{
    PNtDelayExecutionLoc p_nt_delay = (PNtDelayExecutionLoc)GetProcedureAddressNt("NtDelayExecution\0");
    LARGE_INTEGER interval;
    interval.QuadPart = -((LONGLONG)milliseconds * 10000LL);
    p_nt_delay(FALSE, &interval);
}

int main(VOID)
{
    WriteSimpleTextToConsole("=== Manual VEH Registration Test ===\n\n");

    // Find the handler list
    PVOID pHandlerList = FindHandlerList();
    if (!pHandlerList)
    {
        WriteSimpleTextToConsole("[-] Failed to find LdrpVectorHandlerList\n");
        return 1;
    }

    // Dump current state
    WriteSimpleTextToConsole("Before adding handler:\n");
    DumpHandlerList(pHandlerList);

    // Add our custom handler
    WriteSimpleTextToConsole("Adding custom VEH handler...\n");
    if (!ManuallyAddVEH(pHandlerList, (PVECTORED_EXCEPTION_HANDLER)MyCustomHandler))
    {
        WriteSimpleTextToConsole("[-] Failed to add VEH handler\n");
        return 1;
    }

    // Dump after adding
    WriteSimpleTextToConsole("\nAfter adding handler:\n");
    DumpHandlerList(pHandlerList);

    // Test the handler
    WriteSimpleTextToConsole("\n[+] Triggering exception (null pointer dereference)...\n");
    NtSleep(100);  // Small delay to ensure everything is set up

    // This will cause an access violation
    volatile int* nullPtr = NULL;
    int t = *nullPtr;  // This should trigger our VEH

    // Suppress unused variable warning
    (void)t;

    if (g_handlerCalled == 1)
    {
        WriteSimpleTextToConsole("\n[SUCCESS] VEH handler was called!\n");
    }
    else
    {
        WriteSimpleTextToConsole("\n[FAILED] VEH handler was NOT called\n");
    }

    WriteSimpleTextToConsole("\n[+] Test completed. Press Enter to exit...\n");

    return 0;
}