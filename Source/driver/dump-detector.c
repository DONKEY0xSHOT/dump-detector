// dump-detector: alerts when canaries, RAM pages only memory dumps read, show up in the CPU cache

#include "driver.h"

// Our filter's handle, which the alert port needs
static PFLT_FILTER g_Filter;

// The port the alert app connects to
static PFLT_PORT g_ServerPort;

// Our connection to the alert app, used to send it alerts (NULL while it isn't connected)
static PFLT_PORT g_ClientPort;

// The canaries - pages spread across the physical memory, from the lowest to the highest
static UCHAR *g_Canaries[DD_CANARIES];

// How many canaries were planted
static ULONG g_CanaryCount;

// Wakes the watching thread for every check
static PEX_TIMER g_Timer;

// Tells the watching thread to exit
static KEVENT g_Stop;

// The watching thread, which must exit before we unload
static PETHREAD g_Thread;

// Times a read of memory (fast means it was cached)
static ULONG64 DdTimeRead(_In_ const volatile UCHAR *Address)
{

    // Fence each step, so the CPU can't reorder the read out of the measured window
    _mm_mfence();
    _mm_lfence();
    const ULONG64 start = __rdtsc();
    _mm_lfence();
    (void)*Address;
    _mm_lfence();
    return __rdtsc() - start;
}

// Times a read of memory & flushes it, so only a new read caches it again
static ULONG64 DdTimeAndFlush(_In_ const UCHAR *Address)
{
    const ULONG64 cycles = DdTimeRead(Address);
    _mm_clflush(Address);
    return cycles;
}

// Finds the read time that tells cache from RAM on this PC - three quarters of its fastest RAM read
static ULONG64 DdCalibrate(void)
{
    const UCHAR *probe = g_Canaries[0] + DD_PROBE_OFFSET;

    // The first read only flushes the canary, so all the timed ones come from RAM
    DdTimeAndFlush(probe);
    ULONG64 fastest = MAXULONG64;
    for (ULONG i = 0; i < DD_CALIBRATION_PAIRS; i++) {

        // Go by the slower read of each pair, so a single odd one doesn't count
        const ULONG64 first = DdTimeAndFlush(probe);
        const ULONG64 second = DdTimeAndFlush(probe);
        fastest = min(fastest, max(first, second));
    }

    return fastest / 4 * 3;
}

// Finds which canaries were read since the last check & returns the last of them (NULL if none were)
static const UCHAR *DdFindReadCanaries(_In_ ULONG64 Threshold, _Out_writes_(g_CanaryCount) BOOLEAN *Read)
{
    const UCHAR *last = NULL;
    for (ULONG i = 0; i < g_CanaryCount; i++) {
        Read[i] = DdTimeAndFlush(g_Canaries[i] + DD_PROBE_OFFSET) < Threshold;
        if (Read[i]) {
            last = g_Canaries[i];
        }
    }

    return last;
}

// Returns whether the canaries that were just read belong to a new dump
static BOOLEAN DdIsNewDump(_In_ const DD_DUMP *Dump, _In_reads_(g_CanaryCount) const BOOLEAN *Read, _In_ ULONGLONG Now)
{
    if (Now - Dump->LastRead > DD_DUMP_GAP) {
        return TRUE;
    }

    // Until we alert, all reads count towards the same alert
    if (!Dump->Alerted) {
        return FALSE;
    }

    // Dumps go up through memory once, so reading a canary again or below the first one means a new one
    BOOLEAN below = TRUE;
    for (ULONG i = 0; i < g_CanaryCount; i++) {
        below = below && Dump->ReadTimes[i] == 0;
        if (Read[i] && (below || (Dump->ReadTimes[i] != 0 && Now - Dump->ReadTimes[i] > DD_REREAD_GAP))) {
            return TRUE;
        }
    }

    return FALSE;
}

// Adds the canaries that were just read to the dump & returns whether any of them is new to it
static BOOLEAN DdAddCanaries(_Inout_ DD_DUMP *Dump, _In_reads_(g_CanaryCount) const BOOLEAN *Read, _In_ ULONGLONG Now)
{
    BOOLEAN any = FALSE;
    for (ULONG i = 0; i < g_CanaryCount; i++) {
        if (Read[i]) {
            any |= Dump->ReadTimes[i] == 0;
            Dump->ReadTimes[i] = Now;
        }
    }

    Dump->LastRead = Now;
    return any;
}

// Gives DdNoteCpu its standard type, so Code Analysis can check it
static KIPI_BROADCAST_WORKER DdNoteCpu;

// Runs on all CPUs at once & notes what each one is running and how fast it can read the canary
_Use_decl_annotations_
static ULONG_PTR DdNoteCpu(ULONG_PTR Argument)
{
    DD_SNAPSHOT *snapshot = (DD_SNAPSHOT *)Argument;
    const ULONG cpu = KeGetCurrentProcessorNumberEx(NULL);
    if (cpu < DD_MAX_CPUS) {

        // Load the address translation first, so only the read itself is timed
        _mm_clflush(snapshot->Canary + DD_PROBE_OFFSET);

        // Spread the CPUs across the page, two lines apart, since reading one may also cache the one next to it
        snapshot->Cpus[cpu].Pid = HandleToULong(PsGetCurrentProcessId());
        snapshot->Cpus[cpu].Cycles = (ULONG)DdTimeRead(snapshot->Canary + (cpu * 128 + 64) % PAGE_SIZE);
    }

    return 0;
}

// Finds who may have just read a canary & returns how many CPUs they could have done it on
static ULONG DdFindSuspects(_In_ const UCHAR *Canary, _Inout_updates_(DD_MAX_SUSPECTS) ULONG *Suspects)
{

    // Static, as it's too big for a kernel stack
    static DD_SNAPSHOT snapshot;
    snapshot.Canary = Canary;
    KeIpiGenericCall(DdNoteCpu, (ULONG_PTR)&snapshot);

    // Flush the canary only once all CPUs are done, since some share a line & would erase each other's evidence
    for (ULONG offset = 0; offset < PAGE_SIZE; offset += SYSTEM_CACHE_ALIGNMENT_SIZE) {
        _mm_clflush(Canary + offset);
    }

    ULONG fastest = MAXULONG;
    for (ULONG cpu = 0; cpu < DD_MAX_CPUS; cpu++) {
        if (snapshot.Cpus[cpu].Cycles != 0) {
            fastest = min(fastest, snapshot.Cpus[cpu].Cycles);
        }
    }

    // Suspect whatever ran on the fastest CPUs, as the one that read the canary still has it in its private cache
    ULONG fastCpus = 0;
    for (ULONG cpu = 0; cpu < DD_MAX_CPUS; cpu++) {
        if (snapshot.Cpus[cpu].Cycles - fastest <= DD_SAME_SPEED) {
            if (fastCpus < DD_MAX_SUSPECTS) {
                Suspects[fastCpus] = snapshot.Cpus[cpu].Pid;
            }
            fastCpus++;
        }
    }

    return fastCpus;
}

// Adds up the votes against a process - the fewer CPUs may have made a read, the more it says about each
static ULONG DdCountVotes(_In_ const DD_DUMP *Dump, _In_ ULONG Pid)
{
    ULONG votes = 0;
    for (ULONG read = 0; read < DD_ALERT_READS; read++) {
        BOOLEAN suspected = FALSE;
        for (ULONG i = 0; i < DD_MAX_SUSPECTS; i++) {
            suspected |= Dump->Suspects[read][i] == Pid;
        }

        // This comes to 0 if too many CPUs may have made the read
        if (suspected) {
            votes += DD_MAX_SUSPECTS / Dump->FastCpus[read];
        }
    }

    return votes;
}

// Finds the dumping process - the one with the most votes (0 if none stands out)
static ULONG DdFindDumper(_In_ const DD_DUMP *Dump)
{
    ULONG dumper = 0;
    ULONG most = DD_MAX_SUSPECTS;
    for (ULONG read = 0; read < DD_ALERT_READS; read++) {
        for (ULONG i = 0; i < DD_MAX_SUSPECTS; i++) {
            const ULONG pid = Dump->Suspects[read][i];

            // Skip idle CPUs & the System process, which we run in
            if (pid == 0 || pid == HandleToULong(PsGetCurrentProcessId())) {
                continue;
            }

            const ULONG votes = DdCountVotes(Dump, pid);
            if (votes > most) {
                most = votes;
                dumper = pid;
            }
        }
    }

    return dumper;
}

// Sends the dumping process's PID to the alert app & returns whether it arrived
static BOOLEAN DdAlert(_In_ ULONG Pid)
{
    DD_ALERT alert = { .Pid = Pid };
    LARGE_INTEGER timeout = { .QuadPart = -DD_ALERT_TIMEOUT };

    // Don't use NT_SUCCESS, since it also accepts a timeout
    return FltSendMessage(g_Filter, &g_ClientPort, &alert, sizeof alert, NULL, NULL, &timeout) == STATUS_SUCCESS;
}

// Returns whether a canary was just read, so the next reads should be caught right as they happen
static BOOLEAN DdShouldHurry(_In_ const DD_DUMP *Dump)
{
    return Dump->ReadCount < DD_ALERT_READS && KeQueryInterruptTime() - Dump->LastRead < DD_HURRY;
}

// Gives DdWatch its standard type, so Code Analysis can check it
static KSTART_ROUTINE DdWatch;

// The watching thread - checks the canaries every millisecond (or non-stop in a hurry) & alerts once per dump
_Use_decl_annotations_
static VOID DdWatch(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);

    // Outrank normal threads, so a dump that keeps the CPUs busy can't delay the checks
    KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY);

    const ULONG64 threshold = DdCalibrate();
    PVOID wakeups[] = { &g_Stop, g_Timer };
    LARGE_INTEGER noWait = { 0 };
    ULONGLONG lastCheck = 0;
    BOOLEAN read[DD_CANARIES];

    // Static, as it's too big for a kernel stack
    static DD_DUMP dump;

    while (KeWaitForMultipleObjects(ARRAYSIZE(wakeups), wakeups, WaitAny, Executive, KernelMode, FALSE,
                                    DdShouldHurry(&dump) ? &noWait : NULL, NULL) != STATUS_WAIT_0) {
        const UCHAR *canary = DdFindReadCanaries(threshold, read);
        const ULONGLONG now = KeQueryInterruptTime();
        const BOOLEAN paused = now - lastCheck > DD_PAUSE;
        lastCheck = now;

        // Ignore reads made during a pause, since hibernation legitimately copies all memory
        if (canary == NULL || paused) {
            continue;
        }

        if (DdIsNewDump(&dump, read, now)) {
            RtlZeroMemory(&dump, sizeof dump);
        }

        // Note who may have made the first read of a canary
        if (DdAddCanaries(&dump, read, now) && dump.ReadCount < DD_ALERT_READS) {
            dump.FastCpus[dump.ReadCount] = DdFindSuspects(canary, dump.Suspects[dump.ReadCount]);
            dump.ReadCount++;
        }

        // Alert once enough canaries were read (and retry on the next read if it didn't arrive)
        if (dump.ReadCount == DD_ALERT_READS && !dump.Alerted && g_ClientPort != NULL) {
            dump.Alerted = DdAlert(DdFindDumper(&dump));
        }
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

// Called when the alert app connects - remember its connection, so alerts can be sent to it
static NTSTATUS FLTAPI DdConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);

    g_ClientPort = ClientPort;
    *ConnectionPortCookie = NULL;
    return STATUS_SUCCESS;
}

// Called when the alert app disconnects - close its connection, which resets g_ClientPort to NULL
static VOID FLTAPI DdDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);

    FltCloseClientPort(g_Filter, &g_ClientPort);
}

// Called on unload (fltmc unload) or when loading fails - undo whatever was set up, in reverse order
static NTSTATUS FLTAPI DdUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    // Stop the watching thread first, since it uses everything else
    if (g_Thread != NULL) {
        KeSetEvent(&g_Stop, IO_NO_INCREMENT, FALSE);
        KeWaitForSingleObject(g_Thread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_Thread);
    }

    if (g_Timer != NULL) {
        ExDeleteTimer(g_Timer, TRUE, TRUE, NULL);
    }

    if (g_ServerPort != NULL) {
        FltCloseCommunicationPort(g_ServerPort);
    }

    if (g_Filter != NULL) {
        FltUnregisterFilter(g_Filter);
    }

    for (ULONG i = 0; i < g_CanaryCount; i++) {
        MmFreeContiguousMemory(g_Canaries[i]);
    }

    return STATUS_SUCCESS;
}

// Describes our filter to the filter manager, which we only use for its alert port
static const FLT_REGISTRATION g_Registration = {
    .Size = sizeof(FLT_REGISTRATION),
    .Version = FLT_REGISTRATION_VERSION,
    .FilterUnloadCallback = DdUnload,
};

// Finds the physical address of a given byte of RAM, skipping the gaps that devices use
DD_INIT
static LONGLONG DdRamAddress(_In_ const PHYSICAL_MEMORY_RANGE *Ranges, _In_ LONGLONG Offset)
{
    while (Offset >= Ranges->NumberOfBytes.QuadPart) {
        Offset -= Ranges->NumberOfBytes.QuadPart;
        Ranges++;
    }

    return Ranges->BaseAddress.QuadPart + Offset;
}

// Plants one canary in each slice of the RAM - tiny slices first, so a dump runs into a few right away
DD_INIT
static NTSTATUS DdPlantCanaries(void)
{
    PPHYSICAL_MEMORY_RANGE ranges = MmGetPhysicalMemoryRanges();
    if (ranges == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Sum up the RAM (an empty range ends the list)
    LONGLONG ram = 0;
    for (ULONG i = 0; ranges[i].NumberOfBytes.QuadPart != 0; i++) {
        ram += ranges[i].NumberOfBytes.QuadPart;
    }

    // Slice i starts at i cubed units, so the slices keep growing
    const LONGLONG unit = ram / ((LONGLONG)DD_CANARIES * DD_CANARIES * DD_CANARIES);
    const PHYSICAL_ADDRESS noBoundary = { 0 };
    for (LONGLONG i = 0; i < DD_CANARIES; i++) {
        const PHYSICAL_ADDRESS lowest = { .QuadPart = DdRamAddress(ranges, unit * i * i * i) };
        const PHYSICAL_ADDRESS highest = { .QuadPart = DdRamAddress(ranges, unit * (i + 1) * (i + 1) * (i + 1) - 1) };

        // Skip the memory Windows keeps to itself
        if (lowest.QuadPart < DD_RESERVED_MEMORY) {
            continue;
        }

        // Plant the canary, unless the whole slice is in use
        UCHAR *canary = MmAllocateContiguousNodeMemory(PAGE_SIZE, lowest, highest, noBoundary, PAGE_READWRITE, MM_ANY_NODE_OK);
        if (canary != NULL) {
            g_Canaries[g_CanaryCount] = canary;
            g_CanaryCount++;
        }
    }
    ExFreePool(ranges);

    return g_CanaryCount >= DD_ALERT_READS ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

// Opens the alert port, for one app at a time
DD_INIT
static NTSTATUS DdOpenPort(void)
{

    // Let only admins and SYSTEM connect to it
    PSECURITY_DESCRIPTOR sd = NULL;
    NTSTATUS status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    UNICODE_STRING portName = RTL_CONSTANT_STRING(DD_PORT_NAME);
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
    status = FltCreateCommunicationPort(g_Filter, &g_ServerPort, &attributes, NULL, DdConnect, DdDisconnect, NULL, 1);
    FltFreeSecurityDescriptor(sd);
    return status;
}

// Starts the watching thread and the timer that wakes it
DD_INIT
static NTSTATUS DdStartWatching(void)
{
    KeInitializeEvent(&g_Stop, NotificationEvent, FALSE);
    g_Timer = ExAllocateTimer(NULL, NULL, EX_TIMER_HIGH_RESOLUTION);
    if (g_Timer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE thread;
    const NTSTATUS status = PsCreateSystemThread(&thread, THREAD_ALL_ACCESS, &attributes, NULL, NULL, DdWatch, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // Keep the thread object itself, so DdUnload can wait for the thread to exit
    NT_VERIFY(NT_SUCCESS(ObReferenceObjectByHandle(thread, SYNCHRONIZE, *PsThreadType, KernelMode, &g_Thread, NULL)));
    ZwClose(thread);

    ExSetTimer(g_Timer, -DD_CHECK_INTERVAL, DD_CHECK_INTERVAL, NULL);
    return STATUS_SUCCESS;
}

// Gives DriverEntry its standard type, so Code Analysis can check it
DRIVER_INITIALIZE DriverEntry;

// Entry point (fltmc load) - plant the canaries, open the alert port and start watching
_Use_decl_annotations_
DD_INIT
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS status = DdPlantCanaries();
    if (NT_SUCCESS(status)) {
        status = FltRegisterFilter(DriverObject, &g_Registration, &g_Filter);
    }
    if (NT_SUCCESS(status)) {
        status = DdOpenPort();
    }
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(g_Filter);
    }
    if (NT_SUCCESS(status)) {
        status = DdStartWatching();
    }

    // On failure, undo the completed steps
    if (!NT_SUCCESS(status)) {
        DdUnload(0);
    }

    return status;
}
