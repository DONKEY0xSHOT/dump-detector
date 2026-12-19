// Definitions used only by the driver

#pragma once

#include <fltKernel.h>
#include <intrin.h>
#include "dump-detector.h"

// One millisecond in the kernel's time units
#define DD_MS (10LL * 1000)

// How many canary pages to spread across the physical memory
#define DD_CANARIES 256

// How much memory at the very start Windows keeps to itself - 1 MB
#define DD_RESERVED_MEMORY (1LL << 20)

// How many reads of different canaries it takes to alert, since only a dump reads several
#define DD_ALERT_READS 24

// Which byte of a canary to time (one per page, since reading more would prefetch the rest)
#define DD_PROBE_OFFSET 0x800

// How many pairs of reads to time this PC's memory with - about 250 ms, so an idle CPU has time to speed up
#define DD_CALIBRATION_PAIRS 1000000

// How often to check the canaries
#define DD_CHECK_INTERVAL DD_MS

// How long to check non-stop after a canary is read
#define DD_HURRY (100 * DD_MS)

// A longer gap than this between two checks means the PC was paused
#define DD_PAUSE (100 * DD_MS)

// Reads further apart than this belong to different dumps
#define DD_DUMP_GAP (60 * 1000 * DD_MS)

// Reads of the same canary further apart than this belong to different dumps too
#define DD_REREAD_GAP (1000 * DD_MS)

// How long to wait for a busy alert app - less than DD_PAUSE, so it can't make us ignore reads
#define DD_ALERT_TIMEOUT (50 * DD_MS)

// How many CPUs to look for the dumping process on - the most that Windows supports
#define DD_MAX_CPUS 2048

// How many equally fast CPUs to suspect at once, since more than that say nothing about who read the canary
#define DD_MAX_SUSPECTS 16

// How many CPU cycles apart two reads can be & still count as equally fast
#define DD_SAME_SPEED 10

// Puts a function in memory that is freed once the driver has loaded
#define DD_INIT __declspec(code_seg("INIT"))

// What all CPUs looked like right after a canary was read
typedef struct DD_SNAPSHOT {

    // The canary that was read
    const UCHAR *Canary;

    // The process each CPU was running & how many cycles it took to read the canary (0 if no such CPU)
    struct {
        ULONG Pid;
        ULONG Cycles;
    } Cpus[DD_MAX_CPUS];
} DD_SNAPSHOT;

// What we know about the dump in progress
typedef struct DD_DUMP {

    // When it last read each canary (0 if it didn't yet)
    ULONGLONG ReadTimes[DD_CANARIES];

    // When it last read any canary
    ULONGLONG LastRead;

    // The PIDs that may have made each of its first reads, used to find the dumping process
    ULONG Suspects[DD_ALERT_READS][DD_MAX_SUSPECTS];

    // How many CPUs were about as fast as the fastest one at each of these reads
    ULONG FastCpus[DD_ALERT_READS];

    // How many of its reads were noted so far
    ULONG ReadCount;

    // Whether the alert app was told about it
    BOOLEAN Alerted;
} DD_DUMP;
