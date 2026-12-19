// Definitions shared by the driver and the alert app

#pragma once

// Name of the port the driver opens and the alert app connects to
#define DD_PORT_NAME L"\\dump-detector"

// The message the driver sends on each detection: the PID of the dumping process (0 if unknown)
typedef struct DD_ALERT {
    ULONG Pid;
} DD_ALERT;
