// dump-detector-alert: shows a popup whenever the driver reports a memory dump

#include <windows.h>
#include <fltUser.h>
#include <wtsapi32.h>
#include <stdio.h>
#include "dump-detector.h"

// One message as received from the driver: the filter manager's header, then our alert
typedef struct DD_MESSAGE {
    FILTER_MESSAGE_HEADER Header;
    DD_ALERT Alert;
} DD_MESSAGE;

// Waits for alerts from the driver and shows a popup for each, until the driver unloads
int wmain(void)
{
    HANDLE port;

    // Connect to the driver (a synchronous handle makes FilterGetMessage block until an alert)
    HRESULT hr = FilterConnectCommunicationPort(DD_PORT_NAME, FLT_PORT_FLAG_SYNC_HANDLE, NULL, 0, NULL, &port);
    if (FAILED(hr)) {
        fwprintf(stderr, L"Cannot connect to the dump-detector driver (0x%08lX). Is it loaded, and is this elevated?\n", (unsigned long)hr);
        return 1;
    }

    wprintf(L"dump-detector: watching for memory dumps (Ctrl+C to stop).\n");

    // Handle alerts one by one (FilterGetMessage fails once the driver unloads)
    DD_MESSAGE message;
    while (SUCCEEDED(hr = FilterGetMessage(port, &message.Header, sizeof message, NULL))) {
        WCHAR image[MAX_PATH] = L"unknown";
        DWORD size = ARRAYSIZE(image);

        // Get the dumping process's path, if it's still running
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, message.Alert.Pid);
        if (process != NULL) {
            if (!QueryFullProcessImageNameW(process, 0, image, &size)) {
                wcscpy_s(image, ARRAYSIZE(image), L"unknown");
            }
            CloseHandle(process);
        }

        WCHAR title[] = L"dump-detector";
        WCHAR text[MAX_PATH + 64];
        const int length = swprintf_s(text, ARRAYSIZE(text), L"Memory dumping detected!\n\nProcess: %ls (PID %lu)", image, message.Alert.Pid);

        // Show the popup without waiting for a click, since the driver can't send the next alert while we wait
        DWORD answer;
        WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, title, sizeof title, text, length * sizeof *text,
                        MB_ICONWARNING, 0, &answer, FALSE);
    }

    fwprintf(stderr, L"Lost the connection to the driver (0x%08lX).\n", (unsigned long)hr);
    return 1;
}
