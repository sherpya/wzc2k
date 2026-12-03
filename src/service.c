/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#include "station.h"
#include <sddl.h>
static SERVICE_STATUS_HANDLE scm;
static SERVICE_STATUS state;
static HANDLE stop_event;
static void report(DWORD value, DWORD code)
{
    state.dwCurrentState = value;
    state.dwWin32ExitCode = code;
    state.dwControlsAccepted = value == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    state.dwWaitHint = value == SERVICE_STOP_PENDING ? 10000 : 0;
    SetServiceStatus(scm, &state);
}
static void WINAPI handler(DWORD cmd)
{
    if (cmd == SERVICE_CONTROL_STOP || cmd == SERVICE_CONTROL_SHUTDOWN) {
        report(SERVICE_STOP_PENDING, 0);
        SetEvent(stop_event);
    }
}
static void WINAPI run(DWORD argc, LPWSTR *argv)
{
    (void)argc;
    (void)argv;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD err = 0;
    state.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    scm = RegisterServiceCtrlHandlerW(L"Wzc2k", handler);
    if (!scm) {
        if (stop_event)
            CloseHandle(stop_event);
        return;
    }
    if (!stop_event) {
        report(SERVICE_STOPPED, ERROR_NOT_ENOUGH_MEMORY);
        return;
    }
    report(SERVICE_START_PENDING, 0);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYD:(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)",
                                                              SDDL_REVISION_1, &sd, NULL)) {
        err = GetLastError();
        goto finish;
    }
    SECURITY_ATTRIBUTES sa = {sizeof(sa), sd, FALSE};
    HANDLE pipe = CreateNamedPipeW(W2_PIPE, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT, 1, sizeof(struct w2_reply),
                                   sizeof(struct w2_command_msg), 1000, &sa);
    LocalFree(sd);
    if (pipe == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        goto finish;
    }
    stations_start();
    report(SERVICE_RUNNING, 0);
    BOOL client = FALSE;
    DWORD since = 0;
    while (WaitForSingleObject(stop_event, 40) == WAIT_TIMEOUT) {
        stations_tick();
        if (!client) {
            BOOL ok = ConnectNamedPipe(pipe, NULL);
            DWORD e = ok ? 0 : GetLastError();
            if (ok || e == ERROR_PIPE_CONNECTED) {
                client = TRUE;
                since = GetTickCount();
            } else if (e != ERROR_PIPE_LISTENING && e != ERROR_NO_DATA) {
                err = e;
                break;
            } else if (e == ERROR_NO_DATA)
                DisconnectNamedPipe(pipe);
        }
        if (client) {
            struct w2_command_msg command = {0};
            DWORD n;
            if (ReadFile(pipe, &command, sizeof(command), &n, NULL)) {
                struct w2_reply reply = {0};
                if (n != sizeof(command))
                    reply.error = ERROR_INVALID_DATA;
                else
                    stations_command(&command, &reply);
                SecureZeroMemory(&command, sizeof(command));
                if (WriteFile(pipe, &reply, sizeof(reply), &n, NULL) && n == sizeof(reply)) {
                    /* Keep the reply until consumed. Polling avoids blocking service shutdown on a stalled client. */
                    DWORD start = GetTickCount();
                    while (GetTickCount() - start < 2000 && WaitForSingleObject(stop_event, 15) == WAIT_TIMEOUT) {
                        BYTE ack;
                        DWORD got;
                        if (ReadFile(pipe, &ack, 1, &got, NULL) || GetLastError() == ERROR_BROKEN_PIPE)
                            break;
                        stations_tick();
                    }
                }
            } else {
                DWORD e = GetLastError();
                SecureZeroMemory(&command, sizeof(command));
                if (e == ERROR_NO_DATA && GetTickCount() - since < 3000)
                    continue;
            }
            DisconnectNamedPipe(pipe);
            client = FALSE;
        }
    }
    stations_stop();
    CloseHandle(pipe);
finish:
    report(SERVICE_STOPPED, err);
    CloseHandle(stop_event);
}
int main(void)
{
    SERVICE_TABLE_ENTRYW table[] = {{L"Wzc2k", run}, {NULL, NULL}};
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}
