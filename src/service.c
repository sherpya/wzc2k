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
/* Only the service thread issues pipe I/O. Drain a cancelled operation before
 * reusing its OVERLAPPED or releasing the request and reply buffers. */
static DWORD finish_io(HANDLE pipe, HANDLE stop, OVERLAPPED *op, BOOL immediate, DWORD *size, DWORD timeout)
{
    if (immediate)
        return GetOverlappedResult(pipe, op, size, FALSE) ? ERROR_SUCCESS : GetLastError();
    DWORD error = GetLastError();
    if (error != ERROR_IO_PENDING)
        return error;
    HANDLE events[] = {stop, op->hEvent};
    DWORD start = GetTickCount();
    for (;;) {
        DWORD wait = WaitForMultipleObjects(2, events, FALSE, 40);
        if (wait == WAIT_OBJECT_0 + 1)
            return GetOverlappedResult(pipe, op, size, FALSE) ? ERROR_SUCCESS : GetLastError();
        if (wait != WAIT_TIMEOUT || (timeout != INFINITE && GetTickCount() - start >= timeout)) {
            error = wait == WAIT_FAILED    ? GetLastError()
                    : wait == WAIT_TIMEOUT ? ERROR_SEM_TIMEOUT
                                           : ERROR_OPERATION_ABORTED;
            CancelIo(pipe);
            GetOverlappedResult(pipe, op, size, TRUE);
            return error;
        }
        stations_tick();
    }
}
static DWORD serve(HANDLE pipe, HANDLE stop)
{
    OVERLAPPED op = {0};
    op.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!op.hEvent)
        return GetLastError();
    DWORD error = 0;
    while (WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
        DWORD size = 0;
        BOOL ok = ConnectNamedPipe(pipe, &op);
        error = finish_io(pipe, stop, &op, ok, &size, INFINITE);
        if (error && error != ERROR_PIPE_CONNECTED && error != ERROR_NO_DATA)
            break;
        if (error != ERROR_NO_DATA) {
            struct w2_command_msg command = {0};
            struct w2_reply reply = {0};
            ok = ReadFile(pipe, &command, sizeof(command), &size, &op);
            DWORD read_error = finish_io(pipe, stop, &op, ok, &size, 3000);
            if (!read_error && size == sizeof(command))
                stations_command(&command, &reply);
            else
                reply.error = ERROR_INVALID_DATA;
            SecureZeroMemory(&command, sizeof(command));
            if (!read_error) {
                ok = WriteFile(pipe, &reply, sizeof(reply), &size, &op);
                if (!finish_io(pipe, stop, &op, ok, &size, 3000) && size == sizeof(reply)) {
                    /* The ACK means the client has consumed the reply, so disconnect can discard the pipe buffers. */
                    BYTE ack;
                    ok = ReadFile(pipe, &ack, 1, &size, &op);
                    finish_io(pipe, stop, &op, ok, &size, 2000);
                }
            }
        }
        DisconnectNamedPipe(pipe);
        error = 0;
        stations_tick();
    }
    CloseHandle(op.hEvent);
    return error == ERROR_OPERATION_ABORTED ? ERROR_SUCCESS : error;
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
    HANDLE pipe = CreateNamedPipeW(W2_PIPE, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, sizeof(struct w2_reply),
                                   sizeof(struct w2_command_msg), 1000, &sa);
    LocalFree(sd);
    if (pipe == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        goto finish;
    }
    stations_start();
    report(SERVICE_RUNNING, 0);
    err = serve(pipe, stop_event);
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
