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
static void transaction(HANDLE pipe, HANDLE stop, OVERLAPPED *op, BOOL observe)
{
    struct w2_gui_request command = {0};
    struct w2_reply reply = {0};
    DWORD size = 0;
    BOOL ok = ReadFile(pipe, &command, sizeof(command), &size, op);
    DWORD error = finish_io(pipe, stop, op, ok, &size, 3000);
    if (!error) {
        ULONG version = command.message.version;
        if (!((version == 1 && size == sizeof(command.message)) || (version == 2 && size == sizeof(command))))
            reply.error = ERROR_INVALID_DATA;
        else if (observe &&
                 (version != 2 || (command.message.command != CMD_SNAPSHOT && command.message.command != CMD_NETWORKS)))
            reply.error = ERROR_ACCESS_DENIED;
        else
            stations_command_bound(&command.message, command.binding, &reply);
    }
    SecureZeroMemory(&command, sizeof(command));
    if (error)
        return;
    ok = WriteFile(pipe, &reply, sizeof(reply), &size, op);
    if (!finish_io(pipe, stop, op, ok, &size, 3000) && size == sizeof(reply)) {
        BYTE ack;
        ok = ReadFile(pipe, &ack, 1, &size, op);
        finish_io(pipe, stop, op, ok, &size, 2000);
    }
}
static DWORD listen_pipe(HANDLE pipe, OVERLAPPED *op, BOOL *waiting)
{
    ResetEvent(op->hEvent);
    *waiting = FALSE;
    if (!ConnectNamedPipe(pipe, op)) {
        DWORD e = GetLastError();
        if (e == ERROR_IO_PENDING) {
            *waiting = TRUE;
            return ERROR_SUCCESS;
        }
        if (e != ERROR_PIPE_CONNECTED && e != ERROR_NO_DATA)
            return e;
    }
    SetEvent(op->hEvent);
    return ERROR_SUCCESS;
}
/* The kernel checks the administrative endpoint's DACL. The observation endpoint
 * only accepts the two named read operations, regardless of the caller's identity. */
static DWORD serve(HANDLE control, HANDLE view, HANDLE stop)
{
    HANDLE pipes[] = {control, view}, events[] = {stop, NULL, NULL};
    OVERLAPPED ops[2] = {0};
    BOOL waiting[2] = {0};
    DWORD error = ERROR_SUCCESS, size;
    for (size_t i = 0; i < 2; ++i) {
        events[i + 1] = ops[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!events[i + 1]) {
            error = GetLastError();
            break;
        }
        error = listen_pipe(pipes[i], ops + i, waiting + i);
        if (error)
            break;
    }
    while (!error) {
        DWORD wait = WaitForMultipleObjects(3, events, FALSE, 40);
        if (wait == WAIT_OBJECT_0)
            break;
        if (wait == WAIT_FAILED) {
            error = GetLastError();
            break;
        }
        if (wait != WAIT_TIMEOUT) {
            unsigned i = wait - WAIT_OBJECT_0 - 1;
            if (i >= 2) {
                error = ERROR_INVALID_DATA;
                break;
            }
            BOOL connected = !waiting[i] || GetOverlappedResult(pipes[i], ops + i, &size, FALSE);
            waiting[i] = FALSE;
            if (connected)
                transaction(pipes[i], stop, ops + i, i == 1);
            DisconnectNamedPipe(pipes[i]);
            error = listen_pipe(pipes[i], ops + i, waiting + i);
        }
        stations_tick();
    }
    for (size_t i = 0; i < 2; ++i) {
        if (waiting[i]) {
            CancelIo(pipes[i]);
            GetOverlappedResult(pipes[i], ops + i, &size, TRUE);
        }
        if (events[i + 1])
            CloseHandle(events[i + 1]);
    }
    return error;
}
static HANDLE endpoint(const WCHAR *name, const WCHAR *acl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl, SDDL_REVISION_1, &sd, NULL))
        return INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), sd, FALSE};
    HANDLE p = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, sizeof(struct w2_reply),
                                sizeof(struct w2_gui_request), 1000, &sa);
    DWORD error = GetLastError();
    LocalFree(sd);
    if (p == INVALID_HANDLE_VALUE)
        SetLastError(error);
    return p;
}
static void WINAPI run(DWORD argc, LPWSTR *argv)
{
    (void)argc;
    (void)argv;
    HANDLE view = INVALID_HANDLE_VALUE;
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
    HANDLE pipe = endpoint(W2_PIPE, L"O:SYD:(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)");
    if (pipe != INVALID_HANDLE_VALUE)
        view = endpoint(W2_VIEW_PIPE, L"O:SYD:(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120183;;;IU)");
    if (view == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        goto finish;
    }
    stations_start();
    report(SERVICE_RUNNING, 0);
    err = serve(pipe, view, stop_event);
    stations_stop();
finish:
    if (view != INVALID_HANDLE_VALUE)
        CloseHandle(view);
    if (pipe != INVALID_HANDLE_VALUE)
        CloseHandle(pipe);
    report(SERVICE_STOPPED, err);
    CloseHandle(stop_event);
}
int main(void)
{
    SERVICE_TABLE_ENTRYW table[] = {{L"Wzc2k", run}, {NULL, NULL}};
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}
