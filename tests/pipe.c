/* SPDX-License-Identifier: GPL-3.0-or-later
 * Exercise the production pipe server and client open/retry path without SCM or a dongle.
 */
#include <assert.h>
#include <stdio.h>
#define main service_main
#include "../src/service.c"
#undef main
#define wmain cli_main
#include "../src/client.c"
#include "../src/cli.c"
#undef wmain

static WCHAR name[80], view_name[100], key_name[100];
static HANDLE server_pipe, view_pipe, key_pipe, stop;
static LONG commands;
void stations_start(void)
{
}
void stations_stop(void)
{
}
void stations_tick(void)
{
}
void stations_command_bound(const struct w2_command_msg *request, ULONG binding, struct w2_reply *reply)
{
    if (request->command == CMD_SHOW_KEY) {
        strcpy(reply->text, "test fixture");
        return;
    }
    if (request->version == 2) {
        assert(request->command == CMD_SNAPSHOT || request->command == CMD_NETWORKS);
        assert(binding == 0);
        return;
    }
    assert(binding == 0);
    assert(request->version == 1 && request->command == CMD_LIST);
    ++commands;
    strcpy(reply->text, "No bound wireless interfaces.\n");
}
static DWORD WINAPI server(void *unused)
{
    (void)unused;
    return serve(server_pipe, view_pipe, key_pipe, stop);
}
static DWORD WINAPI list(void *unused)
{
    (void)unused;
    HANDLE p = open_service_pipe(name);
    assert(p != INVALID_HANDLE_VALUE);
    DWORD size;
    struct w2_command_msg request = {.version = 1, .command = CMD_LIST};
    struct w2_reply reply;
    assert(WriteFile(p, &request, sizeof(request), &size, NULL) && size == sizeof(request));
    assert(ReadFile(p, &reply, sizeof(reply), &size, NULL) && size == sizeof(reply));
    assert(!reply.error && !strcmp(reply.text, "No bound wireless interfaces.\n"));
    BYTE ack = 1;
    assert(WriteFile(p, &ack, 1, &size, NULL) && size == 1);
    CloseHandle(p);
    return 0;
}
/* The observation endpoint can return status but cannot change a profile.
 * The server ACL separately restricts connections to interactive users and administrators. */
static void check_command(const WCHAR *pipe_name, ULONG version, ULONG command, DWORD expected)
{
    HANDLE p = open_service_pipe(pipe_name);
    assert(p != INVALID_HANDLE_VALUE);
    struct w2_gui_request q = {.message = {.version = version, .command = command}};
    struct w2_reply r;
    DWORD size, length = version == 1 ? sizeof(q.message) : sizeof(q);
    assert(WriteFile(p, &q, length, &size, NULL) && size == length);
    assert(ReadFile(p, &r, sizeof(r), &size, NULL) && size == sizeof(r));
    assert(r.error == expected);
    BYTE ack = 1;
    WriteFile(p, &ack, 1, &size, NULL);
    CloseHandle(p);
}
int main(void)
{
    swprintf(name, ARRAYSIZE(name), L"\\\\.\\pipe\\wzc2k-test-%lu", GetCurrentProcessId());
    stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    assert(stop);
    server_pipe = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, sizeof(struct w2_reply),
                                   sizeof(struct w2_command_msg), 1000, NULL);
    assert(server_pipe != INVALID_HANDLE_VALUE);
    swprintf(view_name, ARRAYSIZE(view_name), L"%ls-view", name);
    view_pipe = CreateNamedPipeW(view_name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, sizeof(struct w2_reply),
                                 sizeof(struct w2_gui_request), 1000, NULL);
    assert(view_pipe != INVALID_HANDLE_VALUE);
    swprintf(key_name, ARRAYSIZE(key_name), L"%ls-key", name);
    key_pipe = CreateNamedPipeW(key_name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, sizeof(struct w2_reply),
                                sizeof(struct w2_gui_request), 1000, NULL);
    assert(key_pipe != INVALID_HANDLE_VALUE);
    HANDLE worker = CreateThread(NULL, 0, server, NULL, 0, NULL);
    assert(worker);
    /* A client opens the only instance and never submits a request. Concurrent lists must wait and recover. */
    HANDLE stalled = open_service_pipe(name);
    assert(stalled != INVALID_HANDLE_VALUE);
    HANDLE clients[3];
    for (unsigned i = 0; i < ARRAYSIZE(clients); ++i) {
        clients[i] = CreateThread(NULL, 0, list, NULL, 0, NULL);
        assert(clients[i]);
    }
    assert(WaitForMultipleObjects(ARRAYSIZE(clients), clients, TRUE, 15000) == WAIT_OBJECT_0);
    for (unsigned i = 0; i < ARRAYSIZE(clients); ++i)
        CloseHandle(clients[i]);
    CloseHandle(stalled);
    for (unsigned i = 0; i < 10; ++i)
        list(NULL);
    for (ULONG command = CMD_LIST; command <= CMD_SHOW_KEY; ++command) {
        BOOL allowed = command == CMD_SNAPSHOT || command == CMD_NETWORKS;
        check_command(view_name, 2, command, allowed ? ERROR_SUCCESS : ERROR_ACCESS_DENIED);
        check_command(view_name, 1, command, ERROR_ACCESS_DENIED);
        check_command(key_name, 1, command, command == CMD_SHOW_KEY ? ERROR_SUCCESS : ERROR_ACCESS_DENIED);
    }
    check_command(name, 1, CMD_SHOW_KEY, ERROR_ACCESS_DENIED);
    check_command(name, 2, CMD_SHOW_KEY, ERROR_ACCESS_DENIED);
    SetEvent(stop);
    assert(WaitForSingleObject(worker, 2000) == WAIT_OBJECT_0);
    DWORD result;
    assert(GetExitCodeThread(worker, &result) && result == 0 && commands == 13);
    CloseHandle(worker);
    CloseHandle(server_pipe);
    CloseHandle(view_pipe);
    CloseHandle(key_pipe);
    CloseHandle(stop);
    puts("Pipe passed: client timeouts, concurrent lists, observer permissions for both protocol versions and stop.");
    return 0;
}
