/* SPDX-License-Identifier: GPL-3.0-or-later
 * Exercise the production pipe server and client open/retry path without SCM or a dongle.
 */
#include <assert.h>
#include <stdio.h>
#define main service_main
#include "../src/service.c"
#undef main
#define wmain cli_main
#include "../src/cli.c"
#undef wmain

static WCHAR name[80];
static HANDLE server_pipe, stop;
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
void stations_command(const struct w2_command_msg *request, struct w2_reply *reply)
{
    assert(request->version == 1 && request->command == CMD_LIST);
    ++commands;
    strcpy(reply->text, "No bound wireless interfaces.\n");
}
static DWORD WINAPI server(void *unused)
{
    (void)unused;
    return serve(server_pipe, stop);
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
int main(void)
{
    swprintf(name, ARRAYSIZE(name), L"\\\\.\\pipe\\wzc2k-test-%lu", GetCurrentProcessId());
    stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    assert(stop);
    server_pipe = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, sizeof(struct w2_reply),
                                   sizeof(struct w2_command_msg), 1000, NULL);
    assert(server_pipe != INVALID_HANDLE_VALUE);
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
    SetEvent(stop);
    assert(WaitForSingleObject(worker, 2000) == WAIT_OBJECT_0);
    DWORD result;
    assert(GetExitCodeThread(worker, &result) && result == 0 && commands == 13);
    CloseHandle(worker);
    CloseHandle(server_pipe);
    CloseHandle(stop);
    puts("Pipe passed: stalled client, three concurrent lists, ten consecutive lists and service stop.");
    return 0;
}
