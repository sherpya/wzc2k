/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#include <windows.h>
#include <winioctl.h>
#include <aclapi.h>
#include "client.h"
static BOOL trusted(HANDLE pipe)
{
    PSID owner;
    PSECURITY_DESCRIPTOR sd = NULL;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID system;
    if (!AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &system))
        return FALSE;
    DWORD e = GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &sd);
    BOOL ok = !e && owner && EqualSid(owner, system);
    if (sd)
        LocalFree(sd);
    FreeSid(system);
    return ok;
}
static HANDLE open_service_pipe(const WCHAR *name)
{
    DWORD start = GetTickCount();
    for (;;) {
        HANDLE pipe = CreateFileW(name,
                                  FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES |
                                      READ_CONTROL | SYNCHRONIZE,
                                  0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (pipe != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY)
            return pipe;
        DWORD elapsed = GetTickCount() - start;
        if (elapsed >= 10000) {
            SetLastError(ERROR_SEM_TIMEOUT);
            return INVALID_HANDLE_VALUE;
        }
        if (!WaitNamedPipeW(name, 10000 - elapsed))
            return INVALID_HANDLE_VALUE;
    }
}
DWORD w2_exchange(void *request, DWORD bytes, struct w2_reply *reply)
{
    const struct w2_command_msg *msg = request;
    BOOL observe = msg->version == 2 && (msg->command == CMD_SNAPSHOT || msg->command == CMD_NETWORKS);
    HANDLE pipe = open_service_pipe(msg->command == CMD_SHOW_KEY ? W2_KEY_PIPE : observe ? W2_VIEW_PIPE : W2_PIPE);
    DWORD error = ERROR_SUCCESS, mode = PIPE_READMODE_MESSAGE, n;
    if (pipe == INVALID_HANDLE_VALUE)
        error = GetLastError();
    else if (!trusted(pipe))
        error = ERROR_ACCESS_DENIED;
    else if (!SetNamedPipeHandleState(pipe, &mode, NULL, NULL))
        error = GetLastError();
    else if (!WriteFile(pipe, request, bytes, &n, NULL) || n != bytes)
        error = ERROR_WRITE_FAULT;
    SecureZeroMemory(request, bytes);
    if (!error) {
        if (!ReadFile(pipe, reply, sizeof(*reply), &n, NULL) || n != sizeof(*reply))
            error = ERROR_READ_FAULT;
        else {
            BYTE ack = 1;
            WriteFile(pipe, &ack, 1, &n, NULL);
        }
    }
    if (pipe != INVALID_HANDLE_VALUE)
        CloseHandle(pipe);
    return error;
}
