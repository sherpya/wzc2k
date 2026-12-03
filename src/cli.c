/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#include <windows.h>
#include <winioctl.h>
#include <aclapi.h>
#include <stdio.h>
#include "wire.h"
static int usage(void)
{
    fputs("Usage: wzc2k [--interface {GUID}] list|scan|status|disconnect|forget\n"
          "       wzc2k [--interface {GUID}] connect SSID\n",
          stderr);
    return 2;
}
static BOOL password(struct w2_command_msg *m)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode, n = 0;
    WCHAR buf[128] = {0};
    if (!GetConsoleMode(in, &mode) ||
        !SetConsoleMode(in, (mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & ~ENABLE_ECHO_INPUT))
        return FALSE;
    fputs("WPA2 passphrase: ", stderr);
    fflush(stderr);
    BOOL ok = ReadConsoleW(in, buf, 127, &n, NULL);
    SetConsoleMode(in, mode);
    fputc('\n', stderr);
    if (!ok || n == 127)
        ok = FALSE;
    while (n && (buf[n - 1] == '\r' || buf[n - 1] == '\n'))
        --n;
    if (n < 8 || n > 63)
        ok = FALSE;
    if (ok) {
        for (DWORD i = 0; i < n; ++i) {
            if (buf[i] < 32 || buf[i] > 126) {
                ok = FALSE;
                break;
            }
            m->password[i] = (BYTE)buf[i];
        }
        m->password_len = n;
    }
    SecureZeroMemory(buf, sizeof(buf));
    return ok;
}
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
        HANDLE pipe = CreateFileW(name, GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0, NULL, OPEN_EXISTING,
                                  SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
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
int wmain(int argc, WCHAR **argv)
{
    static const WCHAR *commands[] = {L"list", L"scan", L"connect", L"status", L"disconnect", L"forget"};
    struct w2_command_msg m = {.version = 1};
    int pos = 1;
    if (argc > 3 && !_wcsicmp(argv[pos], L"--interface")) {
        if (wcslen(argv[++pos]) != 38)
            return usage();
        wcscpy(m.guid, argv[pos++]);
    }
    if (pos >= argc)
        return usage();
    for (m.command = 0; m.command <= CMD_FORGET; ++m.command)
        if (!_wcsicmp(argv[pos], commands[m.command]))
            break;
    if (m.command > CMD_FORGET || argc - pos != (m.command == CMD_CONNECT ? 2 : 1))
        return usage();
    if (m.command == CMD_CONNECT) {
        int length =
            WideCharToMultiByte(CP_UTF8, 0, argv[pos + 1], wcslen(argv[pos + 1]), (char *)m.ssid, 32, NULL, NULL);
        if (!length)
            return usage();
        m.ssid_len = length;
        if (!password(&m)) {
            SecureZeroMemory(&m, sizeof(m));
            fputs("Enter an 8 to 63 character ASCII passphrase at the console.\n", stderr);
            return 1;
        }
    }
    HANDLE pipe = open_service_pipe(W2_PIPE);
    if (pipe == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        SecureZeroMemory(&m, sizeof(m));
        fprintf(stderr, "Cannot open the local wzc2k service (error %lu).\n", error);
        return 1;
    }
    DWORD mode = PIPE_READMODE_MESSAGE, n, err = 0;
    struct w2_reply r;
    if (!trusted(pipe))
        err = ERROR_ACCESS_DENIED;
    else if (!SetNamedPipeHandleState(pipe, &mode, NULL, NULL))
        err = GetLastError();
    else if (!WriteFile(pipe, &m, sizeof(m), &n, NULL) || n != sizeof(m))
        err = ERROR_WRITE_FAULT;
    SecureZeroMemory(&m, sizeof(m));
    if (!err) {
        if (!ReadFile(pipe, &r, sizeof(r), &n, NULL) || n != sizeof(r))
            err = ERROR_READ_FAULT;
        else {
            BYTE ack = 1;
            WriteFile(pipe, &ack, 1, &n, NULL);
            r.text[sizeof(r.text) - 1] = 0;
            fputs(r.text, stdout);
            err = r.error;
        }
    }
    CloseHandle(pipe);
    if (err)
        fprintf(stderr, "wzc2k error %lu\n", err);
    return err ? 1 : 0;
}
