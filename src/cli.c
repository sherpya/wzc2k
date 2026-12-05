/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#include <windows.h>
#include <winioctl.h>
#include <aclapi.h>
#include <stdio.h>
#include "client.h"
static int usage(void)
{
    fputs("Usage: wzc2k [--interface {GUID}] list|scan|status|disconnect|profiles\n"
          "       wzc2k [--interface {GUID}] connect|use|prefer|show-key SSID\n"
          "       wzc2k [--interface {GUID}] forget [SSID]\n",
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
int wmain(int argc, WCHAR **argv)
{
    static const WCHAR *const commands[] = {[CMD_LIST] = L"list",
                                            [CMD_SCAN] = L"scan",
                                            [CMD_CONNECT] = L"connect",
                                            [CMD_STATUS] = L"status",
                                            [CMD_DISCONNECT] = L"disconnect",
                                            [CMD_FORGET] = L"forget",
                                            [CMD_RESUME] = L"use",
                                            [CMD_PROFILES] = L"profiles",
                                            [CMD_PREFER] = L"prefer",
                                            [CMD_SHOW_KEY] = L"show-key"};
    struct w2_command_msg m = {.version = 1};
    int pos = 1;
    if (argc > 3 && !_wcsicmp(argv[pos], L"--interface")) {
        if (wcslen(argv[++pos]) != 38)
            return usage();
        wcscpy(m.guid, argv[pos++]);
    }
    if (pos >= argc)
        return usage();
    for (m.command = 0; m.command < ARRAYSIZE(commands); ++m.command)
        if (commands[m.command] && !_wcsicmp(argv[pos], commands[m.command]))
            break;
    BOOL named = m.command == CMD_CONNECT || m.command == CMD_RESUME || m.command == CMD_PREFER ||
                 m.command == CMD_SHOW_KEY || (m.command == CMD_FORGET && pos + 1 < argc);
    if (m.command == ARRAYSIZE(commands) || argc - pos != (named ? 2 : 1))
        return usage();
    if (named) {
        int length =
            WideCharToMultiByte(CP_UTF8, 0, argv[pos + 1], wcslen(argv[pos + 1]), (char *)m.ssid, 32, NULL, NULL);
        if (!length)
            return usage();
        m.ssid_len = length;
        if (m.command == CMD_CONNECT && !password(&m)) {
            SecureZeroMemory(&m, sizeof(m));
            fputs("Enter an 8 to 63 character ASCII passphrase at the console.\n", stderr);
            return 1;
        }
    }
    struct w2_reply r;
    DWORD err = w2_exchange(&m, sizeof(m), &r);
    if (!err) {
        r.text[sizeof(r.text) - 1] = 0;
        fputs(r.text, stdout);
        err = r.error;
        SecureZeroMemory(&r, sizeof(r));
    } else {
        fprintf(stderr, "Cannot communicate with the local wzc2k service (error %lu).\n", err);
        return 1;
    }
    if (err)
        fprintf(stderr, "wzc2k error %lu\n", err);
    return err ? 1 : 0;
}
