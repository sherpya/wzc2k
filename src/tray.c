/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#ifndef UNICODE
#define UNICODE
#endif
#define _UNICODE
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <stdio.h>
#include "client.h"
#include "access.h"
#include "trayres.h"

#define HOST_CLASS L"Wzc2kTrayHost"
#define WM_TRAY (WM_APP + 1)
#define WM_RESULT (WM_APP + 2)
#define WM_SHOW_NETWORKS (WM_APP + 3)

struct task {
    struct w2_gui_request request;
    struct w2_adapter target;
    DWORD command, error;
    USHORT revision;
    volatile LONG finished;
    BOOL automatic;
    struct w2_reply reply;
};
static HINSTANCE instance;
static HWND host, dialog, list, password_dialog, status_dialog;
static HICON icons[7];
static HIMAGELIST signals;
static BOOL icon_added, admin, busy, pending_scan;
static struct task *pending, *active;
static struct w2_snapshot adapters;
static struct w2_adapter selected;
static struct w2_networks networks;
static ULONG announced[W2_STATIONS];
static DWORD service_error, scan_error;
static BOOL received_scan;
static USHORT displayed_revision;
static UINT taskbar_restart;
static LANGID preferred_language;
static BOOL extended_icons;
static WCHAR strings[S_LAST - S_TITLE + 1][140];

static HICON application_icon(BOOL small)
{
    return LoadImageW(instance, MAKEINTRESOURCEW(IDI_WIRELESS), IMAGE_ICON,
                      GetSystemMetrics(small ? SM_CXSMICON : SM_CXICON),
                      GetSystemMetrics(small ? SM_CYSMICON : SM_CYICON), LR_SHARED);
}
static void set_window_icons(HWND wnd)
{
    SendMessageW(wnd, WM_SETICON, ICON_SMALL, (LPARAM)application_icon(TRUE));
    SendMessageW(wnd, WM_SETICON, ICON_BIG, (LPARAM)application_icon(FALSE));
}

static const WCHAR *label(UINT id)
{
    return strings[id - S_TITLE];
}
static BOOL load_language(LANGID language)
{
    LANGID lang = PRIMARYLANGID(language) == LANG_ITALIAN ? MAKELANGID(LANG_ITALIAN, SUBLANG_ITALIAN)
                                                          : MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US);
    for (UINT id = S_TITLE; id <= S_LAST; ++id) {
        HRSRC res = FindResourceExW(instance, RT_STRING, MAKEINTRESOURCEW(1 + (id >> 4)), lang);
        if (!res)
            return FALSE;
        const WCHAR *p = LockResource(LoadResource(instance, res));
        if (!p)
            return FALSE;
        for (UINT j = 0; j < (id & 15); ++j)
            p += 1 + *p;
        if (!*p || *p >= ARRAYSIZE(strings[0]))
            return FALSE;
        memcpy(strings[id - S_TITLE], p + 1, *p * sizeof(WCHAR));
        strings[id - S_TITLE][*p] = 0;
    }
    return TRUE;
}
static DWORD read_preference(const WCHAR *setting)
{
    HKEY key;
    DWORD value = 0, type = 0, size = sizeof(value);
    if (!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\wzc2k", 0, KEY_QUERY_VALUE, &key)) {
        if (RegQueryValueExW(key, setting, NULL, &type, (BYTE *)&value, &size) || type != REG_DWORD ||
            size != sizeof(value))
            value = 0;
        RegCloseKey(key);
    }
    return value;
}
static void save_preference(const WCHAR *setting, DWORD value)
{
    HKEY key;
    if (!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\wzc2k", 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL)) {
        RegSetValueExW(key, setting, 0, REG_DWORD, (const BYTE *)&value, sizeof(value));
        RegCloseKey(key);
    }
}
static void ssid_text(const BYTE *ssid, UINT n, WCHAR out[129])
{
    if (!n) {
        lstrcpynW(out, label(S_HIDDEN), 129);
        return;
    }
    /* Render arbitrary octets losslessly when not valid printable UTF-8. */
    char roundtrip[33];
    int chars = MultiByteToWideChar(CP_UTF8, 0, (const char *)ssid, n, out, 128);
    BOOL plain = chars > 0 &&
                 WideCharToMultiByte(CP_UTF8, 0, out, chars, roundtrip, sizeof(roundtrip), NULL, NULL) == (int)n &&
                 !memcmp(roundtrip, ssid, n);
    for (int i = 0; i < chars; ++i)
        if (out[i] < 32 || (out[i] >= 127 && out[i] <= 159) || (out[i] >= 0x202a && out[i] <= 0x202e) ||
            (out[i] >= 0x2066 && out[i] <= 0x2069))
            plain = FALSE;
    if (plain) {
        out[chars] = 0;
        return;
    }
    WCHAR *p = out;
    for (UINT i = 0; i < n; ++i) {
        if (ssid[i] >= 32 && ssid[i] < 127 && ssid[i] != '\\')
            *p++ = ssid[i];
        else {
            swprintf(p, 5, L"\\x%02X", ssid[i]);
            p += 4;
        }
    }
    *p = 0;
}
static BOOL same(const struct w2_adapter *a, const struct w2_adapter *b)
{
    return a->id && a->id == b->id && !wcscmp(a->guid, b->guid);
}
static struct w2_status *current(void)
{
    for (ULONG i = 0; i < adapters.count; ++i)
        if (same(&adapters.stations[i].adapter, &selected))
            return &adapters.stations[i];
    return NULL;
}
static int strength(LONG dbm)
{
    return dbm >= -55 ? 3 : dbm >= -67 ? 2 : dbm >= -80 ? 1 : 0;
}
static const struct w2_network *choice(void)
{
    int row = ListView_GetNextItem(list, -1, LVNI_SELECTED);
    return row >= 0 && (ULONG)row < networks.count ? &networks.items[row] : NULL;
}
static UINT phase_label(ULONG phase)
{
    switch (phase) {
    case SEARCH:
        return S_SEARCH;
    case JOIN:
        return S_JOIN;
    case HANDSHAKE:
        return S_AUTH;
    case RETRY:
        return S_RETRY;
    case ONLINE:
        return S_ONLINE;
    default:
        return S_IDLE;
    }
}
static UINT state_label(const struct w2_status *s)
{
    if (!s)
        return service_error ? S_SERVICE : S_NONE;
    if (s->phase == ONLINE && (!s->address[0] || !strcmp(s->address, "0.0.0.0")))
        return S_IP;
    return phase_label(s->phase);
}
static void summary(const struct w2_status *s, WCHAR out[320])
{
    lstrcpynW(out, label(state_label(s)), 320);
    if (s && s->ssid_len && s->phase != IDLE) {
        WCHAR name[129];
        ssid_text(s->ssid, s->ssid_len, name);
        swprintf(out, 320, L"%ls - %ls", name, label(state_label(s)));
    }
}
static void tray_icon(BOOL balloon)
{
    const struct w2_status *s = current();
    NOTIFYICONDATAW nid = {0};
    nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    nid.hWnd = host;
    nid.uID = 1;
    if (!s) {
        if (icon_added)
            Shell_NotifyIconW(NIM_DELETE, &nid);
        icon_added = FALSE;
        return;
    }
    UINT icon = IDI_IDLE;
    if (s->phase == ONLINE)
        icon = IDI_SIGNAL1 + strength(s->rssi);
    else if (s->error || s->unsupported)
        icon = IDI_WIFI_ERROR;
    else if (s->phase != IDLE)
        icon = IDI_BUSY;
    nid.hIcon = icons[icon - IDI_IDLE];
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    nid.uCallbackMessage = WM_TRAY;
    WCHAR text[320];
    summary(s, text);
    lstrcpynW(nid.szTip, text, ARRAYSIZE(nid.szTip));
    if (balloon) {
        nid.uFlags |= NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO;
        nid.uTimeout = 10000;
        lstrcpynW(nid.szInfoTitle, label(S_NEW), ARRAYSIZE(nid.szInfoTitle));
        lstrcpynW(nid.szInfo, label(S_CLICK), ARRAYSIZE(nid.szInfo));
    }
    BOOL added = !icon_added;
    icon_added = Shell_NotifyIconW(added ? NIM_ADD : NIM_MODIFY, &nid);
    if (added && icon_added) {
        nid.uVersion = NOTIFYICON_VERSION;
        Shell_NotifyIconW(NIM_SETVERSION, &nid);
    }
}
static void update_status(void);
static UINT password_hint(const struct w2_status *s)
{
    if (s->error == ERROR_LOGON_FAILURE)
        return S_KEY_FAIL;
    if (s->phase == IDLE && s->failed_phase == HANDSHAKE &&
        (s->error == ERROR_TIMEOUT || s->error == ERROR_CONNECTION_ABORTED))
        return S_AUTH_INCOMPLETE;
    return 0;
}
static void controls(void)
{
    if (IsWindowVisible(status_dialog))
        update_status();
    struct w2_status *s = current();
    const struct w2_network *n = choice();
    WCHAR text[320];
    summary(s, text);
    SetDlgItemTextW(dialog, IDC_STATE, text);
    const WCHAR *hint = L"";
    UINT key_hint = s ? password_hint(s) : 0;
    if (s && s->unsupported)
        hint = label(S_UNSUPPORTED);
    else if (key_hint)
        hint = label(key_hint);
    else if (s && s->phase == IDLE && s->failed_phase == JOIN && s->error == ERROR_TIMEOUT)
        hint = label(S_JOIN_TIMEOUT);
    else if (s && s->profile_error) {
        swprintf(text, 320, L"%ls (%lu)", label(S_PROFILE_ERROR), s->profile_error);
        hint = text;
    } else if (scan_error || service_error || (s && s->error)) {
        swprintf(text, 320, L"%ls %lu", label(S_ERROR),
                 scan_error      ? scan_error
                 : service_error ? service_error
                                 : s->error);
        hint = text;
        if (s && s->error && !scan_error && !service_error)
            swprintf(text, 320, L"%ls (%ls %lu)", label(phase_label(s->failed_phase)), label(S_ERROR), s->error);
    } else if (s && pending_scan)
        hint = label(S_SCANNING);
    else if (s && received_scan && !networks.count)
        hint = label(S_EMPTY);
    SetDlgItemTextW(dialog, IDC_HINT, hint);
    EnableWindow(GetDlgItem(dialog, IDC_CONNECT), s && !s->unsupported && n && n->length && n->security == W2_PERSONAL);
    EnableWindow(GetDlgItem(dialog, IDC_REFRESH), s && !pending_scan);
    EnableWindow(GetDlgItem(dialog, IDC_STATUS), s != NULL);
    EnableWindow(GetDlgItem(dialog, IDC_DISCONNECT), s && s->phase != IDLE);
}
static void clear_scan(void)
{
    networks.count = 0;
    received_scan = FALSE;
    scan_error = 0;
    pending_scan = FALSE;
    ListView_DeleteAllItems(list);
}
static DWORD WINAPI transact(void *arg)
{
    struct task *t = arg;
    struct w2_gui_request request = t->request;
    SecureZeroMemory(t->request.message.password, sizeof(t->request.message.password));
    t->request.message.password_len = 0;
    t->error = w2_exchange(&request, sizeof(request), &t->reply);
    if (!t->error)
        t->error = t->reply.error;
    InterlockedExchange(&t->finished, TRUE);
    PostMessageW(host, WM_RESULT, 0, 0);
    return 0;
}
static void start_task(struct task *t)
{
    active = t;
    HANDLE thread = CreateThread(NULL, 0, transact, t, 0, NULL);
    busy = TRUE;
    if (thread)
        CloseHandle(thread);
    else {
        t->error = GetLastError();
        InterlockedExchange(&t->finished, TRUE);
        PostMessageW(host, WM_RESULT, 0, 0);
    }
}
static void discard(struct task *t)
{
    if (t) {
        SecureZeroMemory(t, sizeof(*t));
        free(t);
    }
}
static void submit(DWORD op, const struct w2_command_msg *payload, BOOL automatic)
{
    if (op == CMD_SNAPSHOT && busy)
        return;
    struct task *t = calloc(1, sizeof(*t));
    if (!t)
        return;
    if (payload)
        t->request.message = *payload;
    t->command = t->request.message.command = op;
    t->request.message.version = 2;
    t->target = selected;
    t->automatic = automatic;
    if (op != CMD_SNAPSHOT) {
        t->revision = current() ? current()->profile_revision : 0;
        t->request.binding = selected.id;
        wcscpy(t->request.message.guid, selected.guid);
    }
    if (busy) {
        if (pending && op == CMD_NETWORKS) {
            discard(t);
            return;
        }
        if (pending && pending->command == CMD_NETWORKS && same(&selected, &pending->target))
            pending_scan = active->command == CMD_NETWORKS && same(&selected, &active->target);
        discard(pending);
        pending = t;
    } else
        start_task(t);
    if (op == CMD_NETWORKS) {
        pending_scan = TRUE;
        controls();
    }
}
static int compare_network(const void *av, const void *bv)
{
    const struct w2_network *a = av, *b = bv;
    return a->rssi > b->rssi ? -1 : a->rssi < b->rssi ? 1 : 0;
}
static void show_rows(struct w2_networks *rows)
{
    struct w2_network old = {0};
    BOOL had = choice() != NULL;
    if (had)
        old = *choice();
    ListView_DeleteAllItems(list);
    networks = *rows;
    qsort(networks.items, networks.count, sizeof(networks.items[0]), compare_network);
    int select = -1;
    for (ULONG i = 0; i < networks.count; ++i) {
        const struct w2_network *n = &networks.items[i];
        WCHAR name[129], signal[32];
        ssid_text(n->ssid, n->length, name);
        swprintf(signal, ARRAYSIZE(signal), L"%ld", n->rssi);
        LVITEMW item = {0};
        item.iItem = (int)i;
        item.mask = LVIF_TEXT | LVIF_IMAGE;
        item.pszText = name;
        item.iImage = strength(n->rssi);
        ListView_InsertItem(list, &item);
        ListView_SetItemText(list, (int)i, 1, signal);
        ListView_SetItemText(list, (int)i, 2,
                             (WCHAR *)label(n->security == W2_PERSONAL         ? S_PERSONAL
                                            : n->security == W2_OTHER_SECURITY ? S_PROTECTED
                                                                               : S_OPEN));
        ListView_SetItemText(list, (int)i, 3, (WCHAR *)(n->saved ? label(S_YES) : L""));
        if (had && n->length == old.length && n->security == old.security && !memcmp(n->ssid, old.ssid, n->length))
            select = (int)i;
        if (select < 0 && n->saved)
            select = (int)i;
    }
    if (select < 0 && networks.count)
        select = 0;
    if (select >= 0)
        ListView_SetItemState(list, select, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    received_scan = TRUE;
}
static void select_adapter(struct w2_adapter next)
{
    if (!same(&selected, &next)) {
        if (password_dialog)
            EndDialog(password_dialog, IDCANCEL);
        selected = next;
        clear_scan();
        if (next.id && IsWindowVisible(dialog))
            submit(CMD_NETWORKS, NULL, FALSE);
    }
}
static void update_adapters(const struct w2_snapshot *snap)
{
    BOOL changed = adapters.count != snap->count;
    ULONG seen[W2_STATIONS] = {0};
    for (ULONG i = 0; i < snap->count; ++i) {
        const struct w2_status *s = &snap->stations[i];
        if (!same(&s->adapter, &adapters.stations[i].adapter) ||
            strcmp(s->description, adapters.stations[i].description))
            changed = TRUE;
        for (ULONG j = 0; j < adapters.count; ++j)
            if (same(&s->adapter, &adapters.stations[j].adapter))
                seen[i] = announced[j];
    }
    memcpy(announced, seen, sizeof(seen));
    adapters = *snap;
    if (changed) {
        HWND combo = GetDlgItem(dialog, IDC_ADAPTER);
        SendMessageW(combo, CB_RESETCONTENT, 0, 0);
        ULONG pos = 0;
        for (ULONG i = 0; i < adapters.count; ++i) {
            struct w2_status *s = &adapters.stations[i];
            WCHAR display[220], desc[140];
            MultiByteToWideChar(CP_ACP, 0, s->description, -1, desc, ARRAYSIZE(desc));
            swprintf(display, ARRAYSIZE(display), L"%ls%ls%ls", desc, *desc ? L"  " : L"", s->adapter.guid);
            SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)display);
            if (same(&selected, &s->adapter))
                pos = i;
        }
        SendMessageW(combo, CB_SETCURSEL, pos, 0);
        select_adapter(adapters.stations[pos].adapter);
    }
    struct w2_status *s = current();
    if (s && received_scan && displayed_revision != s->profile_revision && !busy && IsWindowVisible(dialog))
        submit(CMD_PROFILES, NULL, TRUE);
    if (s && !s->saved && !s->loading && !s->unsupported && !announced[s - adapters.stations] && s->phase == IDLE &&
        !pending_scan && !IsWindowVisible(dialog)) {
        announced[s - adapters.stations] = 1;
        submit(CMD_NETWORKS, NULL, TRUE);
    }
}
static void show_profiles(struct task *t);
static INT_PTR CALLBACK key_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp);
static void mark_saved(const BYTE *ssid, ULONG length, BOOL saved)
{
    for (ULONG i = 0; i < networks.count; ++i) {
        struct w2_network *n = &networks.items[i];
        if (n->security == W2_PERSONAL && n->length == length && !memcmp(n->ssid, ssid, length)) {
            n->saved = saved;
            ListView_SetItemText(list, (int)i, 3, (WCHAR *)(saved ? label(S_YES) : L""));
        }
    }
}
static INT_PTR CALLBACK show_key_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_INITDIALOG) {
        struct task *task = (void *)lp;
        WCHAR key[65] = {0};
        size_t n = 0;
        while (n <= 63 && task->reply.text[n] && task->reply.text[n] != '\n')
            ++n;
        if (n <= 63)
            MultiByteToWideChar(CP_ACP, 0, task->reply.text, n, key, ARRAYSIZE(key) - 1);
        SetWindowTextW(wnd, label(S_KEY_TITLE));
        SetDlgItemTextW(wnd, IDOK, label(S_CLOSE));
        SetDlgItemTextW(wnd, IDC_KEY, key);
        SecureZeroMemory(key, sizeof(key));
        SecureZeroMemory(&task->reply, sizeof(task->reply));
        return TRUE;
    }
    if (msg == WM_CLOSE || (msg == WM_COMMAND && (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL))) {
        SetDlgItemTextW(wnd, IDC_KEY, L"");
        EndDialog(wnd, IDOK);
        return TRUE;
    }
    return FALSE;
}
static void complete(struct task *t)
{
    busy = FALSE;
    active = NULL;
    /* Start the queued user action before a snapshot can schedule an automatic scan. */
    if (pending) {
        struct task *p = pending;
        pending = NULL;
        start_task(p);
    }
    if (t->command == CMD_SNAPSHOT) {
        service_error = t->error;
        if (t->error || t->reply.snapshot.count > W2_STATIONS)
            memset(&t->reply.snapshot, 0, sizeof(t->reply.snapshot));
        update_adapters(&t->reply.snapshot);
    } else if (same(&selected, &t->target)) {
        if (t->command == CMD_NETWORKS) {
            pending_scan = active && active->command == CMD_NETWORKS && same(&selected, &active->target);
            if (t->reply.networks.count > W2_NETWORKS)
                t->error = ERROR_INVALID_DATA;
            if (!t->error) {
                for (ULONG i = 0; i < t->reply.networks.count; ++i)
                    if (t->reply.networks.items[i].length > 32)
                        t->error = ERROR_INVALID_DATA;
            }
            if (!t->error) {
                show_rows(&t->reply.networks);
                displayed_revision = t->revision;
            }
        }
        if (t->command == CMD_PROFILES && !t->error)
            show_profiles(t);
        if (t->command == CMD_SHOW_KEY && !t->error)
            DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_SHOW_KEY), dialog, show_key_proc, (LPARAM)t);
        struct w2_command_msg *m = &t->request.message;
        if (t->command == CMD_FORGET && !t->error)
            mark_saved(m->ssid, m->ssid_len, FALSE);
        if (t->command == CMD_RESUME && t->error == ERROR_NOT_FOUND) {
            /* The profile may have been removed by another local client since the scan. */
            mark_saved(m->ssid, m->ssid_len, FALSE);
            if (!busy && DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_KEY), dialog, key_proc, (LPARAM)m) == IDOK &&
                same(&t->target, &selected))
                submit(CMD_CONNECT, m, FALSE);
            t->error = ERROR_SUCCESS;
        }
        if (!t->automatic || t->error)
            scan_error = t->error;
        if (!(t->automatic && t->command == CMD_PROFILES) &&
            (t->command != CMD_NETWORKS || t->error == ERROR_DEVICE_NOT_CONNECTED))
            submit(CMD_SNAPSHOT, NULL, FALSE);
    }
    BOOL notify = t->command == CMD_NETWORKS && t->automatic && !t->error && same(&selected, &t->target) &&
                  networks.count && !IsWindowVisible(dialog);
    controls();
    tray_icon(notify);
    discard(t);
}
static void show_networks(void)
{
    if (password_dialog) {
        SetForegroundWindow(password_dialog);
        return;
    }
    BOOL open = !IsWindowVisible(dialog);
    if (status_dialog)
        ShowWindow(status_dialog, SW_HIDE);
    ShowWindow(dialog, SW_RESTORE);
    SetForegroundWindow(dialog);
    if (!open)
        return;
    submit(CMD_SNAPSHOT, NULL, FALSE);
    if (selected.id && !pending_scan)
        submit(CMD_NETWORKS, NULL, FALSE);
}
static void password_visibility(HWND wnd, BOOL visible)
{
    HWND edit = GetDlgItem(wnd, IDC_KEY), button = GetDlgItem(wnd, IDC_REVEAL_TYPED);
    const WCHAR *caption = label(visible ? S_MASK_TYPED : S_REVEAL_TYPED);
    SendMessageW(edit, EM_SETPASSWORDCHAR, visible ? 0 : L'*', 0);
    InvalidateRect(edit, NULL, TRUE);
    SendMessageW(button, BM_SETCHECK, visible ? BST_CHECKED : BST_UNCHECKED, 0);
    HICON icon = LoadImageW(instance, MAKEINTRESOURCEW(visible ? IDI_EYE : IDI_EYE_OFF), IMAGE_ICON, 16, 16, LR_SHARED);
    SendMessageW(button, BM_SETIMAGE, IMAGE_ICON, (LPARAM)icon);
    SetWindowTextW(button, caption);
}
static INT_PTR CALLBACK key_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_INITDIALOG) {
        struct w2_command_msg *m = (void *)lp;
        SetWindowLongPtrW(wnd, DWLP_USER, lp);
        password_dialog = wnd;
        SetWindowTextW(wnd, label(S_KEY_TITLE));
        SetDlgItemTextW(wnd, IDC_KEY_LABEL, label(S_KEY));
        SetDlgItemTextW(wnd, IDOK, label(S_CONNECT));
        SetDlgItemTextW(wnd, IDCANCEL, label(S_CANCEL));
        WCHAR name[129];
        ssid_text(m->ssid, m->ssid_len, name);
        SetDlgItemTextW(wnd, IDC_SSID, name);
        SendDlgItemMessageW(wnd, IDC_KEY, EM_LIMITTEXT, 63, 0);
        HWND tip =
            CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, NULL, WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
                            CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, wnd, NULL, instance, NULL);
        if (tip) {
            TOOLINFOW tool = {0};
            tool.cbSize = TTTOOLINFOW_V1_SIZE;
            tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
            tool.hwnd = wnd;
            tool.uId = (UINT_PTR)GetDlgItem(wnd, IDC_REVEAL_TYPED);
            tool.lpszText = LPSTR_TEXTCALLBACKW;
            SendMessageW(tip, TTM_ADDTOOLW, 0, (LPARAM)&tool);
        }
        password_visibility(wnd, FALSE);
        SetFocus(GetDlgItem(wnd, IDC_KEY));
        return FALSE;
    }
    if (msg == WM_NOTIFY && ((NMHDR *)lp)->code == TTN_GETDISPINFOW) {
        NMTTDISPINFOW *info = (void *)lp;
        BOOL visible = !SendDlgItemMessageW(wnd, IDC_KEY, EM_GETPASSWORDCHAR, 0, 0);
        info->lpszText = (WCHAR *)label(visible ? S_MASK_TYPED : S_REVEAL_TYPED);
        return TRUE;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == IDC_REVEAL_TYPED && HIWORD(wp) == BN_CLICKED) {
        password_visibility(wnd, SendDlgItemMessageW(wnd, IDC_REVEAL_TYPED, BM_GETCHECK, 0, 0) == BST_CHECKED);
        SetFocus(GetDlgItem(wnd, IDC_KEY));
        return TRUE;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == IDOK) {
        struct w2_command_msg *m = (void *)GetWindowLongPtrW(wnd, DWLP_USER);
        WCHAR key[65];
        UINT n = GetDlgItemTextW(wnd, IDC_KEY, key, ARRAYSIZE(key));
        BOOL valid = n >= 8 && n <= 63;
        for (UINT i = 0; i < n && valid; ++i)
            valid = key[i] >= 32 && key[i] <= 126;
        if (valid) {
            for (UINT i = 0; i < n; ++i)
                m->password[i] = (BYTE)key[i];
            m->password_len = n;
        }
        SecureZeroMemory(key, sizeof(key));
        if (!valid) {
            MessageBoxW(wnd, label(S_KEY_INVALID), label(S_KEY_TITLE), MB_ICONINFORMATION);
            return TRUE;
        }
        SetDlgItemTextW(wnd, IDC_KEY, L"");
        EndDialog(wnd, IDOK);
        return TRUE;
    }
    if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL)) {
        EndDialog(wnd, IDCANCEL);
        return TRUE;
    }
    if (msg == WM_DESTROY) {
        password_dialog = NULL;
    }
    return FALSE;
}
static BOOL prepare_action(HWND owner, UINT action, BOOL saved, const struct w2_adapter *target,
                           struct w2_command_msg *m)
{
    const struct w2_status *s = current();
    if (action == IDC_CONNECT && saved && s && s->error && s->ssid_len == m->ssid_len &&
        !memcmp(s->ssid, m->ssid, m->ssid_len) && (password_hint(s) || (s->phase == IDLE && !s->saved)))
        action = IDC_CHANGE_KEY;
    switch (action) {
    case IDC_CONNECT:
        if (saved) {
            m->command = CMD_RESUME;
            break;
        }
        /* fall through */
    case IDC_CHANGE_KEY:
        if (DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_KEY), owner, key_proc, (LPARAM)m) != IDOK)
            return FALSE;
        m->command = CMD_CONNECT;
        break;
    case IDC_FORGET: {
        WCHAR name[129], question[320];
        ssid_text(m->ssid, m->ssid_len, name);
        swprintf(question, ARRAYSIZE(question), label(S_REMOVE), name);
        if (!saved || MessageBoxW(owner, question, label(S_TITLE), MB_YESNO | MB_DEFBUTTON2) != IDYES)
            return FALSE;
        m->command = CMD_FORGET;
        break;
    }
    case IDC_DISCONNECT:
        m->command = CMD_DISCONNECT;
        break;
    case IDC_SHOW_KEY:
        if (!saved || !admin)
            return FALSE;
        m->command = CMD_SHOW_KEY;
        break;
    case IDC_PREFER:
        if (!saved)
            return FALSE;
        m->command = CMD_PREFER;
        break;
    default:
        return FALSE;
    }
    return same(target, &selected);
}
static INT_PTR CALLBACK profiles_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
    struct task *t = (void *)GetWindowLongPtrW(wnd, DWLP_USER);
    if (msg == WM_INITDIALOG) {
        t = (void *)lp;
        SetWindowLongPtrW(wnd, DWLP_USER, lp);
        SetWindowTextW(wnd, label(S_PROFILES_TITLE));
        const int controls[] = {IDC_PREFER, IDC_CONNECT, IDC_CHANGE_KEY, IDC_SHOW_KEY, IDC_FORGET, IDCANCEL};
        const int labels[] = {S_PREFER, S_CONNECT, S_CHANGE_KEY, S_SHOW_KEY, S_FORGET, S_CLOSE};
        for (size_t i = 0; i < ARRAYSIZE(controls); ++i) {
            SetDlgItemTextW(wnd, controls[i], label(labels[i]));
            EnableWindow(GetDlgItem(wnd, controls[i]),
                         controls[i] == IDCANCEL ||
                             (t->reply.networks.count && (controls[i] != IDC_SHOW_KEY || admin)));
        }
        for (ULONG i = 0; i < t->reply.networks.count; ++i) {
            const struct w2_network *item = &t->reply.networks.items[i];
            WCHAR text[129];
            ssid_text(item->ssid, item->length, text);
            SendDlgItemMessageW(wnd, IDC_PROFILE_LIST, LB_ADDSTRING, 0, (LPARAM)text);
        }
        SendDlgItemMessageW(wnd, IDC_PROFILE_LIST, LB_SETCURSEL, 0, 0);
        return TRUE;
    }
    if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL)) {
        EndDialog(wnd, IDCANCEL);
        return TRUE;
    }
    if (msg != WM_COMMAND)
        return FALSE;
    UINT action = LOWORD(wp);
    if (action != IDC_PREFER && action != IDC_CONNECT && action != IDC_CHANGE_KEY && action != IDC_SHOW_KEY &&
        action != IDC_FORGET)
        return FALSE;
    ULONG index = SendDlgItemMessageW(wnd, IDC_PROFILE_LIST, LB_GETCURSEL, 0, 0);
    if (index >= t->reply.networks.count || !same(&selected, &t->target)) {
        EndDialog(wnd, IDCANCEL);
        return TRUE;
    }
    const struct w2_network *item = &t->reply.networks.items[index];
    struct w2_command_msg m = {.ssid_len = item->length};
    memcpy(m.ssid, item->ssid, m.ssid_len);
    if (prepare_action(wnd, action, TRUE, &t->target, &m)) {
        t->request.message = m;
        EndDialog(wnd, IDOK);
    }
    SecureZeroMemory(&m, sizeof(m));
    return TRUE;
}
static void show_profiles(struct task *t)
{
    if (t->reply.networks.count > W2_PROFILES) {
        t->error = ERROR_INVALID_DATA;
        return;
    }
    for (ULONG i = 0; i < t->reply.networks.count; ++i) {
        if (!t->reply.networks.items[i].length || t->reply.networks.items[i].length > 32) {
            t->error = ERROR_INVALID_DATA;
            return;
        }
    }
    if (t->automatic) {
        for (ULONG i = 0; i < networks.count; ++i) {
            struct w2_network *row = &networks.items[i];
            BOOL saved = FALSE;
            for (ULONG j = 0; row->security == W2_PERSONAL && j < t->reply.networks.count; ++j) {
                const struct w2_network *profile = &t->reply.networks.items[j];
                if (row->length == profile->length && !memcmp(row->ssid, profile->ssid, row->length)) {
                    saved = TRUE;
                    break;
                }
            }
            row->saved = saved;
            ListView_SetItemText(list, (int)i, 3, (WCHAR *)(saved ? label(S_YES) : L""));
        }
        displayed_revision = t->revision;
        return;
    }
    if (DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_PROFILES), dialog, profiles_proc, (LPARAM)t) == IDOK &&
        same(&t->target, &selected))
        submit(t->request.message.command, &t->request.message, FALSE);
    SecureZeroMemory(&t->request, sizeof(t->request));
}
static void network_action(const struct w2_network *row, const struct w2_adapter *target, UINT action)
{
    const struct w2_status *s = current();
    if (!same(target, &selected) || !s || s->unsupported || !row || !row->length || row->security != W2_PERSONAL)
        return;
    struct w2_command_msg m = {.ssid_len = row->length};
    memcpy(m.ssid, row->ssid, row->length);
    if (prepare_action(dialog, action, row->saved, target, &m))
        submit(m.command, &m, FALSE);
    SecureZeroMemory(&m, sizeof(m));
}
static void connect_selected(void)
{
    struct w2_adapter target = selected;
    network_action(choice(), &target, IDC_CONNECT);
}
static void network_menu(POINT at)
{
    int index;
    if (at.x == -1 && at.y == -1) {
        RECT bounds;
        index = ListView_GetNextItem(list, -1, LVNI_SELECTED);
        if (index < 0 || !ListView_GetItemRect(list, index, &bounds, LVIR_LABEL))
            return;
        at = (POINT){bounds.left, bounds.bottom};
        MapWindowPoints(list, NULL, &at, 1);
    } else {
        LVHITTESTINFO hit = {.pt = at};
        MapWindowPoints(NULL, list, &hit.pt, 1);
        index = ListView_SubItemHitTest(list, &hit);
    }
    if (index < 0 || (ULONG)index >= networks.count)
        return;
    struct w2_adapter target = selected;
    struct w2_network row = networks.items[index];
    ListView_SetItemState(list, index, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    HMENU menu = CreatePopupMenu();
    if (!menu)
        return;
    const struct w2_status *s = current();
    BOOL usable = s && !s->unsupported && row.length && row.security == W2_PERSONAL;
    AppendMenuW(menu, MF_STRING | (usable ? 0 : MF_GRAYED), IDC_CONNECT, label(S_CONNECT));
    if (usable && s->phase != IDLE && s->ssid_len == row.length && !memcmp(s->ssid, row.ssid, row.length))
        AppendMenuW(menu, MF_STRING, IDC_DISCONNECT, label(S_DISCONNECT));
    if (row.saved && usable) {
        AppendMenuW(menu, MF_STRING, IDC_PREFER, label(S_PREFER));
        AppendMenuW(menu, MF_STRING, IDC_CHANGE_KEY, label(S_CHANGE_KEY));
        AppendMenuW(menu, MF_STRING | (admin ? 0 : MF_GRAYED), IDC_SHOW_KEY, label(S_SHOW_KEY));
        AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
        AppendMenuW(menu, MF_STRING, IDC_FORGET, label(S_FORGET));
    }
    UINT action = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, at.x, at.y, 0, dialog, NULL);
    DestroyMenu(menu);
    if (action)
        network_action(&row, &target, action);
}
static void update_status(void)
{
    const struct w2_status *s = current();
    WCHAR status[320];
    summary(s, status);
    SetDlgItemTextW(status_dialog, IDC_STATE, status);
    if (!s) {
        const int fields[] = {IDC_RADIO, IDC_WPA2, IDC_ADDRESS, IDC_PROFILE, IDC_LAST_ERROR, IDC_ADAPTER};
        for (size_t i = 0; i < ARRAYSIZE(fields); ++i)
            SetDlgItemTextW(status_dialog, fields[i], L"");
        return;
    }
    WCHAR name[129], address[16];
    ssid_text(s->ssid, s->ssid_len, name);
    swprintf(address, ARRAYSIZE(address), L"%hs", s->address[0] ? s->address : "0.0.0.0");
    SetDlgItemTextW(status_dialog, IDC_RADIO, label(s->radio ? S_YES : S_NO));
    SetDlgItemTextW(status_dialog, IDC_WPA2, label(s->phase == ONLINE ? S_AUTHENTICATED : phase_label(s->phase)));
    SetDlgItemTextW(status_dialog, IDC_ADDRESS, address);
    SetDlgItemTextW(status_dialog, IDC_PROFILE, s->loading ? label(S_READ_PROFILE) : s->saved ? name : label(S_NO));
    SetDlgItemInt(status_dialog, IDC_LAST_ERROR, s->error, FALSE);
    SetDlgItemTextW(status_dialog, IDC_ADAPTER, s->adapter.guid);
}
static void translate_status(void)
{
    SetWindowTextW(status_dialog, label(S_STATUS_TITLE));
    const UINT labels[] = {S_RADIO, S_SAVED, S_ERROR, S_ADAPTER};
    for (size_t i = 0; i < ARRAYSIZE(labels); ++i)
        SetDlgItemTextW(status_dialog, labels[i], label(labels[i]));
    SetDlgItemTextW(status_dialog, IDD_NETWORKS, label(S_VIEW_NETWORKS));
    SetDlgItemTextW(status_dialog, IDCANCEL, label(S_CLOSE));
}
static INT_PTR CALLBACK status_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == WM_INITDIALOG) {
        status_dialog = wnd;
        set_window_icons(wnd);
        translate_status();
        return TRUE;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == IDD_NETWORKS) {
        show_networks();
        return TRUE;
    }
    if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL)) {
        ShowWindow(wnd, SW_HIDE);
        return TRUE;
    }
    return FALSE;
}
static void details(void)
{
    if (password_dialog) {
        SetForegroundWindow(password_dialog);
        return;
    }
    if (!status_dialog && !CreateDialogParamW(instance, MAKEINTRESOURCEW(IDD_STATUS), NULL, status_proc, 0))
        return;
    update_status();
    ShowWindow(status_dialog, SW_RESTORE);
    SetForegroundWindow(status_dialog);
}
static void context_menu(void)
{
    struct w2_status *s = current();
    HMENU menu = CreatePopupMenu();
    if (!menu)
        return;
    AppendMenuW(menu, MF_STRING, IDD_NETWORKS, label(S_TITLE));
    AppendMenuW(menu, MF_STRING, IDC_STATUS, label(S_STATUS));
    AppendMenuW(menu, MF_STRING | (!s || s->phase == IDLE ? MF_GRAYED : 0), IDC_DISCONNECT, label(S_DISCONNECT));
    AppendMenuW(menu, MF_STRING | (!s || !s->saved ? MF_GRAYED : 0), IDC_FORGET, label(S_FORGET));
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, IDC_EXIT, label(S_EXIT));
    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(host);
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, host, NULL);
    DestroyMenu(menu);
    PostMessageW(host, WM_NULL, 0, 0);
    if (cmd == IDD_NETWORKS)
        show_networks();
    else if (cmd == IDC_EXIT)
        PostQuitMessage(0);
    else if (cmd)
        SendMessageW(dialog, WM_COMMAND, cmd, 0);
}
static void load_icons(BOOL extended)
{
    HIMAGELIST next = ImageList_Create(16, 16, (extended ? ILC_COLOR8 : ILC_COLOR4) | ILC_MASK, 4, 0);
    if (!next)
        return;
    HICON loaded[7];
    for (int i = 0; i < 7; ++i) {
        loaded[i] = LoadImageW(instance, MAKEINTRESOURCEW((extended ? IDI_EXTENDED : IDI_IDLE) + i), IMAGE_ICON, 16, 16,
                               LR_SHARED);
        if (!loaded[i] || (i >= 3 && ImageList_AddIcon(next, loaded[i]) < 0)) {
            ImageList_Destroy(next);
            return;
        }
    }
    memcpy(icons, loaded, sizeof(icons));
    if (list)
        ListView_SetImageList(list, next, LVSIL_SMALL);
    if (signals)
        ImageList_Destroy(signals);
    signals = next;
    extended_icons = extended;
}
static void translate(HWND wnd)
{
    SetWindowTextW(wnd, label(S_TITLE));
    const struct {
        UINT control, string;
    } buttons[] = {{IDC_ADAPTER_LABEL, S_ADAPTER}, {IDC_REFRESH, S_REFRESH},       {IDC_STATUS, S_STATUS},
                   {IDC_CONNECT, S_CONNECT},       {IDC_DISCONNECT, S_DISCONNECT}, {IDCANCEL, S_CLOSE}};
    for (size_t i = 0; i < ARRAYSIZE(buttons); ++i)
        SetDlgItemTextW(wnd, buttons[i].control, label(buttons[i].string));
    HMENU bar = CreateMenu(), language = CreatePopupMenu(), palette = CreatePopupMenu(), old = GetMenu(wnd);
    if (bar && language && palette) {
        AppendMenuW(language, MF_STRING, ID_LANG_DEFAULT, label(S_SYSTEM_LANG));
        AppendMenuW(language, MF_STRING, ID_LANG_ENGLISH, L"English");
        AppendMenuW(language, MF_STRING, ID_LANG_ITALIAN, L"Italiano");
        CheckMenuRadioItem(language, ID_LANG_DEFAULT, ID_LANG_ITALIAN,
                           preferred_language == LANG_ITALIAN   ? ID_LANG_ITALIAN
                           : preferred_language == LANG_ENGLISH ? ID_LANG_ENGLISH
                                                                : ID_LANG_DEFAULT,
                           MF_BYCOMMAND);
        AppendMenuW(bar, MF_STRING, IDD_PROFILES, label(S_PROFILES));
        AppendMenuW(bar, MF_POPUP, (UINT_PTR)language, label(S_LANGUAGE));
        AppendMenuW(palette, MF_STRING, ID_COLOR16, label(S_CLASSIC));
        AppendMenuW(palette, MF_STRING, ID_COLOR256, label(S_EXTENDED));
        CheckMenuRadioItem(palette, ID_COLOR16, ID_COLOR256, extended_icons ? ID_COLOR256 : ID_COLOR16, MF_BYCOMMAND);
        AppendMenuW(bar, MF_POPUP, (UINT_PTR)palette, label(S_ICONS));
        SetMenu(wnd, bar);
        DrawMenuBar(wnd);
        if (old)
            DestroyMenu(old);
    }
    const UINT names[] = {S_NAME, S_STRENGTH, S_SECURITY, S_SAVED_COLUMN};
    for (int i = 0; i < (int)ARRAYSIZE(names); ++i) {
        LVCOLUMNW col = {0};
        col.mask = LVCF_TEXT;
        col.pszText = (WCHAR *)label(names[i]);
        ListView_SetColumn(list, i, &col);
    }
}
static void switch_language(LANGID language, BOOL remember)
{
    if (!load_language(language ? language : GetUserDefaultUILanguage()))
        return;
    preferred_language = language;
    if (remember)
        save_preference(L"TrayLanguage", language);
    if (password_dialog)
        EndDialog(password_dialog, IDCANCEL);
    translate(dialog);
    if (status_dialog)
        translate_status();
    if (received_scan)
        show_rows(&networks);
    controls();
    tray_icon(FALSE);
}
static INT_PTR CALLBACK dialog_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == WM_INITDIALOG) {
        dialog = wnd;
        set_window_icons(wnd);
        list = GetDlgItem(wnd, IDC_NETWORKS);
        SetDlgItemTextW(wnd, IDC_STATE, label(S_LOADING));
        ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT);
        ListView_SetImageList(list, signals, LVSIL_SMALL);
        RECT rect;
        GetClientRect(list, &rect);
        int width = rect.right - GetSystemMetrics(SM_CXVSCROLL) - 4;
        const UINT names[] = {S_NAME, S_STRENGTH, S_SECURITY, S_SAVED_COLUMN};
        const int widths[] = {37, 19, 30, 14};
        for (int i = 0; i < (int)ARRAYSIZE(names); ++i) {
            LVCOLUMNW col = {0};
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.cx = width * widths[i] / 100;
            col.pszText = (WCHAR *)label(names[i]);
            ListView_InsertColumn(list, i, &col);
        }
        translate(wnd);
        /* Adding a menu after dialog creation consumes client height. */
        RECT frame;
        GetWindowRect(wnd, &frame);
        SetWindowPos(wnd, NULL, 0, 0, frame.right - frame.left, frame.bottom - frame.top + GetSystemMetrics(SM_CYMENU),
                     SWP_NOMOVE | SWP_NOZORDER);
        controls();
        return TRUE;
    }
    if (msg == WM_CLOSE) {
        ShowWindow(wnd, SW_HIDE);
        return TRUE;
    }
    if (msg == WM_CONTEXTMENU && (HWND)wp == list) {
        network_menu((POINT){(short)LOWORD(lp), (short)HIWORD(lp)});
        return TRUE;
    }
    if (msg == WM_NOTIFY && ((NMHDR *)lp)->idFrom == IDC_NETWORKS) {
        if (((NMHDR *)lp)->code == NM_DBLCLK)
            connect_selected();
        if (((NMHDR *)lp)->code == LVN_ITEMCHANGED)
            controls();
    }
    if (msg != WM_COMMAND)
        return FALSE;
    switch (LOWORD(wp)) {
    case ID_COLOR16:
    case ID_COLOR256:
        load_icons(LOWORD(wp) == ID_COLOR256);
        save_preference(L"TrayIconColors", extended_icons ? 256 : 16);
        translate(dialog);
        tray_icon(FALSE);
        break;
    case ID_LANG_DEFAULT:
    case ID_LANG_ENGLISH:
    case ID_LANG_ITALIAN:
        switch_language(LOWORD(wp) == ID_LANG_ITALIAN   ? LANG_ITALIAN
                        : LOWORD(wp) == ID_LANG_ENGLISH ? LANG_ENGLISH
                                                        : 0,
                        TRUE);
        break;
    case IDCANCEL:
        ShowWindow(wnd, SW_HIDE);
        break;
    case IDC_ADAPTER:
        if (HIWORD(wp) == CBN_SELCHANGE) {
            ULONG i = SendDlgItemMessageW(wnd, IDC_ADAPTER, CB_GETCURSEL, 0, 0);
            if (i < adapters.count) {
                select_adapter(adapters.stations[i].adapter);
                controls();
                tray_icon(FALSE);
            }
        }
        break;
    case IDD_PROFILES:
        if (current())
            submit(CMD_PROFILES, NULL, FALSE);
        break;
    case IDC_REFRESH:
        if (selected.id && !pending_scan)
            submit(CMD_NETWORKS, NULL, FALSE);
        break;
    case IDC_CONNECT:
        connect_selected();
        break;
    case IDC_DISCONNECT:
        if (current())
            submit(CMD_DISCONNECT, NULL, FALSE);
        break;
    case IDC_FORGET: {
        struct w2_adapter original = selected;
        const struct w2_status *s = current();
        if (s && s->saved && s->ssid_len && s->ssid_len <= sizeof(s->ssid)) {
            struct w2_command_msg m = {.ssid_len = s->ssid_len};
            memcpy(m.ssid, s->ssid, m.ssid_len);
            if (prepare_action(wnd, IDC_FORGET, TRUE, &original, &m))
                submit(m.command, &m, FALSE);
        }
        break;
    }
    case IDC_STATUS:
        details();
        break;
    default:
        return FALSE;
    }
    return TRUE;
}
static LRESULT CALLBACK host_proc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (taskbar_restart && msg == taskbar_restart) {
        icon_added = FALSE;
        tray_icon(FALSE);
        return 0;
    }
    switch (msg) {
    case WM_TIMER:
    case WM_RESULT:
        /* A modal dialog can close while a worker posts its notification.
         * The completed reply remains available to the next poll. */
        if (active && InterlockedCompareExchange(&active->finished, FALSE, FALSE))
            complete(active);
        else if (msg == WM_TIMER)
            submit(CMD_SNAPSHOT, NULL, FALSE);
        return 0;
    case WM_SHOW_NETWORKS:
        if (wp == LANG_ENGLISH || wp == LANG_ITALIAN)
            switch_language((LANGID)wp, FALSE);
        show_networks();
        return 0;
    case WM_TRAY:
        if (lp == NIN_BALLOONUSERCLICK)
            show_networks();
        else if (lp == WM_LBUTTONUP || lp == NIN_SELECT || lp == NIN_KEYSELECT || lp == WM_LBUTTONDBLCLK) {
            const struct w2_status *s = current();
            if (s && s->radio)
                details();
            else
                show_networks();
        } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU)
            context_menu();
        return 0;
    case WM_CLOSE:
        if (password_dialog)
            EndDialog(password_dialog, IDCANCEL);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}
static int run_tray(HINSTANCE inst, LANGID lang, BOOL background)
{
    instance = inst;
    HANDLE singleton = CreateMutexW(NULL, FALSE, L"wzc2k.Tray.Session");
    if (!singleton)
        return 1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND other = FindWindowW(HOST_CLASS, NULL);
        if (other && !background)
            PostMessageW(other, WM_SHOW_NETWORKS, lang, 0);
        CloseHandle(singleton);
        return 0;
    }
    preferred_language = lang ? lang : (LANGID)read_preference(L"TrayLanguage");
    if (preferred_language != LANG_ITALIAN && preferred_language != LANG_ENGLISH)
        preferred_language = 0;
    if (!load_language(preferred_language ? preferred_language : GetUserDefaultUILanguage()))
        return 1;
    admin = w2_is_admin();
    INITCOMMONCONTROLSEX init = {sizeof(init), ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&init);
    load_icons(read_preference(L"TrayIconColors") == 256);
    if (!signals)
        return 1;
    WNDCLASSW cls = {0};
    cls.hInstance = inst;
    cls.lpfnWndProc = host_proc;
    cls.lpszClassName = HOST_CLASS;
    cls.hIcon = application_icon(FALSE);
    RegisterClassW(&cls);
    host = CreateWindowExW(WS_EX_TOOLWINDOW, HOST_CLASS, L"wzc2k", WS_POPUP, 0, 0, 0, 0, NULL, NULL, inst, NULL);
    if (!host || !CreateDialogParamW(inst, MAKEINTRESOURCEW(IDD_NETWORKS), NULL, dialog_proc, 0))
        return 1;
    taskbar_restart = RegisterWindowMessageW(L"TaskbarCreated");
    SetTimer(host, 1, 2000, NULL);
    if (background)
        submit(CMD_SNAPSHOT, NULL, FALSE);
    else
        show_networks();
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        if (!(status_dialog && IsDialogMessageW(status_dialog, &m)) && !IsDialogMessageW(dialog, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    NOTIFYICONDATAW nid = {0};
    nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    nid.hWnd = host;
    nid.uID = 1;
    Shell_NotifyIconW(NIM_DELETE, &nid);
    discard(pending);
    if (active && InterlockedCompareExchange(&active->finished, FALSE, FALSE))
        discard(active);
    if (status_dialog)
        DestroyWindow(status_dialog);
    DestroyWindow(dialog);
    DestroyWindow(host);
    ImageList_Destroy(signals);
    CloseHandle(singleton);
    return 0;
}
int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR args, int show)
{
    (void)prev;
    (void)show;
    LANGID lang = !_wcsicmp(args, L"/lang:it") ? LANG_ITALIAN : !_wcsicmp(args, L"/lang:en") ? LANG_ENGLISH : 0;
    return run_tray(inst, lang, !_wcsicmp(args, L"/background"));
}
