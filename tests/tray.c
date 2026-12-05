/* SPDX-License-Identifier: GPL-3.0-or-later
 * Exercise the real Win32 dialogs and tray event loop with a simulated service.
 */
#define UNICODE
#include <windows.h>
#include <shellapi.h>
#include <assert.h>
static LONG added, deleted, balloons;
static BOOL shell_icon(DWORD op, NOTIFYICONDATAW *n)
{
    assert(n->cbSize == NOTIFYICONDATAW_V2_SIZE);
    if (op == NIM_ADD)
        ++added;
    if (op == NIM_DELETE)
        ++deleted;
    if ((op == NIM_ADD || op == NIM_MODIFY) && (n->uFlags & NIF_INFO))
        ++balloons;
    Shell_NotifyIconW(op, n);
    return TRUE;
}
#include "../src/access.h"
static BOOL test_admin;
#define w2_is_admin() test_admin
#define Shell_NotifyIconW shell_icon
static BOOL WINAPI test_popup(HMENU, UINT, int, int, int, HWND, const RECT *);
#define TrackPopupMenu test_popup
#include "../src/tray.c"
#undef Shell_NotifyIconW
#undef TrackPopupMenu

static volatile LONG attached = 1, online, requests, scans, preferred;
static volatile LONG auth_timeout, resumes;
static UINT popup_result;
static BOOL expect_saved, expect_usable;
static volatile LONG popup_count;
static BOOL WINAPI test_popup(HMENU menu, UINT flags, int x, int y, int reserved, HWND wnd, const RECT *rect)
{
    (void)flags;
    (void)x;
    (void)y;
    (void)reserved;
    (void)rect;
    assert(wnd == dialog);
    assert((GetMenuState(menu, IDC_CONNECT, MF_BYCOMMAND) == 0) == expect_usable);
    assert((GetMenuState(menu, IDC_FORGET, MF_BYCOMMAND) != (UINT)-1) == expect_saved);
    if (expect_saved) {
        assert(GetMenuState(menu, IDC_CHANGE_KEY, MF_BYCOMMAND) == 0);
        assert(GetMenuState(menu, IDC_PREFER, MF_BYCOMMAND) == 0);
        assert((GetMenuState(menu, IDC_SHOW_KEY, MF_BYCOMMAND) == 0) == test_admin);
    }
    InterlockedIncrement(&popup_count);
    return popup_result;
}
static const WCHAR guid[] = L"{01234567-0000-0000-0000-000000000001}";
DWORD w2_exchange(void *data, DWORD size, struct w2_reply *r)
{
    struct w2_gui_request *q = data;
    assert(size == sizeof(*q) && q->message.version == 2);
    ++requests;
    if (q->message.command == CMD_SNAPSHOT && attached) {
        struct w2_status *s = &r->snapshot.stations[0];
        r->snapshot.count = 1;
        s->adapter.id = attached;
        wcscpy(s->adapter.guid, guid);
        strcpy(s->description, "USB test adapter");
        if (online) {
            s->saved = 1;
            s->profile_revision = 1;
            s->radio = 1;
            s->phase = ONLINE;
            s->rssi = -58;
            s->ssid_len = 4;
            memcpy(s->ssid, "Test", 4);
            strcpy(s->address, online == 1 ? "192.0.2.1" : "192.0.2.2");
            if (auth_timeout) {
                s->phase = IDLE;
                s->radio = FALSE;
                s->saved = FALSE; /* A previous password is still in the saved list. */
                s->failed_phase = HANDSHAKE;
                s->error = ERROR_TIMEOUT;
            }
        }
    } else if (q->message.command == CMD_NETWORKS) {
        assert(q->binding && !wcscmp(q->message.guid, guid));
        ++scans;
        if (!attached || (ULONG)attached != q->binding)
            r->error = ERROR_DEVICE_NOT_CONNECTED;
        else {
            r->networks.count = 2;
            r->networks.items[0] = (struct w2_network){-58, W2_PERSONAL, 4, "Test", online != 0};
            r->networks.items[1] = (struct w2_network){-80, W2_OTHER_SECURITY, 5, "Other", 0};
        }
    } else if (q->message.command == CMD_PROFILES) {
        r->networks.count = 2;
        r->networks.items[0] = (struct w2_network){.length = 4, .ssid = "Test"};
        r->networks.items[1] = (struct w2_network){.length = 7, .ssid = "Offline"};
    } else if (q->message.command == CMD_RESUME) {
        ++resumes;
        assert(q->message.ssid_len == 4 && !memcmp(q->message.ssid, "Test", 4));
        /* A different client removed the saved profile just before the user clicked. */
        r->error = ERROR_NOT_FOUND;
    } else if (q->message.command == CMD_PREFER) {
        assert(q->binding == (ULONG)attached && q->message.ssid_len == 7 && !memcmp(q->message.ssid, "Offline", 7));
        preferred = 1;
    } else if (q->message.command == CMD_CONNECT) {
        assert(q->binding == (ULONG)attached && q->message.password_len == 8 &&
               !memcmp(q->message.password, "testonly", 8));
        online = 1;
        auth_timeout = FALSE;
    }
    SecureZeroMemory(q, sizeof(*q));
    return 0;
}
static void wait_control(HWND w, int id, const WCHAR *value)
{
    for (int i = 0; i < 100; ++i) {
        WCHAR text[500];
        GetDlgItemTextW(w, id, text, ARRAYSIZE(text));
        if (!wcscmp(text, value))
            return;
        Sleep(100);
    }
    WCHAR actual[500] = {0};
    GetDlgItemTextW(w, id, actual, ARRAYSIZE(actual));
    fprintf(stderr, "Control %d expected [%ls], got [%ls]\n", id, value, actual);
    fprintf(stderr, "requests=%ld online=%ld busy=%d active=%ld pending=%ld snapshot=%s status=%p visible=%d\n",
            requests, online, busy, active ? (LONG)active->command : -1L, pending ? (LONG)pending->command : -1L,
            adapters.stations[0].address, (void *)status_dialog, IsWindowVisible(status_dialog));
    assert(!"timed out waiting for translated control");
}
static HWND wait_key(BOOL italian)
{
    for (int i = 0; i < 60; ++i) {
        HWND w = FindWindowW(L"#32770", italian ? L"Connessione alla rete senza fili" : L"Connect to wireless network");
        if (w)
            return w;
        Sleep(100);
    }
    assert(!"password dialog did not open");
    return NULL;
}
static DWORD WINAPI drive(void *arg)
{
    BOOL it = arg != NULL;
    HWND w = NULL, h = NULL;
    for (int i = 0; i < 80 && (!w || !h); ++i) {
        w = FindWindowW(L"#32770", it ? L"Reti senza fili" : L"Wireless Networks");
        h = FindWindowW(HOST_CLASS, NULL);
        Sleep(100);
    }
    assert(w && h && !IsWindowVisible(w));
    HICON small = application_icon(TRUE), large = application_icon(FALSE);
    assert(small && large && small != icons[0]);
    assert((HICON)SendMessageW(w, WM_GETICON, ICON_SMALL, 0) == small);
    assert((HICON)SendMessageW(w, WM_GETICON, ICON_BIG, 0) == large);
    SendMessageW(w, WM_COMMAND, ID_COLOR256, 0);
    assert(extended_icons && read_preference(L"TrayIconColors") == 256);
    assert((HICON)SendMessageW(w, WM_GETICON, ICON_SMALL, 0) == small);
    SendMessageW(w, WM_COMMAND, ID_COLOR16, 0);
    assert(!extended_icons && read_preference(L"TrayIconColors") == 16);
    for (int i = 0; i < 100 && !balloons; ++i)
        Sleep(50);
    assert(scans == 1 && balloons == 1 && added >= 1);
    SendMessageW(h, WM_TRAY, 1, WM_LBUTTONUP);
    assert(IsWindowVisible(w));
    wait_control(w, IDC_STATE, it ? L"Disconnesso" : L"Disconnected");
    HWND lv = GetDlgItem(w, IDC_NETWORKS);
    for (int i = 0; i < 80 && ListView_GetItemCount(lv) != 2; ++i)
        Sleep(50);
    assert(ListView_GetItemCount(lv) == 2);
    assert(IsWindowEnabled(GetDlgItem(w, IDC_CONNECT)));
    RECT row;
    assert(ListView_GetItemRect(lv, 1, &row, LVIR_LABEL));
    POINT clicked = {row.left + 4, (row.top + row.bottom) / 2};
    ClientToScreen(lv, &clicked);
    SendMessageW(lv, WM_CONTEXTMENU, (WPARAM)lv, MAKELPARAM(clicked.x, clicked.y));
    assert(popup_count == 1 && ListView_GetNextItem(lv, -1, LVNI_SELECTED) == 1);
    ListView_SetItemState(lv, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    /* Removing the device while a modal password prompt is open cancels that prompt. */
    PostMessageW(w, WM_COMMAND, IDC_CONNECT, 0);
    HWND first_key = wait_key(it);
    assert(SendDlgItemMessageW(first_key, IDC_KEY, EM_GETPASSWORDCHAR, 0, 0));
    SendDlgItemMessageW(first_key, IDC_REVEAL_TYPED, BM_CLICK, 0, 0);
    assert(!SendDlgItemMessageW(first_key, IDC_KEY, EM_GETPASSWORDCHAR, 0, 0));
    attached = 0;
    SendMessageW(h, WM_TIMER, 1, 0);
    wait_control(w, IDC_STATE, it ? L"Nessuna scheda wireless" : L"No wireless adapter");
    assert(!IsWindowEnabled(GetDlgItem(w, IDC_CONNECT)) && ListView_GetItemCount(lv) == 0);
    attached = 2;
    SendMessageW(h, WM_TIMER, 1, 0);
    for (int i = 0; i < 80 && !IsWindowEnabled(GetDlgItem(w, IDC_CONNECT)); ++i)
        Sleep(50);
    PostMessageW(w, WM_COMMAND, IDC_CONNECT, 0);
    HWND key = wait_key(it);
    assert(SendDlgItemMessageW(key, IDC_KEY, EM_GETPASSWORDCHAR, 0, 0));
    SetDlgItemTextW(key, IDC_KEY, L"testonly");
    HWND eye = GetDlgItem(key, IDC_REVEAL_TYPED);
    HICON hidden = (HICON)SendMessageW(eye, BM_GETIMAGE, IMAGE_ICON, 0);
    assert(hidden);
    SendMessageW(eye, BM_CLICK, 0, 0);
    wait_control(key, IDC_REVEAL_TYPED, it ? L"Nascondi password" : L"Hide password");
    assert(!SendDlgItemMessageW(key, IDC_KEY, EM_GETPASSWORDCHAR, 0, 0));
    assert((HICON)SendMessageW(eye, BM_GETIMAGE, IMAGE_ICON, 0) != hidden);
    SendMessageW(eye, BM_CLICK, 0, 0);
    assert(SendDlgItemMessageW(key, IDC_KEY, EM_GETPASSWORDCHAR, 0, 0));
    wait_control(key, IDC_KEY, L"testonly");
    PostMessageW(key, WM_COMMAND, IDOK, 0);
    wait_control(w, IDC_STATE, it ? L"Test - Connesso" : L"Test - Connected");
    WCHAR saved[32] = {0};
    for (int i = 0; i < 80 && !saved[0]; ++i) {
        ListView_GetItemText(lv, 0, 3, saved, ARRAYSIZE(saved));
        Sleep(50);
    }
    assert(!wcscmp(saved, it ? L"Sì" : L"Yes"));
    auth_timeout = TRUE;
    SendMessageW(h, WM_TIMER, 1, 0);
    wait_control(w, IDC_HINT,
                 it ? L"Autenticazione WPA2 incompleta. Verificare la password e scegliere Connetti per riprovare."
                    : L"WPA2 authentication did not finish. Check the password and choose Connect to try again.");
    PostMessageW(w, WM_COMMAND, IDC_CONNECT, 0);
    HWND corrected = wait_key(it);
    wait_control(corrected, IDC_KEY, L"");
    assert(!resumes);
    SetDlgItemTextW(corrected, IDC_KEY, L"testonly");
    PostMessageW(corrected, WM_COMMAND, IDOK, 0);
    wait_control(w, IDC_STATE, it ? L"Test - Connesso" : L"Test - Connected");
    expect_saved = expect_usable = TRUE;
    SendMessageW(lv, WM_CONTEXTMENU, (WPARAM)lv, MAKELPARAM(-1, -1));
    assert(popup_count == 2);
    PostMessageW(w, WM_COMMAND, IDD_PROFILES, 0);
    HWND profiles = NULL;
    for (int i = 0; i < 80 && !profiles; ++i) {
        profiles = FindWindowW(L"#32770", it ? L"Reti salvate" : L"Saved networks");
        Sleep(50);
    }
    assert(profiles && SendDlgItemMessageW(profiles, IDC_PROFILE_LIST, LB_GETCOUNT, 0, 0) == 2);
    assert(!!IsWindowEnabled(GetDlgItem(profiles, IDC_SHOW_KEY)) == !!test_admin);
    SendDlgItemMessageW(profiles, IDC_PROFILE_LIST, LB_SETCURSEL, 1, 0);
    SendDlgItemMessageW(profiles, IDC_PREFER, BM_CLICK, 0, 0);
    for (int i = 0; i < 80 && !preferred; ++i)
        Sleep(50);
    assert(preferred);
    SendMessageW(w, WM_CLOSE, 0, 0);
    SendMessageW(h, WM_TRAY, 1, WM_LBUTTONUP);
    HWND status = FindWindowW(L"#32770", it ? L"Stato della connessione senza fili" : L"Wireless Connection Status");
    assert(status && IsWindowVisible(status) && !IsWindowVisible(w));
    assert((HICON)SendMessageW(status, WM_GETICON, ICON_SMALL, 0) == small);
    wait_control(status, IDC_ADDRESS, L"192.0.2.1");
    wait_control(status, IDC_WPA2, it ? L"Autenticato" : L"Authenticated");
    online = 2;
    wait_control(status, IDC_ADDRESS, L"192.0.2.2");
    SendMessageW(h, WM_TRAY, 1, NIN_SELECT);
    SendMessageW(h, WM_TRAY, 1, WM_LBUTTONDBLCLK);
    assert(IsWindowVisible(status) && !IsWindowVisible(w));
    SendMessageW(status, WM_COMMAND, IDD_NETWORKS, 0);
    assert(IsWindowVisible(w) && !IsWindowVisible(status));
    SendMessageW(w, WM_COMMAND, IDC_STATUS, 0);
    assert(IsWindowVisible(status) && IsWindowEnabled(w));
    SendMessageW(status, WM_CLOSE, 0, 0);
    SendMessageW(h, WM_TRAY, 1, NIN_KEYSELECT);
    assert(IsWindowVisible(status));
    SendMessageW(h, WM_TRAY, 1, NIN_BALLOONUSERCLICK);
    assert(IsWindowVisible(w) && !IsWindowVisible(status));
    SendMessageW(w, WM_COMMAND, it ? ID_LANG_ENGLISH : ID_LANG_ITALIAN, 0);
    wait_control(w, IDC_STATE, it ? L"Test - Connected" : L"Test - Connesso");
    assert(read_preference(L"TrayLanguage") == (it ? LANG_ENGLISH : LANG_ITALIAN));
    SendMessageW(w, WM_COMMAND, ID_LANG_DEFAULT, 0);
    SendMessageW(h, RegisterWindowMessageW(L"TaskbarCreated"), 0, 0);
    popup_result = IDC_CONNECT;
    PostMessageW(w, WM_CONTEXTMENU, (WPARAM)lv, MAKELPARAM(-1, -1));
    HWND retry_key = wait_key(PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_ITALIAN);
    wait_control(retry_key, IDC_SSID, L"Test");
    wait_control(retry_key, IDC_KEY, L"");
    PostMessageW(retry_key, WM_COMMAND, IDCANCEL, 0);
    ListView_GetItemText(lv, 0, 3, saved, ARRAYSIZE(saved));
    assert(!saved[0]);
    PostMessageW(h, WM_CLOSE, 0, 0);
    return 0;
}
int main(int argc, char **argv)
{
    BOOL it = argc == 2 && !strcmp(argv[1], "it");
    /* Isolate the language input from the host locale. */
    instance = GetModuleHandleW(NULL);
    assert(load_language(LANG_GERMAN) && !wcscmp(label(S_TITLE), L"Wireless Networks"));
    SetThreadLocale(MAKELCID(MAKELANGID(it ? LANG_ITALIAN : LANG_ENGLISH, SUBLANG_DEFAULT), SORT_DEFAULT));
    test_admin = it;
    HANDLE thread = CreateThread(NULL, 0, drive, (void *)(ULONG_PTR)it, 0, NULL);
    assert(thread);
    int rc = run_tray(instance, it ? LANG_ITALIAN : LANG_ENGLISH, TRUE);
    WaitForSingleObject(thread, 5000);
    CloseHandle(thread);
    assert(rc == 0 && requests && online && added >= 3 && deleted >= 2);
    puts(it ? "Italian tray hotplug and connection passed." : "English tray hotplug and connection passed.");
    return 0;
}
