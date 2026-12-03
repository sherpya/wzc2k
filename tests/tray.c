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
#define Shell_NotifyIconW shell_icon
#include "../src/tray.c"
#undef Shell_NotifyIconW

static volatile LONG attached = 1, online, requests, scans;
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
            s->radio = 1;
            s->phase = ONLINE;
            s->rssi = -58;
            s->ssid_len = 4;
            memcpy(s->ssid, "Test", 4);
            strcpy(s->address, online == 1 ? "192.0.2.1" : "192.0.2.2");
        }
    } else if (q->message.command == CMD_NETWORKS) {
        assert(q->binding && !wcscmp(q->message.guid, guid));
        ++scans;
        if (!attached || (ULONG)attached != q->binding)
            r->error = ERROR_DEVICE_NOT_CONNECTED;
        else {
            r->networks.count = 2;
            r->networks.items[0] = (struct w2_network){-58, W2_PERSONAL, 4, "Test"};
            r->networks.items[1] = (struct w2_network){-80, W2_OTHER_SECURITY, 5, "Other"};
        }
    } else if (q->message.command == CMD_CONNECT) {
        assert(q->binding == (ULONG)attached && q->message.password_len == 8 &&
               !memcmp(q->message.password, "testonly", 8));
        online = 1;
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
    /* Removing the device while a modal password prompt is open cancels that prompt. */
    PostMessageW(w, WM_COMMAND, IDC_CONNECT, 0);
    wait_key(it);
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
    SetDlgItemTextW(key, IDC_KEY, L"testonly");
    PostMessageW(key, WM_COMMAND, IDOK, 0);
    wait_control(w, IDC_STATE, it ? L"Test - Connesso" : L"Test - Connected");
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
    HANDLE thread = CreateThread(NULL, 0, drive, (void *)(ULONG_PTR)it, 0, NULL);
    assert(thread);
    int rc = run_tray(instance, it ? LANG_ITALIAN : LANG_ENGLISH, TRUE);
    WaitForSingleObject(thread, 5000);
    CloseHandle(thread);
    assert(rc == 0 && requests && online && added >= 3 && deleted >= 2);
    puts(it ? "Italian tray hotplug and connection passed." : "English tray hotplug and connection passed.");
    return 0;
}
