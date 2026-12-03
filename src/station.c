/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#include "station.h"
#include <ntddndis.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <stddef.h>
#include <stdio.h>
#include <stdarg.h>
#include "rsna_supplicant.h"
#include "rsna_eapol.h"

#define MAX_STATIONS 16
#define PROFILE_KEY L"SOFTWARE\\wzc2k\\Profiles"
enum phase { IDLE, SEARCH, JOIN, HANDSHAKE, ONLINE, RETRY };
static const char *phases[] = {"idle",           "scanning",      "associating",
                               "authenticating", "authenticated", "waiting to retry"};
struct profile {
    ULONG version;
    NDIS_802_11_SSID ssid;
    BYTE pmk[32];
};
struct station {
    struct w2_adapter adapter;
    struct profile profile;
    RSNA_CTX rsna;
    enum phase phase;
    DWORD since, generation, group_serial, error, profile_error;
    BOOL seen, want, saved, radio, installed, pairwise_active;
    ULONG group_mask;
    BYTE local[6], ap[6];
};
static struct station stations[MAX_STATIONS];
static HANDLE device = INVALID_HANDLE_VALUE;
static HCRYPTPROV provider;
static DWORD discovered;
static union {
    ULONG align;
    BYTE bytes[W2_MAX_OID];
} scratch;
static void append(struct w2_reply *r, const char *format, ...)
{
    size_t pos = strlen(r->text);
    va_list args;
    va_start(args, format);
    vsnprintf(r->text + pos, sizeof(r->text) - pos, format, args);
    va_end(args);
}
static DWORD io(ULONG op, ULONG id, ULONG oid, const void *payload, ULONG length, void *out, ULONG capacity,
                DWORD *used)
{
    struct {
        struct w2_request r;
        BYTE data[W2_MAX_FRAME];
    } input;
    if (length > sizeof(input.data))
        return ERROR_INVALID_PARAMETER;
    input.r = (struct w2_request){op, id, oid};
    if (length)
        memcpy(input.data, payload, length);
    BOOL ok = DeviceIoControl(device, W2_IOCTL, &input, sizeof(input.r) + length, out, capacity, used, NULL);
    DWORD error = ok ? 0 : GetLastError();
    SecureZeroMemory(&input, sizeof(input.r) + length);
    return error;
}
static DWORD query(struct station *s, ULONG oid, void *out, ULONG cap, DWORD *used)
{
    return io(W2_QUERY, s->adapter.id, oid, NULL, 0, out, cap, used);
}
static DWORD set(struct station *s, ULONG oid, const void *p, ULONG n)
{
    DWORD used;
    return io(W2_SET, s->adapter.id, oid, p, n, NULL, 0, &used);
}
static DWORD number(struct station *s, ULONG oid, ULONG n)
{
    return set(s, oid, &n, sizeof(n));
}
static DWORD profiles(struct station *s, int action)
{
    HKEY key;
    DWORD n, type, err;
    DATA_BLOB input = {0}, output = {0};
    BYTE cipher[2048];
    if (action == 1)
        err = RegCreateKeyExW(HKEY_LOCAL_MACHINE, PROFILE_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL);
    else
        err = RegOpenKeyExW(HKEY_LOCAL_MACHINE, PROFILE_KEY, 0, action == 2 ? KEY_SET_VALUE : KEY_QUERY_VALUE, &key);
    if (err)
        return err;
    if (action == 2)
        err = RegDeleteValueW(key, s->adapter.guid);
    else if (action == 1) {
        input.pbData = (BYTE *)&s->profile;
        input.cbData = sizeof(s->profile);
        if (!CryptProtectData(&input, L"wzc2k", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output))
            err = GetLastError();
        else
            err = RegSetValueExW(key, s->adapter.guid, 0, REG_BINARY, output.pbData, output.cbData);
    } else {
        n = sizeof(cipher);
        err = RegQueryValueExW(key, s->adapter.guid, NULL, &type, cipher, &n);
        if (!err) {
            input.pbData = cipher;
            input.cbData = n;
            if (type != REG_BINARY)
                err = ERROR_INVALID_DATA;
            else if (!CryptUnprotectData(&input, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output))
                err = GetLastError();
            else if (output.cbData != sizeof(s->profile))
                err = ERROR_INVALID_DATA;
            else {
                memcpy(&s->profile, output.pbData, output.cbData);
                if (s->profile.version != 1 || !s->profile.ssid.SsidLength || s->profile.ssid.SsidLength > 32)
                    err = ERROR_INVALID_DATA;
            }
        }
    }
    if (output.pbData) {
        SecureZeroMemory(output.pbData, output.cbData);
        LocalFree(output.pbData);
    }
    RegCloseKey(key);
    return err;
}
static int random_bytes(void *unused, rsna_u8 *p, rsna_size n)
{
    (void)unused;
    return provider && CryptGenRandom(provider, n, p);
}
static BOOL suite(const BYTE *p, BYTE type)
{
    return p[0] == 0 && p[1] == 15 && p[2] == 172 && p[3] == type;
}
static BOOL suites(const BYTE **p, ULONG *n, BYTE type)
{
    if (*n < 2)
        return FALSE;
    ULONG count = (*p)[0] + 256u * (*p)[1];
    *p += 2;
    *n -= 2;
    if (count > *n / 4)
        return FALSE;
    BOOL found = FALSE;
    while (count--) {
        found |= suite(*p, type);
        *p += 4;
        *n -= 4;
    }
    return found;
}
static BOOL personal(const BYTE *p, ULONG n)
{
    if (n < 6 || p[0] != 1 || p[1] != 0 || !suite(p + 2, 4))
        return FALSE;
    p += 6;
    n -= 6;
    if (!suites(&p, &n, 4) || !suites(&p, &n, 2))
        return FALSE;
    return n == 0 || (n >= 2 && !(p[0] & 0x40));
}
static const BYTE *find_rsn(const BYTE *p, ULONG n)
{
    while (n >= 2 && p[1] <= n - 2) {
        ULONG len = 2u + p[1];
        if (p[0] == 48 && personal(p + 2, p[1]))
            return p;
        p += len;
        n -= len;
    }
    return NULL;
}
static void display_ssid(const BYTE *ssid, ULONG n, char out[129])
{
    size_t at = 0;
    for (ULONG i = 0; i < n; ++i) {
        BYTE c = ssid[i];
        if (c >= 32 && c <= 126 && c != '\\') {
            out[at++] = c;
        } else {
            snprintf(out + at, 5, "\\x%02X", c);
            at += 4;
        }
    }
    out[at] = 0;
}
static DWORD networks(struct station *s, struct w2_reply *r)
{
    DWORD size, err = query(s, OID_802_11_BSSID_LIST, scratch.bytes, sizeof(scratch.bytes), &size);
    if (err)
        return err;
    if (size < 4)
        return ERROR_INVALID_DATA;
    ULONG entries = *(ULONG *)scratch.bytes, pos = 4;
    LONG strongest = LONG_MIN;
    BOOL found = FALSE;
    for (ULONG i = 0; i < entries; ++i) {
        ULONG header = offsetof(NDIS_WLAN_BSSID_EX, IEs);
        if (size - pos < header)
            return ERROR_INVALID_DATA;
        const NDIS_WLAN_BSSID_EX *e = (const void *)(scratch.bytes + pos);
        if (e->Length < header || (e->Length & 3) || e->Length > size - pos || e->Ssid.SsidLength > 32 ||
            e->IELength > e->Length - header || e->IELength < sizeof(NDIS_802_11_FIXED_IEs))
            return ERROR_INVALID_DATA;
        const BYTE *rsn = find_rsn(e->IEs + sizeof(NDIS_802_11_FIXED_IEs), e->IELength - sizeof(NDIS_802_11_FIXED_IEs));
        if (r) {
            char name[129];
            display_ssid(e->Ssid.Ssid, e->Ssid.SsidLength, name);
            append(r, "%02X:%02X:%02X:%02X:%02X:%02X  %4ld dBm  %s  %s\n", e->MacAddress[0], e->MacAddress[1],
                   e->MacAddress[2], e->MacAddress[3], e->MacAddress[4], e->MacAddress[5], e->Rssi,
                   rsn          ? "WPA2-PSK/CCMP"
                   : e->Privacy ? "protected"
                                : "open",
                   name);
        } else if (rsn && e->Rssi > strongest && e->Ssid.SsidLength == s->profile.ssid.SsidLength &&
                   !memcmp(e->Ssid.Ssid, s->profile.ssid.Ssid, e->Ssid.SsidLength)) {
            memcpy(s->ap, e->MacAddress, 6);
            strongest = e->Rssi;
            found = TRUE;
        }
        pos += e->Length;
    }
    if (r && !entries)
        append(r, "No networks found.\n");
    return r || found ? 0 : ERROR_NOT_FOUND;
}
static void change(struct station *s, enum phase phase)
{
    s->phase = phase;
    s->since = GetTickCount();
}
static DWORD scan(struct station *s)
{
    return number(s, OID_802_11_BSSID_LIST_SCAN, 0);
}
static void reset_auth(struct station *s)
{
    RsnaClear(&s->rsna);
    s->installed = FALSE;
    s->group_serial = 0;
}
static DWORD leave(struct station *s)
{
    NDIS_802_11_REMOVE_KEY remove = {0};
    remove.Length = sizeof(remove);
    if (s->pairwise_active) {
        remove.KeyIndex = 0x40000000u;
        memcpy(remove.BSSID, s->ap, 6);
        set(s, OID_802_11_REMOVE_KEY, &remove, sizeof(remove));
    }
    memset(remove.BSSID, 255, 6);
    for (ULONG i = 0; i < 4; ++i) {
        if (s->group_mask & (1u << i)) {
            remove.KeyIndex = i;
            set(s, OID_802_11_REMOVE_KEY, &remove, sizeof(remove));
        }
    }
    s->pairwise_active = FALSE;
    s->group_mask = 0;
    reset_auth(s);
    return number(s, OID_802_11_DISASSOCIATE, 0);
}
static void fail(struct station *s, DWORD err)
{
    s->error = err;
    if (err == ERROR_LOGON_FAILURE && !s->saved)
        s->want = FALSE;
    leave(s);
    change(s, s->want ? RETRY : IDLE);
}
static DWORD associate(struct station *s)
{
    DWORD err = networks(s, NULL);
    if (err)
        return err;
    if ((err = number(s, OID_802_11_INFRASTRUCTURE_MODE, Ndis802_11Infrastructure)) ||
        (err = number(s, OID_802_11_AUTHENTICATION_MODE, Ndis802_11AuthModeWPA2PSK)) ||
        (err = number(s, OID_802_11_ENCRYPTION_STATUS, Ndis802_11Encryption3Enabled)) ||
        (err = set(s, OID_802_11_BSSID, s->ap, 6)))
        return err;
    return set(s, OID_802_11_SSID, &s->profile.ssid, sizeof(s->profile.ssid));
}
static DWORD start_auth(struct station *s)
{
    DWORD n, err;
    BYTE peer[6];
    if ((err = query(s, OID_802_3_CURRENT_ADDRESS, s->local, 6, &n)) || n != 6)
        return err ? err : ERROR_INVALID_DATA;
    if ((err = query(s, OID_802_11_BSSID, peer, 6, &n)) || n != 6 || memcmp(peer, s->ap, 6))
        return err ? err : ERROR_INVALID_DATA;
    err = query(s, OID_802_11_ASSOCIATION_INFORMATION, scratch.bytes, sizeof(scratch.bytes), &n);
    if (err)
        return err;
    NDIS_802_11_ASSOCIATION_INFORMATION *info = (void *)scratch.bytes;
    if (n < sizeof(*info) || info->OffsetRequestIEs > n || info->RequestIELength > n - info->OffsetRequestIEs)
        return ERROR_INVALID_DATA;
    const BYTE *rsn = find_rsn(scratch.bytes + info->OffsetRequestIEs, info->RequestIELength);
    if (!rsn ||
        RsnaInitWithPmk(&s->rsna, s->profile.ssid.Ssid, s->profile.ssid.SsidLength, s->profile.pmk) != RSNA_OK ||
        RsnaSetRsnIe(&s->rsna, rsn, 2u + rsn[1]) != RSNA_OK)
        return ERROR_INVALID_DATA;
    RsnaSetApAddr(&s->rsna, s->ap);
    RsnaSetStaAddr(&s->rsna, s->local);
    RsnaSetRandom(&s->rsna, random_bytes, NULL);
    return 0;
}
static DWORD add_key(struct station *s, BOOL pairwise, ULONG index, const BYTE *material, const BYTE *rsc)
{
    union {
        NDIS_802_11_KEY align;
        BYTE bytes[offsetof(NDIS_802_11_KEY, KeyMaterial) + 16];
    } data = {0};
    NDIS_802_11_KEY *k = &data.align;
    k->Length = sizeof(data.bytes);
    k->KeyLength = 16;
    k->KeyIndex = pairwise ? 0xc0000000u : index;
    if (pairwise)
        memcpy(k->BSSID, s->ap, 6);
    else
        memset(k->BSSID, 255, 6);
    if (rsc) {
        k->KeyIndex |= 0x20000000u;
        memcpy(&k->KeyRSC, rsc, 8);
    }
    memcpy(data.bytes + offsetof(NDIS_802_11_KEY, KeyMaterial), material, 16);
    DWORD err = set(s, OID_802_11_ADD_KEY, data.bytes, k->Length);
    SecureZeroMemory(&data, sizeof(data));
    if (!err) {
        if (pairwise)
            s->pairwise_active = TRUE;
        else
            s->group_mask |= 1u << index;
    }
    return err;
}
static DWORD frames(struct station *s)
{
    static const BYTE group[6] = {1, 0x80, 0xc2, 0, 0, 3};
    for (unsigned i = 0; i < 12; ++i) {
        BYTE in[W2_MAX_FRAME], out[W2_MAX_FRAME];
        DWORD n, done;
        DWORD err = io(W2_RX, s->adapter.id, 0, NULL, 0, in, sizeof(in), &n);
        if (err || !n)
            return err;
        if (n < 14 + EAPOL_HDR_LEN + KEYDESC_FIXED_LEN || memcmp(in + 6, s->ap, 6) ||
            (memcmp(in, s->local, 6) && memcmp(in, group, 6)) || in[15] != 3 || in[18] != 2 || (in[20] & 7) != 2)
            continue;
        rsna_size outlen = sizeof(out) - 14;
        RSNA_STATE state = RsnaRxEapol(&s->rsna, in + 14, n - 14, out + 14, &outlen);
        if (state == RSNA_STATE_FAILED)
            return ERROR_LOGON_FAILURE;
        if (!outlen)
            continue;
        memcpy(out, s->ap, 6);
        memcpy(out + 6, s->local, 6);
        out[12] = 0x88;
        out[13] = 0x8e;
        err = io(W2_TX, s->adapter.id, 0, out, 14 + outlen, NULL, 0, &done);
        if (err)
            return err;
        if (state == RSNA_STATE_COMPLETED) {
            RSNA_KEYS keys;
            if (RsnaGetKeys(&s->rsna, &keys) != RSNA_OK || keys.tkLen != 16 || keys.gtkLen != 16 || keys.gtkKeyId > 3)
                return ERROR_INVALID_DATA;
            if (!s->installed)
                err = add_key(s, TRUE, 0, keys.tk, NULL);
            if (!err && (!s->installed || keys.groupSerial != s->group_serial))
                err = add_key(s, FALSE, keys.gtkKeyId, keys.gtk, in + 14 + EAPOL_HDR_LEN + KEYDESC_OFF_RSC);
            s->group_serial = keys.groupSerial;
            SecureZeroMemory(&keys, sizeof(keys));
            if (err)
                return err;
            if (!s->installed) {
                s->installed = TRUE;
                s->error = 0;
                change(s, ONLINE);
                if (!s->saved) {
                    s->profile_error = profiles(s, 1);
                    s->saved = !s->profile_error;
                }
            }
        } else if (s->installed && state == RSNA_STATE_PTK_NEGOTIATING) {
            /* A new pairwise exchange must install the new TK on completion. */
            s->installed = FALSE;
            change(s, HANDSHAKE);
        }
    }
    return 0;
}
static void tick(struct station *s)
{
    DWORD now = GetTickCount(), elapsed = now - s->since, n, err;
    struct w2_media media;
    if (io(W2_MEDIA, s->adapter.id, 0, NULL, 0, &media, sizeof(media), &n) || n != sizeof(media))
        return;
    s->radio = media.connected;
    if ((s->phase == HANDSHAKE || s->phase == ONLINE) && (!media.connected || media.generation != s->generation)) {
        fail(s, ERROR_CONNECTION_ABORTED);
        return;
    }
    s->generation = media.generation;
    switch (s->phase) {
    case RETRY:
        if (elapsed < 5000)
            break;
        err = scan(s);
        if (err)
            fail(s, err);
        else
            change(s, SEARCH);
        break;
    case SEARCH:
        if (elapsed < 3000)
            break;
        err = associate(s);
        if (err)
            fail(s, err);
        else
            change(s, JOIN);
        break;
    case JOIN:
        if (!s->radio) {
            if (elapsed > 16000)
                fail(s, ERROR_TIMEOUT);
            break;
        }
        err = start_auth(s);
        if (err) {
            if (elapsed > 4000)
                fail(s, err);
            break;
        }
        change(s, HANDSHAKE);
        break;
    case HANDSHAKE:
    case ONLINE:
        err = frames(s);
        if (err)
            fail(s, err);
        else if (s->phase == HANDSHAKE && elapsed > 15000)
            fail(s, ERROR_TIMEOUT);
        break;
    default:
        break;
    }
}
static void discover(void)
{
    if (device == INVALID_HANDLE_VALUE)
        device = CreateFileW(W2_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (device == INVALID_HANDLE_VALUE)
        return;
    for (int i = 0; i < MAX_STATIONS; ++i)
        stations[i].seen = FALSE;
    for (ULONG i = 0; i < MAX_STATIONS; ++i) {
        struct w2_adapter a;
        DWORD n, err = io(W2_ENUM, i, 0, NULL, 0, &a, sizeof(a), &n);
        if (err || n != sizeof(a)) {
            if (err == ERROR_INVALID_HANDLE || err == ERROR_DEVICE_NOT_CONNECTED) {
                CloseHandle(device);
                device = INVALID_HANDLE_VALUE;
            }
            break;
        }
        struct station *s = NULL;
        for (int j = 0; j < MAX_STATIONS; ++j) {
            if (stations[j].adapter.id == a.id) {
                s = stations + j;
                break;
            }
            if (!stations[j].adapter.id && !s)
                s = stations + j;
        }
        if (!s)
            continue;
        if (!s->adapter.id) {
            s->adapter = a;
            DWORD e = profiles(s, 0);
            if (!e) {
                s->saved = s->want = TRUE;
                change(s, RETRY);
                s->since -= 5000;
            } else if (e != ERROR_FILE_NOT_FOUND)
                s->profile_error = e;
        }
        s->seen = TRUE;
    }
    for (int i = 0; i < MAX_STATIONS; ++i)
        if (stations[i].adapter.id && !stations[i].seen)
            SecureZeroMemory(stations + i, sizeof(stations[i]));
    discovered = GetTickCount();
}
void stations_start(void)
{
    CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    discover();
}
void stations_tick(void)
{
    if (GetTickCount() - discovered >= 1500) {
        discovered = GetTickCount();
        discover();
    }
    for (int i = 0; i < MAX_STATIONS; ++i)
        if (stations[i].adapter.id)
            tick(stations + i);
}
void stations_stop(void)
{
    for (int i = 0; i < MAX_STATIONS; ++i)
        if (stations[i].adapter.id && stations[i].want)
            leave(stations + i);
    SecureZeroMemory(stations, sizeof(stations));
    if (device != INVALID_HANDLE_VALUE)
        CloseHandle(device);
    if (provider)
        CryptReleaseContext(provider, 0);
}
static void ip_status(struct station *s, struct w2_reply *r)
{
    ULONG n = 0;
    if (GetAdaptersInfo(NULL, &n) != ERROR_BUFFER_OVERFLOW)
        return;
    IP_ADAPTER_INFO *list = malloc(n);
    if (!list)
        return;
    char guid[40];
    WideCharToMultiByte(CP_ACP, 0, s->adapter.guid, -1, guid, sizeof(guid), NULL, NULL);
    if (!GetAdaptersInfo(list, &n))
        for (IP_ADAPTER_INFO *p = list; p; p = p->Next)
            if (!_stricmp(p->AdapterName, guid)) {
                append(r, "IPv4: %s\nDHCP enabled: %s\nDHCP server: %s\n", p->IpAddressList.IpAddress.String,
                       p->DhcpEnabled ? "yes" : "no", p->DhcpServer.IpAddress.String);
                break;
            }
    free(list);
}
void stations_command(const struct w2_command_msg *c, struct w2_reply *r)
{
    if (c->version != 1 || c->guid[38] || c->command > CMD_FORGET) {
        r->error = ERROR_INVALID_PARAMETER;
        return;
    }
    discover();
    if (device == INVALID_HANDLE_VALUE) {
        r->error = ERROR_DEVICE_NOT_CONNECTED;
        append(r, "Cannot open Wzc2kIo. Check the protocol installation.\n");
        return;
    }
    struct station *s = NULL;
    unsigned count = 0;
    for (unsigned i = 0; i < MAX_STATIONS; ++i) {
        struct station *p = stations + i;
        if (!p->adapter.id)
            continue;
        if (c->command == CMD_LIST)
            append(r, "%ls  %s\n", p->adapter.guid, phases[p->phase]);
        if (!c->guid[0] || !_wcsicmp(c->guid, p->adapter.guid)) {
            s = p;
            ++count;
        }
    }
    if (c->command == CMD_LIST) {
        if (!count)
            append(r, "No bound wireless interfaces.\n");
        return;
    }
    if (count != 1) {
        r->error = ERROR_INVALID_PARAMETER;
        append(r, count ? "Select an interface with --interface {GUID}.\n" : "Wireless interface unavailable.\n");
        return;
    }
    switch (c->command) {
    case CMD_STATUS:
        tick(s);
        append(r, "Interface: %ls\nRadio associated: %s\nWPA2: %s\nLast error: %lu\nProfile storage error: %lu\n",
               s->adapter.guid, s->radio ? "yes" : "no", phases[s->phase], s->error, s->profile_error);
        ip_status(s, r);
        break;
    case CMD_SCAN: {
        ULONG original_id = s->adapter.id;
        r->error = scan(s);
        if (r->error)
            break;
        for (int i = 0; i < 30; ++i) {
            Sleep(100);
            stations_tick();
        }
        r->error = s->adapter.id == original_id ? networks(s, r) : ERROR_DEVICE_NOT_CONNECTED;
        break;
    }
    case CMD_CONNECT:
        if (!provider || !c->ssid_len || c->ssid_len > 32 || c->password_len < 8 || c->password_len > 63) {
            r->error = ERROR_INVALID_PARAMETER;
            break;
        }
        s->want = FALSE;
        fail(s, 0);
        if (RsnaInit(&s->rsna, c->ssid, c->ssid_len, (const char *)c->password, c->password_len) != RSNA_OK) {
            r->error = ERROR_INVALID_DATA;
            break;
        }
        s->profile.version = 1;
        s->profile.ssid.SsidLength = c->ssid_len;
        memcpy(s->profile.ssid.Ssid, c->ssid, c->ssid_len);
        RsnaGetPmk(&s->rsna, s->profile.pmk);
        reset_auth(s);
        s->saved = FALSE;
        s->profile_error = 0;
        s->want = TRUE;
        change(s, RETRY);
        s->since -= 5000;
        tick(s);
        append(r, "Connection requested. Use status to follow authentication and IP configuration.\n");
        break;
    case CMD_FORGET:
    case CMD_DISCONNECT:
        s->want = FALSE;
        r->error = leave(s);
        change(s, IDLE);
        if (c->command == CMD_FORGET) {
            DWORD err = profiles(s, 2);
            if (err && err != ERROR_FILE_NOT_FOUND)
                r->error = err;
            SecureZeroMemory(&s->profile, sizeof(s->profile));
            s->saved = FALSE;
        }
        break;
    }
}
