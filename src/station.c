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

#define MAX_STATIONS W2_STATIONS
#define PROFILE_KEY L"SOFTWARE\\wzc2k\\Profiles"

static const char *phases[] = {"idle",           "scanning",      "associating",
                               "authenticating", "authenticated", "waiting to retry"};
struct profile {
    ULONG version;
    NDIS_802_11_SSID ssid;
    BYTE pmk[32];
    BYTE password_len, password[63];
};
struct profile_list {
    ULONG version, count;
    struct profile items[W2_PROFILES];
};
struct station {
    struct w2_adapter adapter;
    struct profile profile;
    struct profile_list known;
    BOOL automatic;
    ULONG skip;
    WCHAR profile_id[17];
    RSNA_CTX rsna;
    enum phase phase, failed_phase;
    DWORD since, generation, group_serial, error, profile_error;
    DWORD random_error;
    RSNA_STATUS rsna_error;
    const char *rejected_message;
    BOOL seen, want, saved, radio, installed, pairwise_active, load_pending;
    DWORD profile_attempt;
    USHORT profile_revision;
    BOOL unsupported, scan_requested;
    enum { SCAN_UNCHECKED, SCAN_READY, SCAN_NEEDS_SSID } scan_radio;
    DWORD gui_scan;
    ULONG search_entries, search_matches;
    LONG rssi;
    ULONG group_mask;
    BYTE local[6], ap[6];
};
static struct station stations[MAX_STATIONS];
static HANDLE device = INVALID_HANDLE_VALUE;
static HCRYPTPROV provider;
static DWORD discovered;
static DWORD discovery_error;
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
enum profile_action { PROFILE_LOAD, PROFILE_SAVE, PROFILE_FORGET, PROFILE_PREFER };

static DWORD identify_profile(struct station *s)
{
    if (s->profile_id[0])
        return ERROR_SUCCESS;
    BYTE mac[6];
    static const BYTE zero[6];
    DWORD n, err = query(s, OID_802_3_CURRENT_ADDRESS, mac, sizeof(mac), &n);
    if (err)
        return err;
    if (n != sizeof(mac) || (mac[0] & 1) || !memcmp(mac, zero, sizeof(mac)))
        return ERROR_INVALID_DATA;
    /* brcmfmac returns the same firmware MAC for the current and permanent
     * address OIDs. Windows can assign a new interface GUID after a replug. */
    swprintf(s->profile_id, ARRAYSIZE(s->profile_id), L"MAC-%02X%02X%02X%02X%02X%02X", mac[0], mac[1], mac[2], mac[3],
             mac[4], mac[5]);
    return ERROR_SUCCESS;
}

static BOOL same_ssid(const NDIS_802_11_SSID *ssid, const BYTE *name, ULONG length)
{
    return ssid->SsidLength == length && !memcmp(ssid->Ssid, name, length);
}
static int profile_index(const struct profile_list *list, const BYTE *name, ULONG length)
{
    for (ULONG i = 0; i < list->count; ++i)
        if (same_ssid(&list->items[i].ssid, name, length))
            return (int)i;
    return -1;
}
static BOOL valid_password(const BYTE *password, ULONG length)
{
    if (length < 8 || length > 63)
        return FALSE;
    for (ULONG i = 0; i < length; ++i)
        if (password[i] < 32 || password[i] > 126)
            return FALSE;
    return TRUE;
}
static DWORD write_profiles(HKEY key, struct station *s, struct profile_list *list)
{
    list->version = 2;
    DWORD err;
    if (list->count) {
        DATA_BLOB plain = {offsetof(struct profile_list, items) + list->count * sizeof(struct profile), (BYTE *)list};
        DATA_BLOB cipher = {0};
        if (!CryptProtectData(&plain, L"wzc2k", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &cipher))
            return GetLastError();
        err = RegSetValueExW(key, s->profile_id, 0, REG_BINARY, cipher.pbData, cipher.cbData);
        LocalFree(cipher.pbData);
    } else {
        err = RegDeleteValueW(key, s->profile_id);
        if (err == ERROR_FILE_NOT_FOUND)
            err = ERROR_SUCCESS;
    }
    if (!err) {
        s->known = *list;
        s->skip = 0;
        ++s->profile_revision;
    }
    return err;
}
static DWORD load_profiles(HKEY key, struct station *s)
{
    BYTE cipher[sizeof(struct profile_list) + 2048];
    DWORD size = sizeof(cipher), type;
    DWORD err = RegQueryValueExW(key, s->profile_id, NULL, &type, cipher, &size);
    if (err && err != ERROR_MORE_DATA)
        return err;

    struct profile_list valid = {0};
    DATA_BLOB input = {size, cipher}, plain = {0};
    if (!err && type == REG_BINARY && size &&
        !CryptUnprotectData(&input, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &plain)) {
        err = GetLastError();
        if (err != ERROR_INVALID_DATA && err != ERROR_INVALID_PARAMETER && err != (DWORD)NTE_BAD_DATA)
            return err;
    }
    const size_t header = offsetof(struct profile_list, items);
    const struct profile_list *stored = (const void *)plain.pbData;
    ULONG stored_count = 0;
    if (plain.cbData >= header && stored->version == 2 && stored->count <= W2_PROFILES &&
        plain.cbData == header + stored->count * sizeof(struct profile)) {
        stored_count = stored->count;
        for (ULONG i = 0; i < stored_count; ++i) {
            const struct profile *p = &stored->items[i];
            if (p->version == 1 && p->ssid.SsidLength && p->ssid.SsidLength <= sizeof(p->ssid.Ssid) &&
                valid_password(p->password, p->password_len) &&
                profile_index(&valid, p->ssid.Ssid, p->ssid.SsidLength) < 0)
                valid.items[valid.count++] = *p;
        }
    }
    if (!valid.count || valid.count != stored_count)
        err = write_profiles(key, s, &valid);
    else {
        s->known = valid;
        err = ERROR_SUCCESS;
    }
    if (!err) {
        if (valid.count)
            s->profile = valid.items[0];
        else
            err = ERROR_FILE_NOT_FOUND;
    }
    if (plain.pbData) {
        SecureZeroMemory(plain.pbData, plain.cbData);
        LocalFree(plain.pbData);
    }
    SecureZeroMemory(&valid, sizeof(valid));
    return err;
}
static DWORD profiles(struct station *s, enum profile_action action, const NDIS_802_11_SSID *ssid)
{
    DWORD err = identify_profile(s);
    if (err)
        return err;
    HKEY key;
    REGSAM access = KEY_QUERY_VALUE | KEY_SET_VALUE;
    if (action == PROFILE_SAVE)
        err = RegCreateKeyExW(HKEY_LOCAL_MACHINE, PROFILE_KEY, 0, NULL, 0, access, NULL, &key, NULL);
    else
        err = RegOpenKeyExW(HKEY_LOCAL_MACHINE, PROFILE_KEY, 0, access, &key);
    if (err)
        return err;
    if (action == PROFILE_LOAD) {
        err = load_profiles(key, s);
    } else {
        struct profile_list next = s->known;
        int pos = profile_index(&next, ssid->Ssid, ssid->SsidLength);
        if (pos < 0 && action != PROFILE_SAVE)
            err = ERROR_NOT_FOUND;
        else if (pos < 0 && next.count == W2_PROFILES)
            err = ERROR_TOO_MANY_NAMES;
        else {
            if (action == PROFILE_FORGET) {
                --next.count;
                memmove(&next.items[pos], &next.items[pos + 1], (next.count - pos) * sizeof(struct profile));
                SecureZeroMemory(&next.items[next.count], sizeof(struct profile));
            } else {
                if (pos < 0)
                    pos = next.count++;
                struct profile first = action == PROFILE_SAVE ? s->profile : next.items[pos];
                memmove(next.items + 1, next.items, pos * sizeof(first));
                next.items[0] = first;
                SecureZeroMemory(&first, sizeof(first));
            }
            err = write_profiles(key, s, &next);
        }
        SecureZeroMemory(&next, sizeof(next));
    }
    RegCloseKey(key);
    return err;
}
static int random_bytes(void *context, rsna_u8 *p, rsna_size n)
{
    struct station *s = context;
    /* LiberNT's callback returns zero on success, CryptoAPI returns TRUE. */
    if (provider && CryptGenRandom(provider, n, p)) {
        s->random_error = ERROR_SUCCESS;
        return 0;
    }
    s->random_error = provider ? GetLastError() : ERROR_INVALID_HANDLE;
    return -1;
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
static void collect_network(struct w2_networks *list, const NDIS_WLAN_BSSID_EX *e, BOOL personal)
{
    BYTE security = personal ? W2_PERSONAL : e->Privacy ? W2_OTHER_SECURITY : W2_OPEN_NETWORK;
    for (ULONG i = 0; i < list->count; ++i) {
        struct w2_network *item = &list->items[i];
        if (item->security == security && item->length == e->Ssid.SsidLength &&
            !memcmp(item->ssid, e->Ssid.Ssid, item->length)) {
            if (item->rssi < e->Rssi)
                item->rssi = e->Rssi;
            return;
        }
    }
    if (list->count < W2_NETWORKS) {
        struct w2_network *item = &list->items[list->count++];
        item->length = e->Ssid.SsidLength;
        memcpy(item->ssid, e->Ssid.Ssid, item->length);
        item->security = security;
        item->rssi = e->Rssi;
    }
}
/* A previous service instance may have left the miniport disassociated.
 * Try a normal scan first. Only wake an idle adapter with no usable scan. */
static BOOL check_scan_radio(struct station *s)
{
    if (s->scan_radio != SCAN_UNCHECKED || s->phase == JOIN || s->phase == HANDSHAKE || s->phase == ONLINE)
        return FALSE;
    struct w2_media media;
    DWORD n;
    if (io(W2_MEDIA, s->adapter.id, 0, NULL, 0, &media, sizeof(media), &n) || n != sizeof(media))
        return FALSE;
    s->scan_radio = media.connected ? SCAN_READY : SCAN_NEEDS_SSID;
    return !media.connected;
}
static DWORD networks(struct station *s, struct w2_reply *r, struct w2_networks *list)
{
    DWORD size, err = query(s, OID_802_11_BSSID_LIST, scratch.bytes, sizeof(scratch.bytes), &size);
    if (err)
        return err == ERROR_GEN_FAILURE && check_scan_radio(s) ? ERROR_RETRY : err;
    if (size < 4)
        return ERROR_INVALID_DATA;
    ULONG entries = *(ULONG *)scratch.bytes, pos = 4;
    if (!entries && check_scan_radio(s))
        return ERROR_RETRY;
    if (entries)
        s->scan_radio = SCAN_READY;
    LONG strongest = LONG_MIN;
    int best = -1;
    ULONG matches = 0;
    for (ULONG i = 0; i < entries; ++i) {
        ULONG header = offsetof(NDIS_WLAN_BSSID_EX, IEs);
        if (size - pos < header)
            return ERROR_INVALID_DATA;
        const NDIS_WLAN_BSSID_EX *e = (const void *)(scratch.bytes + pos);
        if (e->Length < header || (e->Length & 3) || e->Length > size - pos || e->Ssid.SsidLength > 32 ||
            e->IELength > e->Length - header || e->IELength < sizeof(NDIS_802_11_FIXED_IEs))
            return ERROR_INVALID_DATA;
        const BYTE *rsn = find_rsn(e->IEs + sizeof(NDIS_802_11_FIXED_IEs), e->IELength - sizeof(NDIS_802_11_FIXED_IEs));
        if (s->radio && !memcmp(s->ap, e->MacAddress, sizeof(s->ap)))
            s->rssi = e->Rssi;
        if (list)
            collect_network(list, e, rsn != NULL);
        else if (r) {
            char name[129];
            display_ssid(e->Ssid.Ssid, e->Ssid.SsidLength, name);
            append(r, "%02X:%02X:%02X:%02X:%02X:%02X  %4ld dBm  %s  %s\n", e->MacAddress[0], e->MacAddress[1],
                   e->MacAddress[2], e->MacAddress[3], e->MacAddress[4], e->MacAddress[5], e->Rssi,
                   rsn          ? "WPA2-PSK/CCMP"
                   : e->Privacy ? "protected"
                                : "open",
                   name);
        } else {
            int rank = s->automatic ? profile_index(&s->known, e->Ssid.Ssid, e->Ssid.SsidLength)
                       : same_ssid(&s->profile.ssid, e->Ssid.Ssid, e->Ssid.SsidLength) ? 0
                                                                                       : -1;
            if (rank >= 0)
                ++matches;
            if (rsn && rank >= 0 && (!s->automatic || (ULONG)rank >= s->skip) &&
                (best < 0 || rank < best || (rank == best && e->Rssi > strongest))) {
                memcpy(s->ap, e->MacAddress, 6);
                s->rssi = strongest = e->Rssi;
                best = rank;
            }
        }
        pos += e->Length;
    }
    if (list)
        for (ULONG i = 0; i < list->count; ++i) {
            struct w2_network *item = &list->items[i];
            item->saved = item->security == W2_PERSONAL && profile_index(&s->known, item->ssid, item->length) >= 0;
        }
    if (r && !entries)
        append(r, "No networks found.\n");
    if (!r && !list) {
        if (s->automatic && best >= 0) {
            s->profile = s->known.items[best];
            s->saved = TRUE;
        } else if (s->automatic) {
            s->skip = 0;
        }
        s->search_entries = entries;
        s->search_matches = matches;
    }
    return r || list || best >= 0 ? 0 : ERROR_NOT_FOUND;
}
static void change(struct station *s, enum phase phase)
{
    s->phase = phase;
    s->since = GetTickCount();
}
static DWORD scan(struct station *s)
{
    if (s->scan_radio != SCAN_NEEDS_SSID) {
        DWORD err = number(s, OID_802_11_BSSID_LIST_SCAN, 0);
        if (!err || !check_scan_radio(s))
            return err;
    }
    /* Setting a nonempty SSID wakes a legacy NDIS radio after DISASSOCIATE.
     * An empty SSID would allow the miniport to join an arbitrary network. */
    NDIS_802_11_SSID idle = {.SsidLength = sizeof(idle.Ssid)};
    if (!provider)
        return ERROR_INVALID_HANDLE;
    if (!CryptGenRandom(provider, sizeof(idle.Ssid), idle.Ssid))
        return GetLastError();
    DWORD err = set(s, OID_802_11_SSID, &idle, sizeof(idle));
    if (err)
        return err;
    s->scan_radio = SCAN_READY;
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
    s->scan_requested = FALSE;
    struct w2_media media;
    DWORD n;
    BOOL pending_join = s->phase == JOIN || s->phase == HANDSHAKE;
    if (!pending_join && !io(W2_MEDIA, s->adapter.id, 0, NULL, 0, &media, sizeof(media), &n) && n == sizeof(media) &&
        !media.connected) {
        s->radio = FALSE;
        s->scan_radio = SCAN_UNCHECKED;
        return ERROR_SUCCESS;
    }
    DWORD err = number(s, OID_802_11_DISASSOCIATE, 0);
    if (err) {
        s->scan_radio = SCAN_UNCHECKED;
        if (err != ERROR_GEN_FAILURE || pending_join ||
            io(W2_MEDIA, s->adapter.id, 0, NULL, 0, &media, sizeof(media), &n) || n != sizeof(media) || media.connected)
            return err;
    }
    s->radio = FALSE;
    /* brcmfmac can wake on BSSID_LIST_SCAN. Try that before the fallback
     * SSID, which starts a real association attempt on this miniport. */
    s->scan_radio = SCAN_UNCHECKED;
    return ERROR_SUCCESS;
}
static void discard_unsaved_key(struct station *s)
{
    if (!s->saved) {
        SecureZeroMemory(s->profile.password, sizeof(s->profile.password));
        s->profile.password_len = 0;
        SecureZeroMemory(s->profile.pmk, sizeof(s->profile.pmk));
    }
}
static void fail(struct station *s, DWORD err)
{
    s->error = err;
    s->failed_phase = s->phase;
    if (err && (s->phase == JOIN || s->phase == HANDSHAKE)) {
        if (s->automatic) {
            int pos = profile_index(&s->known, s->profile.ssid.Ssid, s->profile.ssid.SsidLength);
            s->skip = pos >= 0 && (ULONG)(pos + 1) < s->known.count ? (ULONG)(pos + 1) : 0;
        } else {
            s->want = FALSE;
            discard_unsaved_key(s);
        }
    }
    if (s->radio || s->phase == JOIN || s->phase == HANDSHAKE || s->phase == ONLINE)
        leave(s);
    change(s, s->want ? RETRY : IDLE);
}
static DWORD associate(struct station *s)
{
    DWORD err;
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
    RsnaSetRandom(&s->rsna, random_bytes, s);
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
        RSNA_STATUS reason = RsnaLastError(&s->rsna);
        if (reason != RSNA_OK) {
            const BYTE *key = in + 14 + EAPOL_HDR_LEN + KEYDESC_OFF_KEYINFO;
            unsigned flags = ((unsigned)key[0] << 8) | key[1];
            s->rsna_error = reason;
            s->rejected_message = !(flags & KEYINFO_KEY_ACK)    ? "EAPOL-Key"
                                  : !(flags & KEYINFO_KEY_TYPE) ? "group key"
                                  : flags & KEYINFO_KEY_MIC     ? "M3"
                                                                : "M1";
        }
        if (state == RSNA_STATE_FAILED) {
            if (reason == RSNA_ERR_RANDOM)
                return s->random_error ? s->random_error : ERROR_GEN_FAILURE;
            return ERROR_LOGON_FAILURE;
        }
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
            s->rejected_message = NULL;
            if (!s->installed) {
                s->installed = TRUE;
                s->error = 0;
                change(s, ONLINE);
                if (!s->saved ||
                    (!s->automatic && profile_index(&s->known, s->profile.ssid.Ssid, s->profile.ssid.SsidLength) > 0)) {
                    s->profile_error = profiles(s, PROFILE_SAVE, &s->profile.ssid);
                    s->saved = !s->profile_error;
                }
                s->automatic = s->saved;
                s->skip = 0;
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
        err = networks(s, NULL, NULL);
        if (err == ERROR_RETRY && s->scan_radio == SCAN_NEEDS_SSID) {
            err = scan(s);
            if (!err)
                change(s, SEARCH);
        } else if (!err) {
            change(s, JOIN);
            s->error = 0;
            err = associate(s);
        }
        if (err)
            fail(s, err);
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
        else if (s->phase == HANDSHAKE && GetTickCount() - s->since > 15000)
            fail(s, ERROR_TIMEOUT);
        break;
    default:
        break;
    }
}
static BOOL lacks_wpa2(struct station *s)
{
    DWORD n = 0;
    const NDIS_802_11_CAPABILITY *cap = (const void *)scratch.bytes;
    ULONG base = offsetof(NDIS_802_11_CAPABILITY, AuthenticationEncryptionSupported);
    if (query(s, OID_802_11_CAPABILITY, scratch.bytes, sizeof(scratch.bytes), &n) || n < base || cap->Version != 2 ||
        cap->Length < base || cap->Length > n ||
        cap->NoOfAuthEncryptPairsSupported > (cap->Length - base) / sizeof(cap->AuthenticationEncryptionSupported[0]))
        return FALSE; /* Older drivers may omit this optional OID. */
    for (ULONG i = 0; i < cap->NoOfAuthEncryptPairsSupported; ++i) {
        const NDIS_802_11_AUTHENTICATION_ENCRYPTION *p = &cap->AuthenticationEncryptionSupported[i];
        if (p->AuthModeSupported == Ndis802_11AuthModeWPA2PSK &&
            p->EncryptStatusSupported == Ndis802_11Encryption3Enabled)
            return FALSE;
    }
    return TRUE;
}
static void discover(void)
{
    if (device == INVALID_HANDLE_VALUE) {
        device = CreateFileW(W2_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (device == INVALID_HANDLE_VALUE) {
            discovery_error = GetLastError();
            return;
        }
    }
    discovery_error = ERROR_SUCCESS;
    for (int i = 0; i < MAX_STATIONS; ++i)
        stations[i].seen = FALSE;
    for (ULONG i = 0; i < MAX_STATIONS; ++i) {
        struct w2_adapter a;
        DWORD n, err = io(W2_ENUM, i, 0, NULL, 0, &a, sizeof(a), &n);
        if (err || n != sizeof(a)) {
            if (err != ERROR_NO_MORE_ITEMS)
                discovery_error = err ? err : ERROR_INVALID_DATA;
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
            s->unsupported = lacks_wpa2(s);
            s->load_pending = TRUE;
        }
        if (s->load_pending && (!s->profile_error || GetTickCount() - s->profile_attempt >= 5000)) {
            s->profile_attempt = GetTickCount();
            DWORD e = profiles(s, PROFILE_LOAD, NULL);
            s->load_pending = e && e != ERROR_FILE_NOT_FOUND;
            s->profile_error = s->load_pending ? e : ERROR_SUCCESS;
            if (!e) {
                s->automatic = s->saved = s->want = TRUE;
                change(s, RETRY);
                s->since -= 5000;
            }
        }
        s->seen = TRUE;
    }
    for (int i = 0; i < MAX_STATIONS; ++i)
        if (stations[i].adapter.id && !stations[i].seen)
            SecureZeroMemory(stations + i, sizeof(stations[i]));
    discovered = GetTickCount();
}
static void discard_guid_profiles(void)
{
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, PROFILE_KEY, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &key))
        return;
    DWORD index = 0;
    for (;;) {
        WCHAR name[39];
        DWORD length = ARRAYSIZE(name);
        LONG err = RegEnumValueW(key, index, name, &length, NULL, NULL, NULL, NULL);
        if (err != ERROR_SUCCESS && err != ERROR_MORE_DATA)
            break;
        if (!err && length == 38 && name[0] == L'{' && name[37] == L'}' && !RegDeleteValueW(key, name)) {
            index = 0;
            continue;
        }
        ++index;
    }
    RegCloseKey(key);
}
void stations_start(void)
{
    discard_guid_profiles();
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
static void show_bind_history(struct w2_reply *r)
{
    static const char *const steps[] = {
        "adapter name", "allocate context", "open adapter",   "infrastructure mode", "packet pool",
        "buffer pool",  "lookahead",        "multicast list", "packet filter",       "bound",
        "unbound"};
    struct w2_bind_history history;
    DWORD n, err = io(W2_BIND_HISTORY, 0, 0, NULL, 0, &history, sizeof(history), &n);
    if (err || n != sizeof(history)) {
        append(r, "Cannot read Wzc2kIo binding history (error %lu). Check the installed protocol version.\n",
               err ? err : (DWORD)ERROR_INVALID_DATA);
        return;
    }
    append(r, "Wzc2kIo bind callbacks since driver load: %lu\n", history.total);
    ULONG count = min(history.total, ARRAYSIZE(history.records));
    for (ULONG i = 0; i < count; ++i) {
        struct w2_bind_record *b = &history.records[(history.total - count + i) % ARRAYSIZE(history.records)];
        b->name[ARRAYSIZE(b->name) - 1] = 0;
        append(r, "  #%lu %ls: %s, NDIS 0x%08lx\n", b->attempt, b->name,
               b->step < ARRAYSIZE(steps) ? steps[b->step] : "unknown step", b->status);
    }
}
static void snapshot(struct w2_snapshot *out)
{
    ULONG n = 0;
    IP_ADAPTER_INFO *list = NULL;
    if (GetAdaptersInfo(NULL, &n) == ERROR_BUFFER_OVERFLOW) {
        list = malloc(n);
        if (list && GetAdaptersInfo(list, &n)) {
            free(list);
            list = NULL;
        }
    }
    for (size_t i = 0; i < MAX_STATIONS; ++i) {
        const struct station *s = &stations[i];
        if (!s->adapter.id)
            continue;
        struct w2_status *row = &out->stations[out->count++];
        row->adapter = s->adapter;
        row->phase = s->phase;
        row->rssi = s->rssi;
        row->error = s->error;
        row->radio = s->radio;
        row->failed_phase = s->failed_phase;
        row->profile_error = s->profile_error;
        row->saved = s->saved;
        row->profile_revision = s->profile_revision;
        row->loading = s->load_pending;
        row->unsupported = s->unsupported;
        row->ssid_len = s->profile.ssid.SsidLength;
        memcpy(row->ssid, s->profile.ssid.Ssid, row->ssid_len);
        char guid[40];
        WideCharToMultiByte(CP_ACP, 0, s->adapter.guid, -1, guid, sizeof(guid), NULL, NULL);
        for (const IP_ADAPTER_INFO *p = list; p; p = p->Next) {
            if (!_stricmp(p->AdapterName, guid)) {
                snprintf(row->address, sizeof(row->address), "%s", p->IpAddressList.IpAddress.String);
                snprintf(row->description, sizeof(row->description), "%.*s", (int)sizeof(row->description) - 1,
                         p->Description);
                break;
            }
        }
    }
    free(list);
}
void stations_command_bound(const struct w2_command_msg *c, ULONG binding, struct w2_reply *r)
{
    if (c->guid[38] || (c->version != 1 && c->version != 2) || c->command > CMD_SHOW_KEY ||
        (c->version == 1 && (c->command == CMD_SNAPSHOT || c->command == CMD_NETWORKS)) ||
        c->ssid_len > sizeof(c->ssid) || c->password_len > sizeof(c->password)) {
        r->error = ERROR_INVALID_PARAMETER;
        return;
    }
    discover();
    if (discovery_error) {
        r->error = discovery_error;
        append(r, "%s (error %lu).\n",
               device == INVALID_HANDLE_VALUE ? "Cannot access Wzc2kIo" : "Cannot enumerate Wzc2kIo interfaces",
               discovery_error);
        return;
    }
    if (c->command == CMD_SNAPSHOT) {
        snapshot(&r->snapshot);
        return;
    }
    struct station *s = NULL;
    unsigned count = 0;
    for (unsigned i = 0; i < MAX_STATIONS; ++i) {
        struct station *p = stations + i;
        if (!p->adapter.id)
            continue;
        if (!c->guid[0] || !_wcsicmp(c->guid, p->adapter.guid)) {
            s = p;
            ++count;
            if (c->command == CMD_LIST)
                append(r, "%ls  %s\n", p->adapter.guid, phases[p->phase]);
        }
    }
    if (c->command == CMD_LIST) {
        if (!count) {
            append(r,
                   c->guid[0] ? "No bound wireless interface matches that GUID.\n" : "No bound wireless interfaces.\n");
            show_bind_history(r);
        }
        return;
    }
    if (count != 1) {
        r->error = count ? ERROR_INVALID_PARAMETER : ERROR_DEVICE_NOT_CONNECTED;
        append(r, count ? "Select an interface with --interface {GUID}.\n"
                        : "Wireless interface unavailable. Run wzc2k list for binding details.\n");
        return;
    }
    if (c->version == 2 && (!c->guid[0] || binding != s->adapter.id)) {
        r->error = ERROR_DEVICE_NOT_CONNECTED;
        return;
    }
    NDIS_802_11_SSID target = {.SsidLength = c->ssid_len};
    memcpy(target.Ssid, c->ssid, c->ssid_len);
    int pos = profile_index(&s->known, c->ssid, c->ssid_len);
    if (s->load_pending && (c->command == CMD_CONNECT || c->command == CMD_RESUME || c->command == CMD_FORGET ||
                            c->command == CMD_PREFER || c->command == CMD_PROFILES || c->command == CMD_SHOW_KEY)) {
        r->error = s->profile_error ? s->profile_error : ERROR_NOT_READY;
        return;
    }
    switch (c->command) {
    case CMD_STATUS:
        tick(s);
        append(r, "Interface: %ls\nRadio associated: %s\nWPA2: %s\nLast error: %lu\nProfile storage error: %lu\n",
               s->adapter.guid, s->radio ? "yes" : "no", phases[s->phase], s->error, s->profile_error);
        append(r, "Profile ID: %ls\nSaved profile: %s\n", s->profile_id[0] ? s->profile_id : L"unavailable",
               s->saved          ? "yes"
               : s->load_pending ? "waiting to load"
                                 : "no");
        if (s->error)
            append(r, "Last failure during: %s\n", phases[s->failed_phase]);
        if (s->phase == IDLE && s->failed_phase == HANDSHAKE &&
            (s->error == ERROR_TIMEOUT || s->error == ERROR_CONNECTION_ABORTED || s->error == ERROR_LOGON_FAILURE))
            append(r, "WPA2 authentication did not complete. Check the passphrase and run connect again.\n");
        if (s->phase == IDLE && s->failed_phase == JOIN && s->error == ERROR_TIMEOUT)
            append(r, "Association timed out. Run connect to try again.\n");
        if (s->failed_phase == SEARCH && s->error == ERROR_NOT_FOUND)
            append(r, "BSSIDs in last connection scan: %lu\nBSSIDs matching requested SSID: %lu\n", s->search_entries,
                   s->search_matches);
        if (s->rejected_message) {
            static const char *const reasons[] = {
                [RSNA_ERR_PARAM] = "invalid argument",           [RSNA_ERR_TOO_SMALL] = "reply buffer too small",
                [RSNA_ERR_MALFORMED] = "malformed key message",  [RSNA_ERR_REPLAY] = "replay counter rejected",
                [RSNA_ERR_MIC] = "MIC verification failed",      [RSNA_ERR_UNWRAP] = "key unwrap failed",
                [RSNA_ERR_STATE] = "unexpected handshake state", [RSNA_ERR_NO_GTK] = "missing group key",
                [RSNA_ERR_RANDOM] = "nonce generation failed"};
            const char *reason = (unsigned)s->rsna_error < ARRAYSIZE(reasons) ? reasons[s->rsna_error] : NULL;
            append(r, "Last rejected EAPOL-Key: %s (%s)\n", s->rejected_message, reason ? reason : "unknown error");
        }
        ip_status(s, r);
        break;
    case CMD_NETWORKS:
    case CMD_SCAN: {
        ULONG original_id = s->adapter.id;
        BOOL cached = c->command == CMD_NETWORKS && s->scan_requested && GetTickCount() - s->gui_scan < 5000;
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (!cached) {
                r->error = scan(s);
                if (r->error)
                    break;
                s->scan_requested = TRUE;
                s->gui_scan = GetTickCount();
                for (int i = 0; i < 30; ++i) {
                    Sleep(100);
                    stations_tick();
                }
            }
            if (s->adapter.id != original_id) {
                r->error = ERROR_DEVICE_NOT_CONNECTED;
                break;
            }
            r->error = networks(s, c->command == CMD_SCAN ? r : NULL, c->command == CMD_NETWORKS ? &r->networks : NULL);
            if (r->error != ERROR_RETRY || s->scan_radio != SCAN_NEEDS_SSID)
                break;
            cached = FALSE;
        }
        break;
    }
    case CMD_PROFILES:
        for (ULONG i = 0; i < s->known.count; ++i) {
            const NDIS_802_11_SSID *name = &s->known.items[i].ssid;
            if (c->version == 2) {
                struct w2_network *item = &r->networks.items[r->networks.count++];
                item->length = name->SsidLength;
                memcpy(item->ssid, name->Ssid, item->length);
            } else {
                char text[129];
                display_ssid(name->Ssid, name->SsidLength, text);
                append(r, "%lu. %s\n", i + 1, text);
            }
        }
        if (!s->known.count && c->version == 1)
            append(r, "No saved networks.\n");
        break;
    case CMD_SHOW_KEY:
        /* Only the dedicated administrator pipe dispatches this operation. */
        if (pos < 0)
            r->error = ERROR_NOT_FOUND;
        else {
            const struct profile *p = &s->known.items[pos];
            append(r, "%.*s\n", (int)p->password_len, (const char *)p->password);
        }
        break;
    case CMD_PREFER:
        r->error = profiles(s, PROFILE_PREFER, &target);
        break;
    case CMD_RESUME:
        if (pos < 0) {
            r->error = ERROR_NOT_FOUND;
            break;
        }
        s->automatic = FALSE;
        s->want = TRUE;
        fail(s, 0);
        s->profile = s->known.items[pos];
        s->saved = TRUE;
        s->since -= 5000;
        tick(s);
        break;
    case CMD_CONNECT:
        if (!provider || !c->ssid_len || !valid_password(c->password, c->password_len)) {
            r->error = ERROR_INVALID_PARAMETER;
            break;
        }
        if (pos < 0 && s->known.count == W2_PROFILES) {
            r->error = ERROR_TOO_MANY_NAMES;
            break;
        }
        s->automatic = s->want = FALSE;
        fail(s, 0);
        if (RsnaInit(&s->rsna, c->ssid, c->ssid_len, (const char *)c->password, c->password_len) != RSNA_OK) {
            r->error = ERROR_INVALID_DATA;
            break;
        }
        SecureZeroMemory(&s->profile, sizeof(s->profile));
        s->profile.version = 1;
        s->profile.password_len = c->password_len;
        memcpy(s->profile.password, c->password, c->password_len);
        s->profile.ssid.SsidLength = c->ssid_len;
        memcpy(s->profile.ssid.Ssid, c->ssid, c->ssid_len);
        RsnaGetPmk(&s->rsna, s->profile.pmk);
        reset_auth(s);
        s->saved = FALSE;
        s->load_pending = FALSE;
        s->profile_error = 0;
        s->rejected_message = NULL;
        s->want = TRUE;
        change(s, RETRY);
        s->since -= 5000;
        tick(s);
        append(r, "Connection requested. Use status to follow authentication and IP configuration.\n");
        break;
    case CMD_FORGET:
        if (!target.SsidLength)
            target = s->profile.ssid;
        r->error = profiles(s, PROFILE_FORGET, &target);
        if (r->error || !same_ssid(&s->profile.ssid, target.Ssid, target.SsidLength))
            break;
        /* Removing the current network ends its association. If the user had
         * already disconnected, keep that choice until the next attachment. */
        s->want = s->want && s->known.count;
        s->automatic = s->want;
        r->error = leave(s);
        if (r->error && c->version == 1)
            append(r, "Profile removed. Radio disassociation failed (error %lu).\n", r->error);
        SecureZeroMemory(&s->profile, sizeof(s->profile));
        s->saved = FALSE;
        if (s->want) {
            s->profile = s->known.items[0];
            s->saved = TRUE;
        }
        s->error = r->error;
        s->failed_phase = IDLE;
        s->rejected_message = NULL;
        change(s, s->want ? RETRY : IDLE);
        break;
    case CMD_DISCONNECT:
        if (target.SsidLength && !same_ssid(&s->profile.ssid, target.Ssid, target.SsidLength)) {
            r->error = ERROR_NOT_FOUND;
            break;
        }
        s->automatic = s->want = FALSE;
        r->error = leave(s);
        s->error = r->error;
        s->failed_phase = IDLE;
        s->rejected_message = NULL;
        discard_unsaved_key(s);
        change(s, IDLE);
        break;
    }
}
