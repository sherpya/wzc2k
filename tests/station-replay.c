/* SPDX-License-Identifier: GPL-3.0-or-later
 * Exercise the actual service frame pump against the upstream test authenticator.
 */
#include "../src/station.h"
#include <assert.h>
#include <wincrypt.h>
static BOOL WINAPI transport(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static BOOL WINAPI crypto_random(HCRYPTPROV handle, DWORD length, BYTE *bytes);
static WCHAR test_profile_key[64];
#define DeviceIoControl transport
#define CryptGenRandom crypto_random
#define RegOpenKeyExW(root, path, opt, access, key) RegOpenKeyExW(HKEY_CURRENT_USER, test_profile_key, opt, access, key)
#define RegCreateKeyExW(root, path, reserved, cls, opt, access, sa, key, how)                                          \
    RegCreateKeyExW(HKEY_CURRENT_USER, test_profile_key, reserved, cls, REG_OPTION_VOLATILE, access, sa, key, how)
#include "../src/station.c"
#undef DeviceIoControl
#undef CryptGenRandom
#undef RegOpenKeyExW
#undef RegCreateKeyExW
#define main upstream_suite
#include "../vendor/rsna/test_rsna.c"
#undef main

static BYTE incoming[W2_MAX_FRAME], reply[W2_MAX_FRAME], pairwise[16], group_key[16];
static unsigned incoming_len, transmits, installs, last_install_after;
static ULONG removed_slots;
static const BYTE local_mac[] = {2, 0, 0, 0, 0, 2}, ap_mac[] = {2, 0, 0, 0, 0, 1};
static BYTE rsn[] = {48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0};
static DWORD enum_error = ERROR_NO_MORE_ITEMS;
static struct w2_adapter attached;
static BOOL mac_ready = TRUE;
static BOOL other_dongle;
static unsigned scans, disassociations, wakes, joins;
static BOOL radio_off, ap_visible = TRUE, extra_networks, media_connected, fail_disassociate, scan_wakes_radio;
static struct w2_bind_history history;
static BOOL rng_available = TRUE;
static BOOL WINAPI crypto_random(HCRYPTPROV handle, DWORD length, BYTE *bytes)
{
    assert(handle == provider && handle && length == RSNA_NONCE_LEN);
    if (!rng_available) {
        SetLastError(NTE_FAIL);
        return FALSE;
    }
    memset(bytes, 0x5a, length);
    return TRUE;
}
static BOOL WINAPI transport(HANDLE device_handle, DWORD code, LPVOID input, DWORD length, LPVOID output,
                             DWORD capacity, LPDWORD used, LPOVERLAPPED overlapped)
{
    const struct w2_request *r = input;
    (void)device_handle;
    (void)overlapped;
    assert(code == W2_IOCTL);
    *used = 0;
    if (r->operation == W2_ENUM) {
        if (attached.id && !r->id) {
            assert(capacity == sizeof(attached));
            memcpy(output, &attached, sizeof(attached));
            *used = sizeof(attached);
            return TRUE;
        }
        SetLastError(enum_error);
        return FALSE;
    } else if (r->operation == W2_BIND_HISTORY) {
        assert(capacity == sizeof(history));
        memcpy(output, &history, sizeof(history));
        *used = sizeof(history);
    } else if (r->operation == W2_QUERY) {
        if (r->oid == OID_802_11_CAPABILITY) {
            SetLastError(ERROR_NOT_SUPPORTED);
            return FALSE;
        }
        if (r->oid == OID_802_11_BSSID_LIST) {
            ULONG entries = radio_off || !ap_visible ? 0 : extra_networks ? 3 : 1;
            memcpy(output, &entries, sizeof(entries));
            *used = sizeof(entries);
            for (ULONG i = 0; i < entries; ++i) {
                NDIS_WLAN_BSSID_EX *e = (void *)((BYTE *)output + *used);
                ULONG ie_len = sizeof(NDIS_802_11_FIXED_IEs) + sizeof(rsn);
                ULONG len = (offsetof(NDIS_WLAN_BSSID_EX, IEs) + ie_len + 3) & ~3u;
                assert(*used + len <= capacity);
                memset(e, 0, len);
                e->Length = len;
                e->IELength = ie_len;
                e->Ssid.SsidLength = 4;
                memcpy(e->Ssid.Ssid, i == 1 ? "Home" : "Test", 4);
                memcpy(e->MacAddress, ap_mac, 6);
                e->Rssi = i == 1 ? -33 : i == 2 ? -40 : -50;
                e->MacAddress[5] += i;
                e->Privacy = 1;
                memcpy(e->IEs + sizeof(NDIS_802_11_FIXED_IEs), rsn, sizeof(rsn));
                *used += len;
            }
        } else if (r->oid == OID_802_11_ASSOCIATION_INFORMATION) {
            NDIS_802_11_ASSOCIATION_INFORMATION info = {
                .Length = sizeof(info), .RequestIELength = sizeof(rsn), .OffsetRequestIEs = sizeof(info)};
            *used = sizeof(info) + sizeof(rsn);
            assert(capacity >= *used);
            memcpy(output, &info, sizeof(info));
            memcpy((BYTE *)output + sizeof(info), rsn, sizeof(rsn));
        } else {
            assert((r->oid == OID_802_3_CURRENT_ADDRESS || r->oid == OID_802_11_BSSID) && capacity == 6);
            if (r->oid == OID_802_3_CURRENT_ADDRESS && !mac_ready) {
                SetLastError(ERROR_NOT_READY);
                return FALSE;
            }
            memcpy(output, r->oid == OID_802_11_BSSID ? ap_mac : local_mac, 6);
            if (r->oid == OID_802_3_CURRENT_ADDRESS && other_dongle)
                ((BYTE *)output)[5] = 9;
            *used = 6;
        }
    } else if (r->operation == W2_MEDIA) {
        struct w2_media media = {.connected = media_connected};
        assert(capacity == sizeof(media));
        memcpy(output, &media, sizeof(media));
        *used = sizeof(media);
    } else if (r->operation == W2_SET && r->oid == OID_802_11_BSSID_LIST_SCAN) {
        ++scans;
        if (scan_wakes_radio)
            radio_off = FALSE;
    } else if (r->operation == W2_SET && r->oid == OID_802_11_SSID) {
        const NDIS_802_11_SSID *ssid = (const void *)(r + 1);
        assert(length == sizeof(*r) + sizeof(*ssid));
        if (ssid->SsidLength == sizeof(ssid->Ssid)) {
            assert(ssid->Ssid[0] == 0x5a);
            ++wakes;
        } else {
            assert(ssid->SsidLength == 4 && !memcmp(ssid->Ssid, "Test", 4));
            ++joins;
        }
        radio_off = FALSE;
    } else if (r->operation == W2_SET && r->oid == OID_802_11_BSSID) {
        assert(length == sizeof(*r) + sizeof(ap_mac) && !memcmp(r + 1, ap_mac, sizeof(ap_mac)));
    } else if (r->operation == W2_SET &&
               (r->oid == OID_802_11_AUTHENTICATION_MODE || r->oid == OID_802_11_ENCRYPTION_STATUS ||
                r->oid == OID_802_11_INFRASTRUCTURE_MODE)) {
        assert(length == sizeof(*r) + sizeof(ULONG));
    } else if (r->operation == W2_RX) {
        assert(incoming_len <= capacity);
        memcpy(output, incoming, incoming_len);
        *used = incoming_len;
        incoming_len = 0;
    } else if (r->operation == W2_TX) {
        assert(length - sizeof(*r) <= sizeof(reply));
        memcpy(reply, r + 1, length - sizeof(*r));
        ++transmits;
    } else if (r->operation == W2_SET && r->oid == OID_802_11_REMOVE_KEY) {
        const NDIS_802_11_REMOVE_KEY *key = (const void *)(r + 1);
        assert(key->Length == sizeof(*key));
        ULONG bit = key->KeyIndex == 0x40000000u ? 16u : (1u << key->KeyIndex);
        assert(!(removed_slots & bit));
        removed_slots |= bit;
    } else if (r->operation == W2_SET && r->oid == OID_802_11_DISASSOCIATE) {
        ++disassociations;
        media_connected = FALSE;
        radio_off = TRUE;
        if (fail_disassociate) {
            SetLastError(ERROR_GEN_FAILURE);
            return FALSE;
        }
    } else {
        assert(r->operation == W2_SET && r->oid == OID_802_11_ADD_KEY);
        const NDIS_802_11_KEY *k = (const void *)(r + 1);
        assert(k->KeyLength == 16 && length == sizeof(*r) + k->Length);
        if (k->KeyIndex & 0x40000000u) {
            assert(k->KeyIndex == 0xc0000000u);
            memcpy(pairwise, k->KeyMaterial, 16);
        } else {
            assert(k->KeyIndex & 0x20000000u);
            memcpy(group_key, k->KeyMaterial, 16);
        }
        ++installs;
        last_install_after = transmits;
    }
    return TRUE;
}
static void reconnect_test(void)
{
    const WCHAR a[] = L"{00000000-0000-0000-0000-000000000001}", b[] = L"{00000000-0000-0000-0000-000000000002}";
    swprintf(test_profile_key, ARRAYSIZE(test_profile_key), L"Software\\wzc2k-replay-%lu", GetCurrentProcessId());
    HKEY registry;
    DWORD disposition;
    assert(!RegCreateKeyExW(HKEY_CURRENT_USER, test_profile_key, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL,
                            &registry, &disposition) &&
           disposition == REG_CREATED_NEW_KEY);
    enum_error = ERROR_NO_MORE_ITEMS;
    discover();
    assert(!stations[0].adapter.id);
    struct profile original = {.version = 1, .ssid = {.SsidLength = 4, .Ssid = "Test"}, .pmk = {3, 5, 7}};
    struct station old = {.profile = original};
    wcscpy(old.adapter.guid, a);
    DATA_BLOB plain = {offsetof(struct profile, password_len), (BYTE *)&original}, cipher = {0};
    assert(CryptProtectData(&plain, L"wzc2k", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &cipher));
    assert(!RegSetValueExW(registry, a, 0, REG_BINARY, cipher.pbData, cipher.cbData));

    attached.id = 1;
    wcscpy(attached.guid, b);
    discard_guid_profiles();
    assert(RegQueryValueExW(registry, a, NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);
    assert(!RegSetValueExW(registry, L"MAC-020000000002", 0, REG_BINARY, cipher.pbData, cipher.cbData));
    discover();
    assert(!stations[0].saved && !stations[0].want && !stations[0].load_pending && !stations[0].profile_error);
    assert(RegQueryValueExW(registry, stations[0].profile_id, NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);
    /* A current list can contain a valid profile next to a previously migrated PMK-only entry. */
    struct profile_list mixed = {.version = 2, .count = 2};
    mixed.items[0] = original;
    original.password_len = 8;
    memcpy(original.password, "testpass", 8);
    mixed.items[1] = original;
    DATA_BLOB input = {offsetof(struct profile_list, items) + 2 * sizeof(original), (BYTE *)&mixed}, encrypted = {0};
    assert(CryptProtectData(&input, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &encrypted));
    assert(!RegSetValueExW(registry, stations[0].profile_id, 0, REG_BINARY, encrypted.pbData, encrypted.cbData));
    LocalFree(encrypted.pbData);
    attached.id = 0;
    discover();
    wcscpy(attached.guid, a);
    attached.id = 2;
    discover();
    assert(stations[0].saved && stations[0].want && stations[0].known.count == 1 &&
           !memcmp(&stations[0].profile, &original, sizeof(original)));
    attached.id = 0;
    discover();
    wcscpy(attached.guid, b);
    attached.id = 3;
    other_dongle = TRUE;
    discover();
    assert(!stations[0].saved && !stations[0].want && !stations[0].profile_error);
    attached.id = 0;
    discover();
    other_dongle = FALSE;
    attached.id = 4;
    mac_ready = FALSE;
    discover();
    assert(stations[0].load_pending && !stations[0].want && stations[0].profile_error == ERROR_NOT_READY);
    mac_ready = TRUE;
    stations[0].profile_attempt -= 5000;
    discover();
    assert(stations[0].saved && stations[0].want && !stations[0].profile_error);
    assert(!memcmp(&stations[0].profile, &original, sizeof(original)));
    stations_tick();
    assert(stations[0].phase == SEARCH && scans == 1);
    struct w2_command_msg view = {.version = 2, .command = CMD_SNAPSHOT};
    struct w2_reply reply = {0};
    stations_command_bound(&view, 0, &reply);
    assert(!reply.error && reply.snapshot.count == 1 && reply.snapshot.stations[0].adapter.id == 4);
    assert(reply.snapshot.stations[0].saved && !memcmp(reply.snapshot.stations[0].ssid, "Test", 4));
    wcscpy(view.guid, b);
    view.command = CMD_FORGET;
    stations_command_bound(&view, 3, &reply);
    assert(reply.error == ERROR_DEVICE_NOT_CONNECTED && stations[0].saved);
    assert(!profiles(stations, PROFILE_SAVE, &stations->profile.ssid));
    struct station *s = stations;
    s->profile = (struct profile){
        .version = 1, .ssid = {.SsidLength = 4, .Ssid = "Home"}, .password_len = 8, .password = "onlytest"};
    assert(!profiles(s, PROFILE_SAVE, &s->profile.ssid));
    assert(!profiles(&old, PROFILE_LOAD, NULL) && old.known.count == 2);
    assert(!memcmp(old.profile.password, "onlytest", 8));
    struct w2_command_msg cmd = {.version = 1, .command = CMD_PROFILES};
    struct w2_reply output = {0};
    stations_command_bound(&cmd, 0, &output);
    assert(!output.error && !strcmp(output.text, "1. Home\n2. Test\n"));
    radio_off = FALSE;
    extra_networks = TRUE;
    s->automatic = TRUE;
    assert(!networks(s, NULL, NULL) && s->profile.ssid.Ssid[0] == 'H');
    cmd.command = CMD_PREFER;
    cmd.ssid_len = 4;
    memcpy(cmd.ssid, "Test", 4);
    stations_command_bound(&cmd, 0, &output);
    assert(!output.error && !profiles(&old, PROFILE_LOAD, NULL) && old.profile.ssid.Ssid[0] == 'T');
    assert(!networks(s, NULL, NULL) && s->profile.ssid.Ssid[0] == 'T' && s->rssi == -40 && s->ap[5] == ap_mac[5] + 2);
    s->skip = 1;
    assert(!networks(s, NULL, NULL) && s->profile.ssid.Ssid[0] == 'H');
    s->skip = 0;
    assert(!networks(s, NULL, NULL) && s->profile.ssid.Ssid[0] == 'T');
    struct w2_networks rows = {0};
    assert(!networks(s, NULL, &rows) && rows.count == 2 && rows.items[0].saved && rows.items[1].saved);
    cmd.command = CMD_SHOW_KEY;
    memset(&output, 0, sizeof(output));
    stations_command_bound(&cmd, 0, &output);
    assert(!output.error && !strcmp(output.text, "testpass\n"));
    memcpy(cmd.ssid, "Home", 4);
    memset(&output, 0, sizeof(output));
    stations_command_bound(&cmd, 0, &output);
    assert(!output.error && !strcmp(output.text, "onlytest\n"));
    cmd.command = CMD_FORGET;
    enum phase before = s->phase;
    memset(&output, 0, sizeof(output));
    stations_command_bound(&cmd, 0, &output);
    assert(!output.error && s->phase == before && s->want && s->known.count == 1);
    assert(!profiles(&old, PROFILE_LOAD, NULL) && old.known.count == 1 && old.known.items[0].ssid.Ssid[0] == 'T');
    extra_networks = FALSE;
    /* Removing the last valid record deletes the MAC value. GUID values are never loaded. */
    assert(!RegSetValueExW(registry, a, 0, REG_BINARY, cipher.pbData, cipher.cbData));
    assert(!profiles(stations, PROFILE_FORGET, &stations->profile.ssid));
    assert(profiles(&old, PROFILE_LOAD, NULL) == ERROR_FILE_NOT_FOUND);
    DWORD garbage = 0;
    assert(!RegSetValueExW(registry, old.profile_id, 0, REG_BINARY, (BYTE *)&garbage, sizeof(garbage)));
    assert(profiles(&old, PROFILE_LOAD, NULL) == ERROR_FILE_NOT_FOUND);
    assert(RegQueryValueExW(registry, old.profile_id, NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);
    LocalFree(cipher.pbData);
    RegCloseKey(registry);
    assert(!RegDeleteKeyW(HKEY_CURRENT_USER, test_profile_key));
    puts("Profile replay passed: obsolete and mixed profiles, priority, reattachment and forget.");
}
static void scan_after_disconnect_test(void)
{
    attached.id = 0;
    discover();
    attached.id = 5;
    discover();
    struct station *s = &stations[0];
    struct w2_command_msg cmd = {.command = CMD_CONNECT,
                                 .version = 2,
                                 .ssid = "Test",
                                 .ssid_len = 4,
                                 .password = "passphrase",
                                 .password_len = 10};
    wcscpy(cmd.guid, attached.guid);
    struct w2_reply result = {0};
    unsigned leaves = disassociations;
    radio_off = FALSE;
    stations_command_bound(&cmd, attached.id, &result);
    assert(!result.error && s->phase == SEARCH && disassociations == leaves);
    s->since -= 3000;
    tick(s);
    assert(s->phase == JOIN && joins == 1 && !wakes);

    cmd.command = CMD_DISCONNECT;
    stations_command_bound(&cmd, attached.id, &result);
    assert(!result.error && !s->want && radio_off && disassociations == leaves + 1);
    cmd.command = CMD_SCAN;
    cmd.version = 1;
    memset(&result, 0, sizeof(result));
    stations_command_bound(&cmd, 0, &result);
    assert(!result.error && strstr(result.text, "WPA2-PSK/CCMP  Test") && wakes == 1 && joins == 1);
    assert(!s->want && s->phase == IDLE);

    /* A restarted service cannot know that its predecessor powered the radio down. */
    attached.id = 0;
    discover();
    attached.id = 6;
    radio_off = TRUE;
    cmd.command = CMD_NETWORKS;
    cmd.version = 2;
    memset(&result, 0, sizeof(result));
    stations_command_bound(&cmd, attached.id, &result);
    assert(!result.error && result.networks.count == 1 && wakes == 2 && joins == 1);
    assert(result.networks.items[0].security == W2_PERSONAL && !memcmp(result.networks.items[0].ssid, "Test", 4));

    ap_visible = FALSE;
    cmd.command = CMD_CONNECT;
    memset(&result, 0, sizeof(result));
    stations_command_bound(&cmd, attached.id, &result);
    s->since -= 3000;
    tick(s);
    assert(s->phase == RETRY && s->error == ERROR_NOT_FOUND && !radio_off && disassociations == leaves + 1);
    cmd.version = 1;
    cmd.command = CMD_STATUS;
    memset(&result, 0, sizeof(result));
    stations_command_bound(&cmd, 0, &result);
    assert(strstr(result.text, "Last failure during: scanning") &&
           strstr(result.text, "BSSIDs in last connection scan: 0"));
    ap_visible = TRUE;
    s->since -= 5000;
    tick(s);
    s->since -= 3000;
    tick(s);
    assert(s->phase == JOIN && !s->error && joins == 2);
    assert(!profiles(s, PROFILE_SAVE, &s->profile.ssid));
    s->saved = TRUE;
    s->phase = ONLINE;
    s->scan_radio = SCAN_READY;
    s->radio = media_connected = TRUE;
    scan_wakes_radio = TRUE;
    fail_disassociate = TRUE;
    cmd.command = CMD_FORGET;
    memset(&result, 0, sizeof(result));
    stations_command_bound(&cmd, 0, &result);
    assert(!result.error && !s->want && !s->saved && !s->known.count && radio_off && !s->radio);
    cmd.command = CMD_CONNECT;
    stations_command_bound(&cmd, 0, &result);
    assert(!result.error && s->phase == SEARCH && !radio_off && wakes == 2);
    s->since -= 3000;
    tick(s);
    assert(s->phase == JOIN && !s->error && joins == 3);
    fail_disassociate = FALSE;
    HKEY registry;
    if (!RegOpenKeyExW(HKEY_CURRENT_USER, test_profile_key, 0, KEY_QUERY_VALUE, &registry)) {
        RegCloseKey(registry);
        assert(!RegDeleteKeyW(HKEY_CURRENT_USER, test_profile_key));
    }
    puts("Scan replay passed: idle connect, disconnect, CLI scan, tray scan after restart and missing AP retry.");
}
static void manual_timeout_test(void)
{
    attached.id = 0;
    discover();
    attached.id = 7;
    discover();
    struct station *s = stations;
    struct w2_command_msg cmd = {
        .command = CMD_CONNECT, .version = 1, .ssid = "Test", .ssid_len = 4, .password = "original", .password_len = 8};
    struct w2_reply result = {0};
    stations_command_bound(&cmd, 0, &result);
    assert(!result.error && !profiles(s, PROFILE_SAVE, &s->profile.ssid));

    memcpy(cmd.password, "mistyped", 8);
    stations_command_bound(&cmd, 0, &result);
    assert(!result.error && s->phase == SEARCH && !s->saved);
    s->since -= 3000;
    tick(s);
    assert(s->phase == JOIN);
    media_connected = TRUE;
    tick(s);
    assert(s->phase == HANDSHAKE);
    BYTE counter[8] = {0}, nonce[32] = {1};
    counter[7] = 1;
    memcpy(incoming, s->local, 6);
    memcpy(incoming + 6, s->ap, 6);
    incoming[12] = 0x88;
    incoming[13] = 0x8e;
    unsigned flags = KEYINFO_VER_HMAC_SHA1_AES | KEYINFO_KEY_TYPE | KEYINFO_KEY_ACK;
    unsigned m1 = 14 + ApBuildKeyFrame(incoming + 14, flags, counter, nonce, NULL, NULL, NULL, 0);
    unsigned before_tx = transmits, before_keys = installs;
    incoming_len = m1;
    tick(s); /* The AP receives M2 and never sends M3. */
    assert(transmits == before_tx + 1 && s->phase == HANDSHAKE);
    s->since -= 15001;
    tick(s);
    assert(!s->want && s->phase == IDLE && s->failed_phase == HANDSHAKE && s->error == ERROR_TIMEOUT);
    assert(!s->profile.password_len && !memcmp(s->profile.pmk, (BYTE[32]){0}, 32) && installs == before_keys);
    unsigned attempts = joins, searches = scans;
    s->since -= 60000;
    tick(s);
    cmd.command = CMD_STATUS;
    memset(&result, 0, sizeof(result));
    stations_command_bound(&cmd, 0, &result);
    assert(strstr(result.text, "Last error: 1460") && strstr(result.text, "Check the passphrase"));
    assert(s->phase == IDLE && joins == attempts && scans == searches);
    assert(s->known.count == 1 && !memcmp(s->known.items[0].password, "original", 8));

    cmd.command = CMD_RESUME; /* An explicit use of a saved profile also stops on association timeout. */
    stations_command_bound(&cmd, 0, &result);
    s->since -= 3000;
    tick(s);
    assert(s->phase == JOIN && s->saved);
    s->since -= 16001;
    tick(s);
    assert(s->phase == IDLE && !s->want && s->failed_phase == JOIN && s->error == ERROR_TIMEOUT);

    cmd.command = CMD_CONNECT;
    memcpy(cmd.password, "original", 8);
    stations_command_bound(&cmd, 0, &result);
    s->since -= 3000;
    tick(s);
    media_connected = TRUE;
    tick(s);
    assert(s->phase == HANDSHAKE && !s->error);
    incoming_len = m1;
    tick(s);
    BYTE ptk[48], wrapped[32], kde[24] = {221, 22, 0, 15, 172, 1, 1, 0};
    RsnaDerivePtk(s->known.items[0].pmk, s->ap, s->local, nonce, reply + 14 + EAPOL_HDR_LEN + KEYDESC_OFF_NONCE, ptk,
                  sizeof(ptk));
    RsnaAesWrap(ptk + 16, 128, kde, 3, wrapped);
    counter[7]++;
    flags |= KEYINFO_KEY_MIC | KEYINFO_INSTALL | KEYINFO_SECURE | KEYINFO_ENCRYPTED_DATA;
    incoming_len = 14 + ApBuildKeyFrame(incoming + 14, flags, counter, nonce, ptk, NULL, wrapped, sizeof(wrapped));
    tick(s);
    assert(s->phase == ONLINE && s->automatic && s->saved && installs == before_keys + 2);
    /* Once authenticated, a transient loss can still start an automatic reconnect. */
    media_connected = FALSE;
    removed_slots = 0;
    tick(s);
    assert(s->phase == RETRY && s->want);
    assert(!RegDeleteKeyW(HKEY_CURRENT_USER, test_profile_key));
    puts("Manual connection replay passed: WPA2 silence, association timeout, password correction and reconnect.");
}
int main(void)
{
    struct station s = {.saved = TRUE, .want = TRUE, .phase = HANDSHAKE};
    BYTE nonce[32] = {9}, counter[8] = {0}, ptk[48], pmk[32], wrapped[32];
    BYTE kde[24] = {221, 22, 0, 15, 172, 1, 1, 0};
    assert(find_rsn(rsn, sizeof(rsn)) == rsn);
    rsn[20] = 0x40;
    assert(!find_rsn(rsn, sizeof(rsn)));
    rsn[20] = 0;
    assert(RsnaInit(&s.rsna, (BYTE *)"TestNet", 7, "passphrase123", 13) == RSNA_OK);
    memcpy(s.ap, ap_mac, sizeof(ap_mac));
    memcpy(s.profile.ssid.Ssid, "TestNet", 7);
    s.profile.ssid.SsidLength = 7;
    assert(RsnaGetPmk(&s.rsna, pmk) == RSNA_OK);
    memcpy(s.profile.pmk, pmk, sizeof(pmk));
    provider = 1;
    assert(start_auth(&s) == 0);
    memcpy(incoming, s.local, 6);
    memcpy(incoming + 6, s.ap, 6);
    incoming[12] = 0x88;
    incoming[13] = 0x8e;
    counter[7] = 1;
    unsigned flags = KEYINFO_VER_HMAC_SHA1_AES | KEYINFO_KEY_TYPE | KEYINFO_KEY_ACK;
    unsigned m1_size = 14 + ApBuildKeyFrame(incoming + 14, flags, counter, nonce, NULL, NULL, NULL, 0);
    rng_available = FALSE;
    incoming_len = m1_size;
    assert(frames(&s) == (DWORD)NTE_FAIL && transmits == 0 && installs == 0);
    reset_auth(&s);
    assert(s.rsna_error == RSNA_ERR_RANDOM && !strcmp(s.rejected_message, "M1"));
    rng_available = TRUE;
    assert(start_auth(&s) == 0);
    incoming_len = m1_size;
    assert(frames(&s) == 0 && transmits == 1 && installs == 0);
    RsnaDerivePtk(pmk, s.ap, s.local, nonce, reply + 14 + EAPOL_HDR_LEN + KEYDESC_OFF_NONCE, ptk, sizeof(ptk));
    for (unsigned i = 0; i < 16; ++i)
        kde[8 + i] = i + 1;
    RsnaAesWrap(ptk + 16, 128, kde, 3, wrapped);
    flags |= KEYINFO_KEY_MIC | KEYINFO_INSTALL | KEYINFO_SECURE | KEYINFO_ENCRYPTED_DATA;
    counter[7] = 2;
    unsigned size = 14 + ApBuildKeyFrame(incoming + 14, flags, counter, nonce, ptk, NULL, wrapped, sizeof(wrapped));
    incoming_len = size;
    incoming[14 + EAPOL_HDR_LEN + KEYDESC_OFF_MIC] ^= 1;
    assert(frames(&s) == 0 && !s.installed && installs == 0 && transmits == 1);
    assert(s.rsna_error == RSNA_ERR_MIC && !strcmp(s.rejected_message, "M3"));
    incoming_len = size;
    incoming[14 + EAPOL_HDR_LEN + KEYDESC_OFF_MIC] ^= 1;
    assert(frames(&s) == 0 && s.phase == ONLINE && installs == 2 && last_install_after == 2);
    assert(!s.rejected_message);
    assert(!memcmp(pairwise, ptk + 32, 16) && !memcmp(group_key, kde + 8, 16));
    incoming_len = size;
    assert(frames(&s) == 0 && transmits == 3 && installs == 2);
    kde[6] = 2;
    kde[8] = 42;
    RsnaAesWrap(ptk + 16, 128, kde, 3, wrapped);
    counter[7] = 3;
    flags &= ~(KEYINFO_KEY_TYPE | KEYINFO_INSTALL);
    incoming_len = 14 + ApBuildKeyFrame(incoming + 14, flags, counter, nonce, ptk, NULL, wrapped, sizeof(wrapped));
    assert(frames(&s) == 0 && installs == 3 && last_install_after == 4 && group_key[0] == 42);
    media_connected = TRUE;
    /* A fresh pairwise handshake gets its own deadline after a long-lived connection. */
    s.since -= 60000;
    counter[7]++;
    flags = KEYINFO_VER_HMAC_SHA1_AES | KEYINFO_KEY_TYPE | KEYINFO_KEY_ACK;
    incoming_len = 14 + ApBuildKeyFrame(incoming + 14, flags, counter, nonce, NULL, NULL, NULL, 0);
    tick(&s);
    assert(s.phase == HANDSHAKE && !s.error && GetTickCount() - s.since < 15000);
    assert(leave(&s) == 0 && !s.installed && !s.pairwise_active && !s.group_mask);
    assert(removed_slots == (16u | 2u | 4u) && disassociations == 1);
    struct w2_command_msg cmd = {.command = CMD_LIST, .version = 1};
    struct w2_reply result = {0};
    device = (HANDLE)(ULONG_PTR)1;
    stations_command_bound(&cmd, 0, &result);
    assert(!result.error && strstr(result.text, "bind callbacks since driver load: 0"));
    history.total = 1;
    history.records[0] = (struct w2_bind_record){1, W2_INFRA, 0xc00000bb, L"test-adapter"};
    memset(&result, 0, sizeof(result));
    stations_command_bound(&cmd, 0, &result);
    assert(!result.error && strstr(result.text, "test-adapter: infrastructure mode, NDIS 0xc00000bb"));
    cmd.command = CMD_SCAN;
    memset(&result, 0, sizeof(result));
    stations_command_bound(&cmd, 0, &result);
    assert(result.error == ERROR_DEVICE_NOT_CONNECTED && strstr(result.text, "binding details"));
    cmd.command = CMD_LIST;
    enum_error = ERROR_ACCESS_DENIED;
    memset(&result, 0, sizeof(result));
    stations_command_bound(&cmd, 0, &result);
    assert(result.error == enum_error && strstr(result.text, "Cannot enumerate Wzc2kIo interfaces"));
    reconnect_test();
    scan_after_disconnect_test();
    manual_timeout_test();
    puts("Service replay passed: CryptoAPI success/failure, WPA2 replies, key OIDs, group rekey and diagnostics.");
    return 0;
}
