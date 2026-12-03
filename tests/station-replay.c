/* SPDX-License-Identifier: GPL-3.0-or-later
 * Exercise the actual service frame pump against the upstream test authenticator.
 */
#include "../src/station.h"
#include <assert.h>
static BOOL WINAPI transport(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
#define DeviceIoControl transport
#include "../src/station.c"
#undef DeviceIoControl
#define main upstream_suite
#include "../vendor/rsna/test_rsna.c"
#undef main

static BYTE incoming[W2_MAX_FRAME], reply[W2_MAX_FRAME], pairwise[16], group_key[16];
static unsigned incoming_len, transmits, installs, last_install_after;
static ULONG removed_slots;
static BOOL WINAPI transport(HANDLE device_handle, DWORD code, LPVOID input, DWORD length, LPVOID output,
                             DWORD capacity, LPDWORD used, LPOVERLAPPED overlapped)
{
    const struct w2_request *r = input;
    (void)device_handle;
    (void)overlapped;
    assert(code == W2_IOCTL);
    *used = 0;
    if (r->operation == W2_RX) {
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
        assert(removed_slots == (16u | 2u | 4u));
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
int main(void)
{
    struct station s = {
        .saved = TRUE, .want = TRUE, .phase = HANDSHAKE, .ap = {2, 0, 0, 0, 0, 1}, .local = {2, 0, 0, 0, 0, 2}};
    BYTE rsn[] = {48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0};
    BYTE nonce[32] = {9}, counter[8] = {0}, ptk[48], pmk[32], wrapped[32];
    BYTE kde[24] = {221, 22, 0, 15, 172, 1, 1, 0};
    BYTE random_value = 0x5a;
    assert(find_rsn(rsn, sizeof(rsn)) == rsn);
    rsn[20] = 0x40;
    assert(!find_rsn(rsn, sizeof(rsn)));
    rsn[20] = 0;
    assert(RsnaInit(&s.rsna, (BYTE *)"TestNet", 7, "passphrase123", 13) == RSNA_OK);
    RsnaSetApAddr(&s.rsna, s.ap);
    RsnaSetStaAddr(&s.rsna, s.local);
    RsnaSetRsnIe(&s.rsna, rsn, sizeof(rsn));
    RsnaSetRandom(&s.rsna, FixedRandom, &random_value);
    RsnaGetPmk(&s.rsna, pmk);
    memcpy(incoming, s.local, 6);
    memcpy(incoming + 6, s.ap, 6);
    incoming[12] = 0x88;
    incoming[13] = 0x8e;
    counter[7] = 1;
    unsigned flags = KEYINFO_VER_HMAC_SHA1_AES | KEYINFO_KEY_TYPE | KEYINFO_KEY_ACK;
    incoming_len = 14 + ApBuildKeyFrame(incoming + 14, flags, counter, nonce, NULL, NULL, NULL, 0);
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
    incoming_len = size;
    incoming[14 + EAPOL_HDR_LEN + KEYDESC_OFF_MIC] ^= 1;
    assert(frames(&s) == 0 && s.phase == ONLINE && installs == 2 && last_install_after == 2);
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
    assert(leave(&s) == 0 && !s.installed && !s.pairwise_active && !s.group_mask);
    puts("Service replay passed: WPA2 replies, pairwise/group OIDs, duplicate message and group rekey.");
    return 0;
}
