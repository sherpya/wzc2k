/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#pragma once

static BOOLEAN eapol(const UCHAR *buf, UINT n)
{
    return n >= 14 && n <= W2_MAX_FRAME && buf[12] == 0x88 && buf[13] == 0x8e;
}

static UINT copy_eapol_packet(PNDIS_PACKET packet, UCHAR copy[W2_MAX_FRAME])
{
    PNDIS_BUFFER buffer;
    UINT total, offset = 0;
    NdisQueryPacket(packet, NULL, NULL, &buffer, &total);
    if (total < 14 || total > W2_MAX_FRAME)
        return 0;
    while (buffer) {
        void *ptr;
        UINT n;
        NdisQueryBufferSafe(buffer, &ptr, &n, NormalPagePriority);
        if (n > total - offset || (n && !ptr))
            return 0;
        if (!offset && n >= 14 && !eapol(ptr, n))
            return 0;
        if (n)
            RtlCopyMemory(copy + offset, ptr, n);
        offset += n;
        NdisGetNextBuffer(buffer, &buffer);
    }
    return offset == total && eapol(copy, total) ? total : 0;
}

static UINT copy_eapol_indication(NDIS_HANDLE binding, NDIS_HANDLE mac, const UCHAR *header, UINT header_size,
                                  const UCHAR *lookahead, UINT lookahead_size, UINT payload_size,
                                  UCHAR copy[W2_MAX_FRAME])
{
    if (header_size != 14 || !eapol(header, header_size) || payload_size > W2_MAX_FRAME - 14)
        return 0;
    if (lookahead_size >= payload_size) {
        RtlCopyMemory(copy, header, 14);
        if (payload_size)
            RtlCopyMemory(copy + 14, lookahead, payload_size);
        return 14 + payload_size;
    }
    /* brcmfmac indicates a full NDIS_PACKET with NDIS_STATUS_RESOURCES. The
     * legacy receive callback can borrow it for the duration of this call. */
    PNDIS_PACKET original = NdisGetReceivedPacket(binding, mac);
    if (!original)
        return 0;
    UINT n = copy_eapol_packet(original, copy);
    return n == 14 + payload_size ? n : 0;
}
