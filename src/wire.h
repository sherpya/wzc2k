/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#pragma once
#define W2_DEVICE L"\\\\.\\Wzc2kIo"
#define W2_PIPE L"\\\\.\\pipe\\wzc2k-v1"
#define W2_IOCTL CTL_CODE(FILE_DEVICE_NETWORK, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define W2_MAX_FRAME 1514
#define W2_MAX_OID 65536
enum w2_operation { W2_ENUM, W2_QUERY, W2_SET, W2_RX, W2_TX, W2_MEDIA, W2_BIND_HISTORY };
enum w2_bind_step {
    W2_NAME,
    W2_ALLOC,
    W2_OPEN,
    W2_INFRA,
    W2_PACKETS,
    W2_BUFFERS,
    W2_LOOKAHEAD,
    W2_MULTICAST,
    W2_FILTER,
    W2_READY,
    W2_UNBOUND
};
struct w2_bind_record {
    ULONG attempt, step, status;
    WCHAR name[64];
};
struct w2_bind_history {
    ULONG total;
    struct w2_bind_record records[8];
};
struct w2_request {
    ULONG operation, id, oid;
};
struct w2_adapter {
    ULONG id;
    WCHAR guid[39];
};
struct w2_media {
    ULONG connected, generation;
};
enum w2_command { CMD_LIST, CMD_SCAN, CMD_CONNECT, CMD_STATUS, CMD_DISCONNECT, CMD_FORGET };
struct w2_command_msg {
    ULONG version, command;
    WCHAR guid[39];
    UCHAR ssid_len, ssid[32], password_len, password[64];
};
struct w2_reply {
    ULONG error;
    char text[8192];
};
