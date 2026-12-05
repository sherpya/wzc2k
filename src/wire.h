/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#pragma once
#define W2_DEVICE L"\\\\.\\Wzc2kIo"
#define W2_PIPE L"\\\\.\\pipe\\wzc2k-v1"
#define W2_VIEW_PIPE L"\\\\.\\pipe\\wzc2k-view-v1"
#define W2_KEY_PIPE L"\\\\.\\pipe\\wzc2k-key-v1"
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
enum w2_command {
    CMD_LIST,
    CMD_SCAN,
    CMD_CONNECT,
    CMD_STATUS,
    CMD_DISCONNECT,
    CMD_FORGET,
    CMD_SNAPSHOT,
    CMD_NETWORKS,
    CMD_RESUME,
    CMD_PROFILES,
    CMD_PREFER,
    CMD_SHOW_KEY
};
struct w2_command_msg {
    ULONG version, command;
    WCHAR guid[39];
    UCHAR ssid_len, ssid[32], password_len, password[64];
};
/* The tray checks the binding serial too: a dialog may outlive its USB device. */
struct w2_gui_request {
    struct w2_command_msg message;
    ULONG binding;
};
enum phase { IDLE, SEARCH, JOIN, HANDSHAKE, ONLINE, RETRY };
#define W2_STATIONS 16
#define W2_NETWORKS 128
#define W2_PROFILES 32
enum w2_security { W2_OPEN_NETWORK, W2_OTHER_SECURITY, W2_PERSONAL };
struct w2_status {
    struct w2_adapter adapter;
    ULONG phase, error, profile_error, failed_phase;
    LONG rssi;
    UCHAR saved, loading, ssid_len, ssid[32], unsupported, radio;
    char address[16], description[132];
    USHORT profile_revision; /* Occupies tail padding in the version 2 status record. */
};
struct w2_snapshot {
    ULONG count;
    struct w2_status stations[W2_STATIONS];
};
struct w2_network {
    LONG rssi;
    UCHAR security, length, ssid[32], saved;
};
struct w2_networks {
    ULONG count;
    struct w2_network items[W2_NETWORKS];
};
struct w2_reply {
    ULONG error;
    union {
        char text[8192];
        struct w2_snapshot snapshot;
        struct w2_networks networks;
    };
};

typedef char w2_status_size_check[sizeof(struct w2_status) == 292 ? 1 : -1];
typedef char w2_network_size_check[sizeof(struct w2_network) == 40 ? 1 : -1];
/* Keep the version 1 command-line reply ABI. */
typedef char w2_reply_size_check[sizeof(struct w2_reply) == 8196 ? 1 : -1];
