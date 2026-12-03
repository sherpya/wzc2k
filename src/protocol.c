/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#include <ntifs.h>
#include <ndis.h>
#include "wire.h"
#include "receive.h"

#define TAG 0x32435a57
#define RING 12
struct frame {
    ULONG len;
    UCHAR bytes[W2_MAX_FRAME];
};
struct binding {
    LIST_ENTRY list;
    struct w2_adapter info;
    ULONG attempt;
    NDIS_HANDLE handle, packets, buffers;
    KEVENT done;
    NDIS_STATUS result;
    KSPIN_LOCK lock;
    struct w2_media media;
    ULONG head, count;
    struct frame ring[RING];
};
/* Dispatch and unbind serialize at PASSIVE_LEVEL. Each published binding has at
 * most one outstanding request or send. NDIS completion and receive callbacks
 * never take this mutex, so halt can drain the pending operation. */
static LIST_ENTRY bindings;
static KMUTEX mutex;
static LONG serial;
static NDIS_HANDLE protocol;
static KSPIN_LOCK history_lock;
static struct w2_bind_history history;
static PDEVICE_OBJECT device;
static UNICODE_STRING link = RTL_CONSTANT_STRING(L"\\DosDevices\\Wzc2kIo");

static void lock(void)
{
    KeWaitForSingleObject(&mutex, Executive, KernelMode, FALSE, NULL);
}
static void unlock(void)
{
    KeReleaseMutex(&mutex, FALSE);
}
static void NTAPI complete(NDIS_HANDLE context, NDIS_STATUS status)
{
    struct binding *b = context;
    b->result = status;
    KeSetEvent(&b->done, IO_NO_INCREMENT, FALSE);
}
static NDIS_STATUS wait_for(struct binding *b, NDIS_STATUS s)
{
    if (s != NDIS_STATUS_PENDING)
        return s;
    KeWaitForSingleObject(&b->done, Executive, KernelMode, FALSE, NULL);
    return b->result;
}
static void NTAPI opened(NDIS_HANDLE c, NDIS_STATUS s, NDIS_STATUS detail)
{
    (void)detail;
    complete(c, s);
}
static void NTAPI requested(NDIS_HANDLE c, PNDIS_REQUEST r, NDIS_STATUS s)
{
    (void)r;
    complete(c, s);
}
static void NTAPI sent(NDIS_HANDLE c, PNDIS_PACKET p, NDIS_STATUS s)
{
    (void)p;
    complete(c, s);
}
static void NTAPI noop(NDIS_HANDLE c)
{
    (void)c;
}
static void NTAPI transfer_done(NDIS_HANDLE c, PNDIS_PACKET p, NDIS_STATUS s, UINT n)
{
    (void)c;
    (void)p;
    (void)s;
    (void)n;
}

static NDIS_STATUS request(struct binding *b, BOOLEAN set, ULONG oid, void *data, ULONG length, ULONG *used)
{
    NDIS_REQUEST r = {0};
    NDIS_STATUS status;
    r.RequestType = set ? NdisRequestSetInformation : NdisRequestQueryInformation;
    r.DATA.QUERY_INFORMATION.Oid = oid;
    r.DATA.QUERY_INFORMATION.InformationBuffer = data;
    r.DATA.QUERY_INFORMATION.InformationBufferLength = length;
    KeClearEvent(&b->done);
    NdisRequest(&status, b->handle, &r);
    status = wait_for(b, status);
    *used = set ? 0 : r.DATA.QUERY_INFORMATION.BytesWritten;
    return status;
}
static void NTAPI status_change(NDIS_HANDLE c, NDIS_STATUS s, PVOID buffer, UINT n)
{
    struct binding *b = c;
    KIRQL irql;
    (void)buffer;
    (void)n;
    if (s != NDIS_STATUS_MEDIA_CONNECT && s != NDIS_STATUS_MEDIA_DISCONNECT)
        return;
    KeAcquireSpinLock(&b->lock, &irql);
    b->media.connected = (s == NDIS_STATUS_MEDIA_CONNECT);
    ++b->media.generation;
    if (!b->media.connected)
        b->count = 0;
    KeReleaseSpinLock(&b->lock, irql);
}
static void enqueue(struct binding *b, const UCHAR *bytes, UINT len)
{
    KIRQL irql;
    KeAcquireSpinLock(&b->lock, &irql);
    if (b->count < RING) {
        struct frame *f = &b->ring[(b->head + b->count++) % RING];
        f->len = len;
        RtlCopyMemory(f->bytes, bytes, len);
    }
    KeReleaseSpinLock(&b->lock, irql);
}
static NDIS_STATUS NTAPI receive(NDIS_HANDLE c, NDIS_HANDLE mac, PVOID hdr, UINT hn, PVOID look, UINT ln, UINT size)
{
    struct binding *b = c;
    UCHAR copy[W2_MAX_FRAME];
    UINT len = copy_eapol_indication(b->handle, mac, hdr, hn, look, ln, size, copy);
    if (!len)
        return NDIS_STATUS_NOT_ACCEPTED;
    enqueue(b, copy, len);
    return NDIS_STATUS_SUCCESS;
}
static INT NTAPI receive_packet(NDIS_HANDLE c, PNDIS_PACKET packet)
{
    UCHAR copy[W2_MAX_FRAME];
    UINT len = copy_eapol_packet(packet, copy);
    if (len)
        enqueue(c, copy, len);
    /* The miniport can reuse its buffers as soon as the callback returns. */
    return 0;
}
static void close_binding(struct binding *b)
{
    NDIS_STATUS s;
    KeClearEvent(&b->done);
    NdisCloseAdapter(&s, b->handle);
    wait_for(b, s);
}
static ULONG begin_bind(PNDIS_STRING name)
{
    struct w2_bind_record next = {.step = W2_NAME, .status = NDIS_STATUS_NOT_ACCEPTED};
    ULONG chars = min(name->Length / sizeof(WCHAR), RTL_NUMBER_OF(next.name) - 1);
    RtlCopyMemory(next.name, name->Buffer, chars * sizeof(WCHAR));
    KIRQL irql;
    KeAcquireSpinLock(&history_lock, &irql);
    next.attempt = ++history.total;
    history.records[(next.attempt - 1) % RTL_NUMBER_OF(history.records)] = next;
    KeReleaseSpinLock(&history_lock, irql);
    return next.attempt;
}
static void record_step(ULONG attempt, enum w2_bind_step step, NDIS_STATUS status)
{
    KIRQL irql;
    KeAcquireSpinLock(&history_lock, &irql);
    struct w2_bind_record *record = &history.records[(attempt - 1) % RTL_NUMBER_OF(history.records)];
    if (record->attempt == attempt) {
        record->step = step;
        record->status = status;
    }
    KeReleaseSpinLock(&history_lock, irql);
}
static void NTAPI bind_adapter(PNDIS_STATUS out, NDIS_HANDLE ctx, PNDIS_STRING name, PVOID one, PVOID two)
{
    static const UNICODE_STRING prefix = RTL_CONSTANT_STRING(L"\\Device\\");
    struct binding *b;
    NDIS_STATUS s, detail;
    NDIS_MEDIUM medium = NdisMedium802_3;
    UINT index;
    ULONG value = 0, used;
    UCHAR group[] = {1, 0x80, 0xc2, 0, 0, 3};
    (void)ctx;
    (void)one;
    (void)two;
    ULONG attempt = begin_bind(name);
    ULONG chars = name->Length / sizeof(WCHAR);
    if (chars && !name->Buffer[chars - 1])
        --chars;
    *out = NDIS_STATUS_NOT_ACCEPTED;
    if (chars != 8 + 38 || !RtlPrefixUnicodeString(&prefix, name, TRUE) || name->Buffer[8] != '{' ||
        name->Buffer[45] != '}')
        return;
    b = ExAllocatePoolWithTag(NonPagedPool, sizeof(*b), TAG);
    if (!b) {
        *out = NDIS_STATUS_RESOURCES;
        record_step(attempt, W2_ALLOC, *out);
        return;
    }
    RtlZeroMemory(b, sizeof(*b));
    b->attempt = attempt;
    RtlCopyMemory(b->info.guid, name->Buffer + 8, 38 * sizeof(WCHAR));
    KeInitializeSpinLock(&b->lock);
    KeInitializeEvent(&b->done, NotificationEvent, FALSE);
    enum w2_bind_step step = W2_OPEN;
    record_step(attempt, step, NDIS_STATUS_PENDING);
    NdisOpenAdapter(&s, &detail, &b->handle, &index, &medium, 1, protocol, b, name, 0, NULL);
    if ((s = wait_for(b, s)) != NDIS_STATUS_SUCCESS)
        goto done;
    step = W2_INFRA;
    record_step(attempt, step, NDIS_STATUS_PENDING);
    if ((s = request(b, FALSE, OID_802_11_INFRASTRUCTURE_MODE, &value, sizeof(value), &used)) != NDIS_STATUS_SUCCESS)
        goto close;
    step = W2_PACKETS;
    NdisAllocatePacketPool(&s, &b->packets, 1, 0);
    if (s != NDIS_STATUS_SUCCESS)
        goto close;
    step = W2_BUFFERS;
    NdisAllocateBufferPool(&s, &b->buffers, 1);
    if (s != NDIS_STATUS_SUCCESS)
        goto close;
    /* The receive handlers work with the binding's default lookahead. */
    value = NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_BROADCAST | NDIS_PACKET_TYPE_MULTICAST;
    step = W2_MULTICAST;
    record_step(attempt, step, NDIS_STATUS_PENDING);
    if ((s = request(b, TRUE, OID_802_3_MULTICAST_LIST, group, sizeof(group), &used)) != NDIS_STATUS_SUCCESS)
        goto close;
    step = W2_FILTER;
    record_step(attempt, step, NDIS_STATUS_PENDING);
    if ((s = request(b, TRUE, OID_GEN_CURRENT_PACKET_FILTER, &value, sizeof(value), &used)) != NDIS_STATUS_SUCCESS)
        goto close;
    if (request(b, FALSE, OID_GEN_MEDIA_CONNECT_STATUS, &value, sizeof(value), &used) == NDIS_STATUS_SUCCESS && !value)
        status_change(b, NDIS_STATUS_MEDIA_CONNECT, NULL, 0);
    b->info.id = InterlockedIncrement(&serial);
    lock();
    InsertTailList(&bindings, &b->list);
    record_step(attempt, W2_READY, NDIS_STATUS_SUCCESS);
    unlock();
    *out = NDIS_STATUS_SUCCESS;
    return;
close:
    close_binding(b);
done:
    record_step(attempt, step, s);
    if (b->buffers)
        NdisFreeBufferPool(b->buffers);
    if (b->packets)
        NdisFreePacketPool(b->packets);
    ExFreePool(b);
    *out = s;
}
static void NTAPI unbind_adapter(PNDIS_STATUS out, NDIS_HANDLE context, NDIS_HANDLE unbind)
{
    struct binding *b = context;
    (void)unbind;
    lock();
    RemoveEntryList(&b->list);
    record_step(b->attempt, W2_UNBOUND, NDIS_STATUS_SUCCESS);
    unlock();
    close_binding(b);
    NdisFreeBufferPool(b->buffers);
    NdisFreePacketPool(b->packets);
    ExFreePool(b);
    *out = NDIS_STATUS_SUCCESS;
}
static NDIS_STATUS NTAPI pnp(NDIS_HANDLE c, PNET_PNP_EVENT e)
{
    (void)c;
    (void)e;
    return NDIS_STATUS_SUCCESS;
}
static NDIS_STATUS send_frame(struct binding *b, void *data, ULONG n)
{
    NDIS_STATUS s;
    PNDIS_PACKET pkt;
    PNDIS_BUFFER buf;
    if (!eapol(data, n))
        return NDIS_STATUS_INVALID_DATA;
    NdisAllocatePacket(&s, &pkt, b->packets);
    if (s != NDIS_STATUS_SUCCESS)
        return s;
    NdisAllocateBuffer(&s, &buf, b->buffers, data, n);
    if (s == NDIS_STATUS_SUCCESS) {
        NdisChainBufferAtFront(pkt, buf);
        KeClearEvent(&b->done);
        NdisSend(&s, b->handle, pkt);
        s = wait_for(b, s);
        NdisUnchainBufferAtFront(pkt, &buf);
        NdisFreeBuffer(buf);
    }
    NdisFreePacket(pkt);
    return s;
}
static BOOLEAN permitted(ULONG oid, BOOLEAN set)
{
    if (set)
        switch (oid) {
        case OID_802_11_INFRASTRUCTURE_MODE:
        case OID_802_11_AUTHENTICATION_MODE:
        case OID_802_11_ENCRYPTION_STATUS:
        case OID_802_11_BSSID:
        case OID_802_11_SSID:
        case OID_802_11_DISASSOCIATE:
        case OID_802_11_BSSID_LIST_SCAN:
        case OID_802_11_ADD_KEY:
        case OID_802_11_REMOVE_KEY:
            return TRUE;
        default:
            return FALSE;
        }
    switch (oid) {
    case OID_802_11_BSSID_LIST:
    case OID_802_11_ASSOCIATION_INFORMATION:
    case OID_802_11_SSID:
    case OID_802_3_CURRENT_ADDRESS:
    case OID_802_11_BSSID:
    case OID_802_11_CAPABILITY:
        return TRUE;
    default:
        return FALSE;
    }
}
static NTSTATUS control(void *data, ULONG in, ULONG capacity, ULONG *used)
{
    struct w2_request r;
    PLIST_ENTRY node;
    ULONG index = 0;
    if (in < sizeof(r) || in > W2_MAX_OID + sizeof(r) || capacity > W2_MAX_OID)
        return STATUS_INVALID_PARAMETER;
    RtlCopyMemory(&r, data, sizeof(r));
    if (r.operation == W2_BIND_HISTORY) {
        KIRQL irql;
        if (capacity < sizeof(history))
            return STATUS_BUFFER_TOO_SMALL;
        KeAcquireSpinLock(&history_lock, &irql);
        RtlCopyMemory(data, &history, sizeof(history));
        KeReleaseSpinLock(&history_lock, irql);
        *used = sizeof(history);
        return STATUS_SUCCESS;
    }
    for (node = bindings.Flink; node != &bindings; node = node->Flink, ++index) {
        struct binding *b = CONTAINING_RECORD(node, struct binding, list);
        KIRQL irql;
        if (r.operation == W2_ENUM) {
            if (index != r.id)
                continue;
            if (capacity < sizeof(b->info))
                return STATUS_BUFFER_TOO_SMALL;
            RtlCopyMemory(data, &b->info, sizeof(b->info));
            *used = sizeof(b->info);
            return STATUS_SUCCESS;
        }
        if (b->info.id != r.id)
            continue;
        if (r.operation == W2_MEDIA || r.operation == W2_RX) {
            NTSTATUS s = STATUS_SUCCESS;
            KeAcquireSpinLock(&b->lock, &irql);
            if (r.operation == W2_MEDIA) {
                if (capacity < sizeof(b->media))
                    s = STATUS_BUFFER_TOO_SMALL;
                else {
                    RtlCopyMemory(data, &b->media, sizeof(b->media));
                    *used = sizeof(b->media);
                }
            } else if (b->count) {
                struct frame *f = b->ring + b->head;
                if (capacity < f->len)
                    s = STATUS_BUFFER_TOO_SMALL;
                else {
                    RtlCopyMemory(data, f->bytes, f->len);
                    *used = f->len;
                    b->head = (b->head + 1) % RING;
                    --b->count;
                }
            }
            KeReleaseSpinLock(&b->lock, irql);
            return s;
        }
        UCHAR *payload = (UCHAR *)data + sizeof(r);
        if (r.operation == W2_TX)
            return send_frame(b, payload, in - sizeof(r)) == NDIS_STATUS_SUCCESS ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        BOOLEAN set = r.operation == W2_SET;
        if ((!set && r.operation != W2_QUERY) || !permitted(r.oid, set))
            return STATUS_INVALID_DEVICE_REQUEST;
        NDIS_STATUS ns = request(b, set, r.oid, set ? (void *)payload : data, set ? in - sizeof(r) : capacity, used);
        if (ns == NDIS_STATUS_SUCCESS && *used <= capacity)
            return STATUS_SUCCESS;
        *used = 0;
        return ns == NDIS_STATUS_BUFFER_TOO_SHORT ? STATUS_BUFFER_TOO_SMALL : STATUS_UNSUCCESSFUL;
    }
    return r.operation == W2_ENUM ? STATUS_NO_MORE_ENTRIES : STATUS_DEVICE_NOT_CONNECTED;
}
static NTSTATUS NTAPI dispatch(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS s = STATUS_SUCCESS;
    ULONG used = 0;
    (void)dev;
    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        if (sp->Parameters.DeviceIoControl.IoControlCode != W2_IOCTL || KeGetCurrentIrql() != PASSIVE_LEVEL)
            s = STATUS_INVALID_DEVICE_REQUEST;
        else {
            lock();
            s = control(irp->AssociatedIrp.SystemBuffer, sp->Parameters.DeviceIoControl.InputBufferLength,
                        sp->Parameters.DeviceIoControl.OutputBufferLength, &used);
            unlock();
        }
    }
    irp->IoStatus.Status = s;
    irp->IoStatus.Information = used;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return s;
}
static void NTAPI unload(PDRIVER_OBJECT driver)
{
    NDIS_STATUS s;
    (void)driver;
    IoDeleteSymbolicLink(&link);
    NdisDeregisterProtocol(&s, protocol);
    IoDeleteDevice(device);
}
static NTSTATUS secure_device(void)
{
    SECURITY_DESCRIPTOR sd;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    SID system;
    ULONG area[16];
    PACL acl = (PACL)area;
    HANDLE h;
    NTSTATUS s;
    RtlInitializeSid(&system, &nt, 1);
    *RtlSubAuthoritySid(&system, 0) = SECURITY_LOCAL_SYSTEM_RID;
    RtlCreateSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    RtlCreateAcl(acl, sizeof(area), ACL_REVISION);
    s = RtlAddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, &system);
    if (!NT_SUCCESS(s))
        return s;
    RtlSetDaclSecurityDescriptor(&sd, TRUE, acl, FALSE);
    s = ObOpenObjectByPointer(device, OBJ_KERNEL_HANDLE, NULL, WRITE_DAC, NULL, KernelMode, &h);
    if (NT_SUCCESS(s)) {
        s = ZwSetSecurityObject(h, DACL_SECURITY_INFORMATION, &sd);
        ZwClose(h);
    }
    return s;
}
NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry)
{
    NDIS_PROTOCOL_CHARACTERISTICS c = {0};
    NDIS_STATUS ns;
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\Wzc2kIo");
    NDIS_STRING proto = RTL_CONSTANT_STRING(L"Wzc2kIo");
    (void)registry;
    InitializeListHead(&bindings);
    KeInitializeSpinLock(&history_lock);
    KeInitializeMutex(&mutex, 0);
    NTSTATUS s = IoCreateDevice(driver, 0, &name, FILE_DEVICE_NETWORK, FILE_DEVICE_SECURE_OPEN, FALSE, &device);
    if (!NT_SUCCESS(s))
        return s;
    s = secure_device();
    if (!NT_SUCCESS(s))
        goto fail;
    driver->MajorFunction[IRP_MJ_CREATE] = dispatch;
    driver->MajorFunction[IRP_MJ_CLEANUP] = dispatch;
    driver->MajorFunction[IRP_MJ_CLOSE] = dispatch;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = dispatch;
    driver->DriverUnload = unload;
    c.MajorNdisVersion = 5;
    c.MinorNdisVersion = 0;
    c.Name = proto;
    c.OpenAdapterCompleteHandler = opened;
    c.CloseAdapterCompleteHandler = complete;
    c.SendCompleteHandler = sent;
    c.RequestCompleteHandler = requested;
    c.ReceivePacketHandler = receive_packet;
    c.ReceiveHandler = receive;
    c.ReceiveCompleteHandler = noop;
    c.StatusHandler = status_change;
    c.StatusCompleteHandler = noop;
    c.BindAdapterHandler = bind_adapter;
    c.UnbindAdapterHandler = unbind_adapter;
    c.PnPEventHandler = pnp;
    c.ResetCompleteHandler = complete;
    c.TransferDataCompleteHandler = transfer_done;
    NdisRegisterProtocol(&ns, &protocol, &c, sizeof(c));
    if (ns != NDIS_STATUS_SUCCESS) {
        s = STATUS_UNSUCCESSFUL;
        goto fail;
    }
    s = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(s)) {
        NdisDeregisterProtocol(&ns, protocol);
        goto fail;
    }
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
fail:
    IoDeleteDevice(device);
    return s;
}
