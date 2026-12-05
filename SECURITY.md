# Windows 2000 security review

This review covers local applications, the wzc2k service and its protocol driver.
It also follows profile storage and the service's WPA2 group-key installation path.

## Who can do what

| Caller | Access granted by wzc2k |
| --- | --- |
| Local interactive user | Scan and read status, create or replace a credential, connect, disconnect, reorder and forget shared networks on any bound adapter. Any application running with this token has those rights. Management replies contain network names and status. |
| Local administrator | All interactive operations and explicit retrieval of a saved passphrase through a separate privileged pipe. |
| LocalSystem | Open the protocol driver for read/write I/O and use all three service pipes. Another process running as LocalSystem has the same access. |
| Network logon | Each pipe DACL explicitly denies the Network SID. An application on the machine under interactive remote control still uses its local Windows token. |

The kernel driver installs a DACL granting LocalSystem access before it publishes the
DOS device link. The device uses `FILE_DEVICE_SECURE_OPEN`, and its buffered IOCTL
requires a handle with both read and write access. The driver admits an explicit list
of OIDs and restricts frames to EAPOL. The service opens its driver handle without
inheritance. The administrator ACE on the control pipe grants no rights on the driver
object. This review covers the wzc2k endpoint. A vendor miniport or another installed
network protocol can expose its own interface. [Driver](src/protocol.c) ·
[IOCTL definition](src/wire.h) · [Microsoft device namespace access](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/controlling-device-namespace-access)

The service creates all three pipes with a System owner and requests the first pipe instance.
It checks message size, protocol version and endpoint role before dispatch. The
observation pipe accepts only snapshot and scan. The key pipe accepts only explicit credential reads.
Requests for a saved passphrase on either ordinary pipe receive access denied, even from an administrator. The interactive ACE grants individual data and attribute rights and excludes
the right to create pipe instances. The clients check the pipe owner before sending
credentials and limit server impersonation to identification. Authorization applies to
the caller's token even when the caller uses its own client. [Service](src/service.c) ·
[Client](src/client.c) · [Microsoft named-pipe access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)

The service stores an ordered list under each adapter identity. A DPAPI blob in the LocalSystem
user context protects its PMKs and passphrases saved after a successful connection. A single
registry write replaces the list. Setup applies a protected DACL to the machine's wzc2k keys
on install and upgrade. System and local Administrators can access them directly. The installer
starts a tray process only if its token and the desktop shell belong to the same logon session.
The password-entry eye toggles the local edit control. It sends no service request.
[Profile storage](src/station.c) · [Installer](src/setup.c) · [Tray](src/tray.c)

## Open findings

1. **The group-key installation guard counts updates without checking key identity.**
   The RSNA library advances `groupSerial` after extracting a GTK. The service treats a
   changed serial as a reason to program the miniport. An accepted update carrying a GTK
   already in use can therefore reinstall it. The effect on receive replay counters depends
   on the miniport. Track installed key material for the association, suppress redundant
   driver installations and still acknowledge a valid retransmission. The existing replay
   covers a repeated pairwise message and a genuine GTK change. [Service key installation](src/station.c) ·
   [RSNA key processing](vendor/rsna/rsna_supplicant.c)

2. **Two WPA2 receive paths need stricter checks.** The library accepts unwrapped key data
   in its GTK extraction paths. Require encrypted key data when transporting a GTK in the
   supported WPA2/CCMP mode. The equal-counter pairwise retransmission path can also return
   an acknowledgement before validating the incoming MIC. Authenticate that retransmission
   before responding. An acknowledgement alone does not demonstrate key disclosure or a new
   key installation. [RSNA receive state machine](vendor/rsna/rsna_supplicant.c)

The observation pipe shares a single service thread with configuration requests.
The service continues polling wireless state during waits, but a scan or a slow
client can delay another request. The scan cache and pipe I/O deadlines bound common
cases. This affects responsiveness, separate from permission to change configuration.

## Verification

`make test` exercises receive filtering and the 105 upstream RSNA tests.
`make test-service` replays the service's handshake, key programming and reconnection.
`make test-pipe` exercises the production dispatcher with both wire versions. The
observer test accepts snapshot and scan and rejects every current management command.
It uses test pipes with default security descriptors and verifies dispatch policy.
The production object ACLs still need an access check on Windows 2000 SP4.

On Windows 2000 SP4, sign in under a standard interactive account. Verify that it can
connect to a shared test network, change its priority and forget it. Its request to
`wzc2k show-key "test SSID"` should fail with error 5. Under a separate administrator
account, the same command should return the test passphrase for a newly saved profile.
The standard account should also be denied direct access to the machine's Profiles key.
A read/write open of the raw device should fail under both accounts. The running service
supplies the LocalSystem positive control. Use disposable test credentials for display checks.

## Compare Windows 10 and 11

Build `make build/wlan-permissions.exe` and run the resulting diagnostic from a normal prompt and
an elevated prompt on each system with WLAN AutoConfig available. It uses `WlanGetSecuritySettings`
to report the effective access mask, source and DACL for profile creation, shared profile ordering
and plaintext key retrieval. It requests no profile XML or keys. Individual all-user profiles
can have their own permissions. `Get-Acl HKLM:\SYSTEM\CurrentControlSet\Services\WlanSvc`
in PowerShell shows the permissions on the service's registry key.

[Microsoft Native Wi-Fi permissions](https://learn.microsoft.com/en-us/windows/win32/nativewifi/native-wifi-api-permissions) ·
[WlanGetSecuritySettings](https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlangetsecuritysettings) ·
[WlanGetProfile](https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlangetprofile)
