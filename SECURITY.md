# Windows 2000 security review

This review covers access from applications to wzc2k at commit `a582889`.
It also follows profile storage and the service's WPA2 group-key installation path.

## Who can do what

| Caller | Access granted by wzc2k |
| --- | --- |
| Local interactive user | Read the adapter snapshot and request a wireless scan through the observation pipe. A scan can wake the radio. Replies include network names and status. They contain no passphrase or key material. |
| Local administrator | Use the control pipe to connect, disconnect, resume a saved network or forget a profile. Any application running with this token has those rights. The version 1 CLI uses this pipe even for status. |
| LocalSystem | Open the protocol driver for read/write I/O and use both service pipes. Another process running as LocalSystem has the same permission to open the driver as the service. |
| Network logon | Both pipe DACLs explicitly deny the Network SID. An application on the machine under interactive remote control still uses its local Windows token. |

The kernel driver installs a DACL granting LocalSystem access before it publishes the
DOS device link. The device uses `FILE_DEVICE_SECURE_OPEN`, and its buffered IOCTL
requires a handle with both read and write access. The driver admits an explicit list
of OIDs and restricts frames to EAPOL. The service opens its driver handle without
inheritance. The administrator ACE on the control pipe grants no rights on the driver
object. This review covers the wzc2k endpoint. A vendor miniport or another installed
network protocol can expose its own interface. [Driver](src/protocol.c) ·
[IOCTL definition](src/wire.h) · [Microsoft device namespace access](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/controlling-device-namespace-access)

The service creates both pipes with a System owner and requests the first pipe instance.
On the observation pipe it checks the message size, protocol version and command before
dispatch. The interactive ACE grants individual data and attribute rights and excludes
the right to create pipe instances. The clients check the pipe owner before sending
credentials and limit server impersonation to identification. Authorization applies to
the caller's token even when the caller uses its own client. [Service](src/service.c) ·
[Client](src/client.c) · [Microsoft named-pipe access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)

## Open findings

1. **The installer can leave an administrative tray on another user's desktop.**
   Setup launches the tray with its own token when the window station is visible. This
   matters when a standard user runs setup with alternate administrator credentials.
   The tray can then submit configuration changes as that administrator. Windows 2000
   predates the window-message isolation introduced with Vista. Start the tray under the
   interactive user's token or defer startup to the registered logon entry when identities
   differ. The service itself runs without an interactive desktop. [Setup](src/setup.c) ·
   [Tray](src/tray.c) · [Microsoft on desktop privilege isolation](https://learn.microsoft.com/en-us/archive/msdn-magazine/2007/january/teach-your-apps-to-work-with-windows-vista-user-account-control)

2. **The group-key installation guard counts updates without checking key identity.**
   The RSNA library advances `groupSerial` after extracting a GTK. The service treats a
   changed serial as a reason to program the miniport. An accepted update carrying a GTK
   already in use can therefore reinstall it. The effect on receive replay counters depends
   on the miniport. Track installed key material for the association, suppress redundant
   driver installations and still acknowledge a valid retransmission. The existing replay
   covers a repeated pairwise message and a genuine GTK change. [Service key installation](src/station.c) ·
   [RSNA key processing](vendor/rsna/rsna_supplicant.c)

3. **Two WPA2 receive paths need stricter checks.** The library accepts unwrapped key data
   in its GTK extraction paths. Require encrypted key data when transporting a GTK in the
   supported WPA2/CCMP mode. The equal-counter pairwise retransmission path can also return
   an acknowledgement before validating the incoming MIC. Authenticate that retransmission
   before responding. An acknowledgement alone does not demonstrate key disclosure or a new
   key installation. [RSNA receive state machine](vendor/rsna/rsna_supplicant.c)

4. **Profiles and the installation journal inherit registry permissions.** DPAPI protects
   the saved PMK in the LocalSystem user's context. Protection against deleting or replacing
   values depends on the DACL inherited by `HKLM\SOFTWARE\wzc2k` and its children. The
   installer also trusts its journal when restoring the original wireless service. Check
   the effective ACL on existing installs and explicitly restrict writes to System and
   administrators, including on upgrade. The deployed ACL on the Mini 311 remains unmeasured.
   [Profile storage](src/station.c) · [Installation journal](src/setup.c)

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

For that check, use a standard interactive account and a separate administrator.
Under the standard account, the tray should display networks, and the control CLI
should return access denied. A read/write open of the raw device should fail under
both accounts. The running service supplies the LocalSystem positive control.
Check the registry DACLs under both accounts, especially on an upgraded installation.
No live network traffic or credential changes are needed for these checks.
