# wzc2k

A WPA2-Personal (AES-CCMP) connection manager for Windows 2000 Professional SP4 x86.
The first hardware target is the Broadcom BCM43143 USB miniport from brcmfmac-win.
The package includes a Win32 tray application and a command-line client for the same service.
On a Windows 2000 SP4 x86 guest, version 0.1.0.3 connected the BCM43143 to a
WPA2-Personal network, obtained a DHCP lease and carried bidirectional LAN traffic.

## Install on a test guest

**Keep the Windows Wireless Configuration service (`WZCSVC`) stopped while using wzc2k.**
Setup saves its startup type and running state, then stops and disables it for the whole machine.
On Windows 2000 SP4 this also disables the Microsoft 802.1X client on wired Ethernet.
Uninstalling wzc2k restores the previous settings and restarts `WZCSVC` if it was running.

1. Install the Wi-Fi miniport and firmware. Check that Device Manager starts the adapter.
2. Extract the entire wzc2k ZIP to a local directory. From an administrator prompt there, run
   `wzc2k-setup.exe install`. Accept the Windows network component installation prompt if displayed.
   If XP or 2000 opens its protocol chooser, use **Have Disk**, browse to `wzc2kio.inf`, and
   select **wzc2k wireless configuration protocol**. You can also install it first from an adapter's
   Properties → Install → Protocol → Have Disk, then run setup to activate the service.
   Restart if setup requests it. Keep the extracted directory for uninstall.
3. While disconnected, click the wireless tray icon, select your network and click **Connect**.
   To use the console, run `wzc2k list`, `wzc2k scan` and `wzc2k connect "your SSID"`.
   Enter the 8–63 printable ASCII character passphrase at the console. The CLI accepts UTF-8 encoded
   SSIDs up to 32 bytes. Use `wzc2k --interface "{adapter-guid}" connect "your SSID"` if necessary.
4. Use `wzc2k status` to see association, WPA2 authentication, IPv4 configuration and last error.
   A connect request returns before authentication completes. Status reports errors as Win32 codes.
   Verify the DHCP server and gateway with `ipconfig /all`. Disable the VM's emulated Ethernet
   adapter for a Wi-Fi-only LAN test.
5. `wzc2k disconnect` ends the current session. A successful connection saves one preferred network
   per adapter for automatic reconnection after service startup or reinsertion. `wzc2k forget`
   disconnects and removes its saved profile. Run forget before disconnecting the adapter if the
   credential should be removed.
6. Run `wzc2k-setup.exe uninstall` from the extracted directory. Setup removes the service and NetTrans
   component. It preserves saved
   profiles for a subsequent install. After an interrupted setup, run uninstall to finish restoring.
   Setup prints HRESULTs or Win32 errors. Network component diagnostics are in
   `%SystemRoot%\setupapi.log`.

The tray, CLI and service install under `%SystemRoot%\System32`. The LocalSystem service owns the EAPOL
session. Interactive users can view adapter status and scan results. The service accepts configuration changes
only on its separate administrator-only named pipe. Saved PMKs use DPAPI in the
service account's context. The standalone NDIS 5.0 protocol binds to Ethernet-style wireless
miniports, passes only Wi-Fi configuration OIDs and EtherType 0x888e frames, and leaves IP traffic
with the normal Windows TCP/IP stack. XP SP3 x86 supports the same test procedure.

A successful standalone `win2k-scan.exe`
uses the system NDISUIO protocol. The output of `wzc2k list` shows interfaces bound
to the separate Wzc2kIo protocol. If none are available, it reports how many times
NDIS called the bind handler and shows up to eight recent adapters, steps and NDIS
status codes. Zero callbacks means NDIS has not called the handler since driver load.

On classic NDIS miniports, disconnecting can power down the radio. When a new scan
needs to wake it, the service sets a random 32-byte SSID before requesting the scan.
The saved network remains available for the next connection. If a connection search
reports error 1168, run `wzc2k status` before disconnecting. It reports how many
BSSIDs the service saw and how many advertised the requested SSID. Connecting
requires an entry with a compatible WPA2-Personal/CCMP RSN element.

## Wireless tray

Version 0.2.0.0 starts `wzc2ktray.exe` in the installing user's interactive session and registers
it for subsequent logons. To update a 0.1.0.4 installation, extract the full new package into a
local directory and run `wzc2k-setup.exe install` from that directory as an administrator.
The existing service is stopped for the update and saved networks are retained. The tray uses
the new service's structured status replies. Older command-line clients can still use the service.

The icon appears when the service binds a wireless adapter and disappears when the last one is
removed. A saved network reconnects in the background. If the first scan finds networks and the
adapter has no saved profile, click the notification balloon to open the list. A left click on the tray icon
opens **Wireless Connection Status** when the radio is associated and **Wireless Networks** when disconnected.
Use **View wireless networks** in the status window, the icon's shortcut menu, or `wzc2ktray.exe`
to open the list at any time. With more than one adapter, use the drop-down list.
**Refresh** updates the scan. Select a named WPA2-Personal/AES network and click **Connect**.
**Status** shows radio association, WPA2 progress and IPv4. The icon's shortcut menu also offers
**Disconnect** and **Forget network**. Closing the window or exiting the tray leaves the service running.

The **Language** menu offers English, Italian and the system UI language. The system setting uses
Italian on an Italian desktop and English elsewhere. The menu choice is saved for the current user.
`wzc2ktray.exe /lang:en` and `wzc2ktray.exe /lang:it` override the language for the current run.
Command-line output remains in English for scripts.

The **Tray icons** menu defaults to **Classic (16 colors)** for the stock Windows 2000 shell.
Choose **Extended (256 colors)** for an Explorer configured to display 8-bit tray icons,
such as the [Windows 2000 SP4 Explorer patch by Dr. Hoiby](https://www.dr-hoiby.com/TrayIconIn256Color/).
Both sets contain original 16×16 indexed icons and 1-bit transparency masks. The selection applies
immediately and is saved for the current user.

For guests running a test build older than 0.1.0.4, uninstall the old package from
its extracted directory, restart if requested, then install the full current package.
The miniport and firmware can stay installed.

Since version 0.1.0.4 the service stores the protected profile under the BCM43143 firmware MAC.
Keep using the current Windows GUID for `--interface`. The service migrates the
previous GUID's profile when it sees that GUID again. If Windows has already
assigned another GUID and `status` shows `Saved profile: no`, connect once to
save the profile under the new MAC-based ID. After reattachment, compare
`Profile ID` and check for `WPA2: authenticated` without running `connect`.

## Build on Linux

Install GNU make, i686 MinGW-w64 GCC/binutils with DDK headers, Python 3 and pefile.
Run `make -j4 archive` for `build/wzc2k-win2k-i386.zip` and `make test` with a native C compiler
for the EAPOL receive replay and upstream RSNA tests. `OUT`, `CROSS` and `SOURCE_DATE_EPOCH` are selectable.
Run `make test-service test-pipe` for the controller and IPC replays. With Wine and a display
available, `make test-tray` exercises both languages, icon sets and USB arrival/removal with a simulated adapter.
The unstripped protocol driver and its map are next to the ZIP. The build uses a generated
MinGW header in the output directory.

## Validation

On a physical Compaq Mini 311 running Windows 2000 SP4 x86, the Broadcom BCM4312
LP-PHY PCIe adapter (`14e4:4315`) used the vendor's `bcmwl5.sys` miniport
(5.60.350.6). With the scan radio fix, the tester connected, disconnected and
reconnected from the tray, then confirmed automatic reconnection after reboot.
The IE5 LAN test reported about 9 Mbit/s download and 8.55 Mbit/s upload.
The outgoing interface for that transfer was not independently recorded.

On Windows 2000 SP4 x86 with the BCM43143, version 0.1.0.1 reached the wireless
adapter and failed to set a 1500-byte lookahead (`NDIS_STATUS_INVALID_LENGTH`).
Version 0.1.0.2 keeps the default lookahead. When NDIS supplies a partial EAPOL
indication from brcmfmac, Wzc2kIo copies the complete indicated packet while the
receive callback owns access to it. On the same guest, `wzc2k list` reported the
adapter as idle and `wzc2k scan` returned nine BSSIDs advertising WPA2-PSK/CCMP,
including two with empty SSIDs. A connection attempt ended with error 1326.
The service replay reproduced a failure at message 1: the service interpreted
a successful CryptoAPI nonce request as a supplicant error. Version 0.1.0.3
corrects the callback and retains the rejected EAPOL-Key message and reason for
`status`. On the guest, the updated service reported `Radio associated: yes`,
`WPA2: authenticated` and zero connection and profile storage errors. With virtual
Ethernet disconnected, the guest obtained a DHCP lease and completed one run of
the project's HTTP LAN speed test at **5.24 Mbit/s download** and **2.36 Mbit/s upload**.

Windows 2000 displayed “Unsafe Removal of Device” on forced unplug. After
reattachment the 0.1.0.4 service found the adapter and reported
`Saved profile: no`, `WPA2: idle` and zero storage errors. The host's
NetworkManager journal showed it had assigned both the saved profile's MAC and
the new MAC during Wi-Fi scans. A warm USB handoff can preserve the last scan
address. To repeat the test on a Linux host, disable scan MAC randomization
for the dongle, physically reinsert it and compare `ethtool -P` with
`ip link` before passing it to the guest. With the profile saved under the
stable MAC, the tester reported that version 0.1.0.4 reconnected automatically
after a Windows 2000 guest reboot and after USB detach and reattach in VirtualBox.

An isolated Windows XP SP3 x86 desktop installed the protocol and service using
the packaged setup executable. SCM reported both Wzc2kIo and Wzc2k running. The CLI
returned `No bound wireless interfaces.` successfully with no dongle attached.
Uninstall returned zero and restored WZCSVC to its original manual, stopped state.
A separate unattended installation from a noninteractive service was rejected by
XP SetupAPI with `0xe000022f`; setup rolled back. Use an administrator desktop
for first installation of the unsigned component.

The upstream host suite passed 105 tests. A second replay runs the production service
against a simulated access point: M2 and M4 transmission, pairwise and group key OIDs,
a repeated M3, GTK rekey and teardown. Remaining hardware checks include
group rekey and unplug during traffic.

## Sources and license

wzc2k uses GPL-3.0-or-later. The unmodified RSNA library and its tests in `vendor/rsna`
are from LiberNT commit `85073c22db1d5e4bb8eda1b4b748a38dc18ea7e1`. Its copyright
notices and license identifiers are preserved. The Windows 2000 service, CLI, installer
and protocol driver belong to this project. The two build helpers adapted from brcmfmac-win
carry the ISC license in `tools/LICENSE`.

[LiberNT RSNA sources](https://github.com/LiberNT/LiberNT/tree/85073c22db1d5e4bb8eda1b4b748a38dc18ea7e1/sdk/lib/drivers/rsna_supplicant)

Run `make test-service` with x86-64 MinGW and Wine for an integration replay of
the production service frame pump. It checks M2 and M4 transmission, the order
and contents of the resulting NDIS key requests, retransmission and GTK rekey.
Run `make test-pipe` for repeated and concurrent CLI connections and a stalled client.
