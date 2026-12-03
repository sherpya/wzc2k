# wzc2k

A WPA2-Personal (AES-CCMP) connection manager for Windows 2000 Professional SP4 x86.
The first hardware target is the Broadcom BCM43143 USB miniport from brcmfmac-win.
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
3. Run `wzc2k list`, `wzc2k scan` and `wzc2k connect "your SSID"`.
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

The CLI and service install under `%SystemRoot%\System32`. The LocalSystem service owns the EAPOL
session. A local administrator uses the service over a named pipe. Saved PMKs use DPAPI in the
service account's context. The standalone NDIS 5.0 protocol binds to Ethernet-style wireless
miniports, passes only Wi-Fi configuration OIDs and EtherType 0x888e frames, and leaves IP traffic
with the normal Windows TCP/IP stack. XP SP3 x86 supports the same test procedure.

A successful standalone `win2k-scan.exe`
uses the system NDISUIO protocol. The output of `wzc2k list` shows interfaces bound
to the separate Wzc2kIo protocol. If none are available, it reports how many times
NDIS called the bind handler and shows up to eight recent adapters, steps and NDIS
status codes. Zero callbacks means NDIS has not called the handler since driver load.

To replace an earlier test build, run `wzc2k-setup.exe uninstall` from the old directory,
honor any restart request, then extract the new package to a fresh directory and run
its installer. Setup reuses an existing network component on a repeated install.
The miniport and firmware can stay installed. For guests running 0.1.0.2 or
0.1.0.3, the update to 0.1.0.4 needs only the new service executable. From the newly
extracted folder, run these commands as an administrator:

```bat
net stop Wzc2k
copy /y wzc2ksvc.exe "%SystemRoot%\System32\wzc2ksvc.exe"
net start Wzc2k
```

Version 0.1.0.4 stores the protected profile under the BCM43143 firmware MAC.
Keep using the current Windows GUID for `--interface`. The service migrates the
previous GUID's profile when it sees that GUID again. If Windows has already
assigned another GUID and `status` shows `Saved profile: no`, connect once to
save the profile under the new MAC-based ID. After reattachment, compare
`Profile ID` and check for `WPA2: authenticated` without running `connect`.

## Build on Linux

Install GNU make, i686 MinGW-w64 GCC/binutils with DDK headers, Python 3 and pefile.
Run `make -j4 archive` for `build/wzc2k-win2k-i386.zip` and `make test` with a native C compiler
for the EAPOL receive replay and upstream RSNA tests. `OUT`, `CROSS` and `SOURCE_DATE_EPOCH` are selectable.
The unstripped protocol driver and its map are next to the ZIP. The build uses a generated
MinGW header in the output directory.

## Validation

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
