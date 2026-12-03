# wzc2k

A WPA2-Personal (AES-CCMP) connection manager for Windows 2000 Professional SP4 x86.
The first hardware target is the Broadcom BCM43143 USB miniport from brcmfmac-win.
This is a test build. Hardware association, DHCP, group rekey and recovery on Windows
2000 require verification.

## Install on a test guest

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
   component and restores the original WZCSVC startup type and running state. It preserves saved
   profiles for a subsequent install. After an interrupted setup, run uninstall to finish restoring.
   Setup prints HRESULTs or Win32 errors. Network component diagnostics are in
   `%SystemRoot%\setupapi.log`.

The CLI and service install under `%SystemRoot%\System32`. The LocalSystem service owns the EAPOL
session. A local administrator uses the service over a named pipe. Saved PMKs use DPAPI in the
service account's context. The standalone NDIS 5.0 protocol binds to Ethernet-style wireless
miniports, passes only Wi-Fi configuration OIDs and EtherType 0x888e frames, and leaves IP traffic
with the normal Windows TCP/IP stack. XP SP3 x86 supports the same test procedure.

## Build on Linux

Install GNU make, i686 MinGW-w64 GCC/binutils with DDK headers, Python 3 and pefile.
Run `make -j4 archive` for `build/wzc2k-win2k-i386.zip` and `make test` with a native C compiler
for the upstream RSNA tests. `OUT`, `CROSS` and `SOURCE_DATE_EPOCH` are selectable.
The unstripped protocol driver and its map are next to the ZIP. The build uses a generated
MinGW header in the output directory.

## Validation

An isolated Windows XP SP3 x86 desktop installed the protocol and service using
the packaged setup executable. SCM reported both Wzc2kIo and Wzc2k running. The CLI
returned `No bound wireless interfaces.` successfully with no dongle attached.
Uninstall returned zero and restored WZCSVC to its original manual, stopped state.
A separate unattended installation from a noninteractive service was rejected by
XP SetupAPI with `0xe000022f`; setup rolled back. Use an administrator desktop
for first installation of the unsigned component.

The upstream host suite passed 105 tests. A second replay runs the production service
against a simulated access point: M2 and M4 transmission, pairwise and group key OIDs,
a repeated M3, GTK rekey and teardown. Real association, DHCP, reboot recovery and
unplug during traffic still require a BCM43143 in a Windows 2000 guest.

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
