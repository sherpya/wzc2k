/* SPDX-License-Identifier: GPL-3.0-or-later
 * Inspect Native Wi-Fi access on Windows 10 and 11 without requesting any profiles or keys.
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <wlanapi.h>
#include <stdio.h>

/* Older MinGW headers omit the access masks from the Windows SDK. */
#ifndef WLAN_READ_ACCESS
#define WLAN_READ_ACCESS (STANDARD_RIGHTS_READ | FILE_READ_DATA)
#define WLAN_EXECUTE_ACCESS (WLAN_READ_ACCESS | STANDARD_RIGHTS_EXECUTE | FILE_EXECUTE)
#define WLAN_WRITE_ACCESS (WLAN_EXECUTE_ACCESS | STANDARD_RIGHTS_WRITE | FILE_WRITE_DATA | DELETE | WRITE_DAC)
#endif

int main(void)
{
    static const struct {
        WLAN_SECURABLE_OBJECT object;
        const char *name;
    } checks[] = {
        {wlan_secure_all_user_profiles_order, "Order shared profiles"},
        {wlan_secure_add_new_all_user_profiles, "Add shared profiles"},
        {wlan_secure_add_new_per_user_profiles, "Add per-user profiles"},
        {wlan_secure_get_plaintext_key, "Read plaintext keys"},
    };
    HANDLE client;
    DWORD negotiated, err = WlanOpenHandle(2, NULL, &negotiated, &client);
    if (err) {
        fprintf(stderr, "WlanOpenHandle failed (error %lu). Check the WLAN AutoConfig service.\n", err);
        return 1;
    }
    int failed = 0;
    for (size_t i = 0; i < ARRAYSIZE(checks); ++i) {
        WCHAR *sddl = NULL;
        WLAN_OPCODE_VALUE_TYPE source;
        DWORD granted;
        err = WlanGetSecuritySettings(client, checks[i].object, &source, &sddl, &granted);
        if (err) {
            printf("%s: error %lu\n", checks[i].name, err);
            failed = 1;
        } else {
            DWORD required = checks[i].object == wlan_secure_get_plaintext_key ? WLAN_READ_ACCESS : WLAN_WRITE_ACCESS;
            printf("%s: %s (granted 0x%08lx, source %u)\n  %ls\n", checks[i].name,
                   (granted & required) == required ? "allowed" : "denied", granted, (unsigned)source, sddl);
            WlanFreeMemory(sddl);
        }
    }
    WlanCloseHandle(client, NULL);
    return failed;
}
