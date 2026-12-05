/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <windows.h>
static inline BOOL w2_is_admin(void)
{
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID administrators;
    BOOL member = FALSE;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                 &administrators)) {
        if (!CheckTokenMembership(NULL, administrators, &member))
            member = FALSE;
        FreeSid(administrators);
    }
    return member;
}
