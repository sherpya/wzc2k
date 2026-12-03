/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#pragma once
#include <windows.h>
#include "wire.h"
DWORD w2_exchange(void *request, DWORD bytes, struct w2_reply *reply);
