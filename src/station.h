/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (c) 2026 Gianluigi Tiesi <sherpya@gmail.com>
 */
#pragma once
#include <windows.h>
#include <winioctl.h>
#include "wire.h"
void stations_start(void);
void stations_tick(void);
void stations_stop(void);
void stations_command_bound(const struct w2_command_msg *cmd, ULONG binding, struct w2_reply *reply);
