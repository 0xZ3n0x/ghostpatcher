// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Standard Headers
#include <sys/types.h>
#include <functional>

// Project Headers
#include "service/game_access.hpp"

namespace patcher
{

// Hands work the running game's memory without stopping it: reads go through
// mdbg, writes through the kernel's direct map, ptrace only as the write
// fallback (ps5/game_memory.cpp). The memory calls fail per call instead of
// the access as a whole.
void withRunningGame(pid_t pid, const std::function<void(const Memory&)>& work);

// How many writes the direct map could not do and ptrace did instead, each
// having stopped the game briefly; shown on the web page.
size_t ptraceWriteCount();

} // namespace patcher
