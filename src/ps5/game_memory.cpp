// SPDX-License-Identifier: GPL-3.0-or-later
// Standard Headers
#include <stdint.h>
#include <sys/types.h>
#include <atomic>
#include <optional>
#include <sys/mman.h>
#include <vector>

// Third-party Headers
extern "C"
{
#include <ps5/kernel.h>
#include <ps5/mdbg.h>
}

// Project Headers
#include "ps5/game_memory.hpp"
#include "ps5/system/ptrace.h"
#include "util/log.hpp"

namespace patcher
{

namespace
{

// How many writes the direct map could not do and ptrace did instead, each
// having stopped the game briefly. Shown on the web page.
std::atomic<size_t> s_ptraceWrites{0};

constexpr uintptr_t roundPgDown(uintptr_t x) noexcept
{
    return x & ~(kPageSize - 1);
}

constexpr uintptr_t roundPgUp(uintptr_t x) noexcept
{
    return (x + kPageSize - 1) & ~(kPageSize - 1);
}

// RAII guard that adds protection bits to the pages of a range on construction
// and puts the old protection back on destruction, so a ptrace write sees the
// page writable. It is used with the game stopped (PT_ATTACH), so there is no
// race with execution while it is held.
//
// kernel_mprotect rewrites the protection of every map entry the range
// touches, as a whole, so the old value is read and restored page by page:
// a range over two entries gets each one's own protection back. A page that
// already has the bits, or whose protection cannot be read, is left alone.
class MprotectGuard
{
  public:
    MprotectGuard(pid_t pid, intptr_t addr, size_t len, int add)
        : m_pid(pid), m_page(static_cast<intptr_t>(roundPgDown(static_cast<uintptr_t>(addr)))), m_add(add)
    {
        intptr_t end = static_cast<intptr_t>(roundPgUp(static_cast<uintptr_t>(addr) + len));
        // Read everything first: changing one page changes its whole entry.
        for (intptr_t page = m_page; page < end; page += kPageSize)
        {
            m_old.push_back(kernel_get_vmem_protection(pid, page, kPageSize));
        }
        for (size_t i = 0; i < m_old.size(); i++)
        {
            if (needsChange(m_old[i]))
            {
                kernel_mprotect(pid, pageAt(i), kPageSize, m_old[i] | m_add);
            }
        }
    }
    ~MprotectGuard()
    {
        for (size_t i = 0; i < m_old.size(); i++)
        {
            if (needsChange(m_old[i]))
            {
                kernel_mprotect(m_pid, pageAt(i), kPageSize, m_old[i]);
            }
        }
    }
    MprotectGuard(const MprotectGuard&) = delete;
    MprotectGuard& operator=(const MprotectGuard&) = delete;

  private:
    bool needsChange(int old) const
    {
        return old >= 0 && (old & m_add) != m_add;
    }
    intptr_t pageAt(size_t i) const
    {
        return m_page + static_cast<intptr_t>(i * kPageSize);
    }

    pid_t m_pid;
    intptr_t m_page;
    int m_add;
    std::vector<int> m_old; // one per page
};

// The page tables of the game, reached through the kernel: CR3 and the base of
// the kernel's direct map. Writes through the direct map ignore the page
// protections, so code mapped execute-only can be written while the game runs
// — the path ps-patch-system takes on firmwares newer than 8.20.
struct PageTables
{
    uint64_t cr3;  // the game's page-table base
    uint64_t dmap; // base of the kernel's direct map
};

// Asks the kernel for the game's vmspace and its pmap, where pm_pml4 and
// pm_cr3 sit side by side: pm_pml4 is kernel memory inside the direct map,
// pm_cr3 is physical, so their difference is the direct map's base.
std::optional<PageTables> pageTables(pid_t pid)
{
    intptr_t proc = kernel_get_proc(pid);
    if (proc == 0 || !KERNEL_OFFSET_PROC_P_VMSPACE || !KERNEL_OFFSET_VMSPACE_VM_PMAP)
    {
        return {};
    }
    uint64_t vmspace = kernel_getlong(proc + KERNEL_OFFSET_PROC_P_VMSPACE);
    uint64_t d[2];
    if (vmspace == 0 || kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 32, d, sizeof(d)) != 0)
    {
        return {};
    }
    if (d[0] <= d[1])
    {
        return {}; // pm_pml4 is inside the direct map: its base is positive
    }
    return PageTables{d[1], d[0] - d[1]};
}

constexpr uint64_t kNoPage = ~uint64_t{0};

// Walks the four levels of the page tables and returns the physical address
// of va, or kNoPage when it is not mapped. *limit gets the first address past
// the page or large page that holds va, so a copy never runs into a page
// whose entry is missing.
uint64_t physAddr(const PageTables& pt, uint64_t va, uint64_t* limit)
{
    uint64_t e = pt.cr3 & 0x000ffffffffff000ull;
    for (int shift = 39; shift >= 12; shift -= 9)
    {
        e = kernel_getlong(pt.dmap + e + ((va >> shift) & 0x1ff) * 8);
        if (!(e & 1)) // not present
        {
            return kNoPage;
        }
        if ((e & 0x80) || shift == 12) // a large page or the last level
        {
            uint64_t pa = (e & ((1ull << 52) - (1ull << shift))) | (va & ((1ull << shift) - 1));
            if (limit)
            {
                *limit = (pa | ((1ull << shift) - 1)) + 1;
            }
            return pa;
        }
        e &= 0x000ffffffffff000ull;
    }
    return kNoPage;
}

// Copies through the direct map, page by page: a range may span pages whose
// entries differ. write=false reads into buf, write=true writes from it.
bool physCopy(const PageTables& pt, uint64_t va, const void* buf, size_t len, bool write)
{
    const auto* p = static_cast<const uint8_t*>(buf);
    while (len)
    {
        uint64_t limit = 0;
        uint64_t pa = physAddr(pt, va, &limit);
        if (pa == kNoPage || limit <= pa)
        {
            return false;
        }
        size_t chunk = static_cast<size_t>(limit - pa) < len ? static_cast<size_t>(limit - pa) : len;
        int r = write ? kernel_copyin(p, static_cast<intptr_t>(pt.dmap + pa), chunk)
                      : kernel_copyout(static_cast<intptr_t>(pt.dmap + pa), const_cast<uint8_t*>(p), chunk);
        if (r != 0)
        {
            return false;
        }
        va += chunk;
        p += chunk;
        len -= chunk;
    }
    return true;
}

// Reads without touching the running game: mdbg sees the execute-only code,
// and so does the walk through the page tables. ptrace is not a fallback
// here: it would stop the game once per chunk a scan reads.
bool readGame(pid_t pid, intptr_t addr, uint8_t* buf, size_t len)
{
    if (mdbg_copyout(pid, addr, buf, len) == 0)
    {
        return true;
    }
    if (std::optional<PageTables> pt = pageTables(pid))
    {
        return physCopy(*pt, static_cast<uint64_t>(addr), buf, len, false);
    }
    return false;
}

// Writes without stopping the game: through the direct map, which ignores the
// page protections. A page that is not in the page tables yet is faulted in
// with a read (mdbg reads work on every firmware, the trick ps-patch-system
// uses) and the direct map is tried again; only when that still fails is the
// game stopped briefly and written with ptrace, which also faults the page in.
bool writeGame(pid_t pid, intptr_t addr, const uint8_t* data, size_t len)
{
    if (std::optional<PageTables> pt = pageTables(pid))
    {
        if (physCopy(*pt, static_cast<uint64_t>(addr), data, len, true))
        {
            return true;
        }
        std::vector<uint8_t> scratch(len);
        if (mdbg_copyout(pid, addr, scratch.data(), len) == 0 &&
            physCopy(*pt, static_cast<uint64_t>(addr), data, len, true))
        {
            return true;
        }
    }
    LOG("GHOSTPATCHER", "game_memory",
        "direct-map write failed addr=0x%lx len=%zu — stopping the game and writing with ptrace",
        static_cast<unsigned long>(addr), len);
    s_ptraceWrites++;
    if (ptAttach(pid) < 0)
    {
        return false;
    }
    bool ok;
    {
        MprotectGuard guard(pid, addr, len, PROT_READ | PROT_WRITE);
        ok = ptWrite(pid, addr, data, len) >= 0;
    }
    ptDetach(pid, 0);
    return ok;
}

} // namespace

size_t ptraceWriteCount()
{
    return s_ptraceWrites.load(std::memory_order_relaxed);
}

void withRunningGame(pid_t pid, const std::function<void(const Memory&)>& work)
{
    // The game is not stopped: reads go through mdbg or the page tables,
    // writes through the direct map, and ptrace only as the write fallback.
    work(Memory{[pid](intptr_t addr, uint8_t* buf, size_t len) { return readGame(pid, addr, buf, len); },
                [pid](intptr_t addr, const uint8_t* data, size_t len) { return writeGame(pid, addr, data, len); }});
}

} // namespace patcher
