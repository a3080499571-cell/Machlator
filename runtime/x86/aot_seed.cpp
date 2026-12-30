// Ahead-of-time seed generation for the x86 translator -- see aot_seed.hpp.
//
// Modelled on aarchx's dyld.c aot_image(): the same five sources of entry addresses, read through Machlator's own
// loader (loader::LoadedImage / ParsedImage instead of aarchx's DynImage).
#include "aot_seed.hpp"

#include <cstring>

#include "../loader/macho_functions.hpp"
#include "../loader/macho_mapper.hpp"
#include "../core/logger.hpp"

namespace machlator::x86 {

namespace {

constexpr uint32_t kSectionsInstructions = 0x80000400u;  // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
constexpr uint32_t kDiceKindMask = 0xFFFF0000u;
constexpr uint32_t kDiceKindJumpTable32 = 0x00010000u;  // DICE_KIND_JUMP_TABLE32

constexpr const char* kTag = "MLR_X86";

inline bool in_ranges(const std::vector<AotRange>& ranges, uint64_t v) {
    for (const auto& r : ranges) {
        if (v >= r.lo && v < r.hi) return true;
    }
    return false;
}

}  // namespace

void aot_seed_from_image(const loader::LoadedImage& img, std::vector<uint64_t>& seed,
                         std::vector<AotRange>& ranges) {
    const loader::ParsedImage& p = img.parsed;
    const uint64_t base = img.base;
    const intptr_t slide = img.slide;

    // Code sections: a seed address has to land inside one of them for aot_walk to take it.
    std::vector<AotRange> own;
    for (const loader::ParsedSegment& seg : p.segments) {
        for (const loader::ParsedSection& sec : seg.sections) {
            if ((sec.flags & kSectionsInstructions) == 0 || sec.size == 0) continue;
            const uint64_t lo = sec.addr + static_cast<uint64_t>(slide);
            own.push_back({lo, lo + sec.size});
        }
    }
    if (own.empty()) {
        for (const loader::ParsedSegment& seg : p.segments) {
            if ((seg.initprot & 0x4u /* VM_PROT_EXECUTE */) == 0 || seg.vmsize == 0) continue;
            const uint64_t lo = seg.vmaddr + static_cast<uint64_t>(slide);
            own.push_back({lo, lo + seg.vmsize});
        }
    }
    ranges.insert(ranges.end(), own.begin(), own.end());

    // 1. LC_FUNCTION_STARTS (offsets from __TEXT, i.e. from img.base).
    for (uint32_t off : loader::function_starts(img)) seed.push_back(base + off);

    // 2. The exports trie, regular symbols only (for_each_trie_export already filters to those).
    p.for_each_trie_export([&](const std::string&, uint64_t vm_off, bool) {
        seed.push_back(base + vm_off);
    });

    // 3. The entry point.
    if (p.has_main) seed.push_back(base + p.main_entryoff);
    else if (p.start_vmaddr) {
        if (void* h = img.vm_to_host(p.start_vmaddr)) seed.push_back(reinterpret_cast<uint64_t>(h));
    }

    // 4. Jump table cases named by LC_DATA_IN_CODE (int32 offsets from the table, as clang lays them out).
    if (p.data_in_code.datasize && p.data_in_code.dataoff) {
        const loader::ParsedSegment* le = nullptr;
        for (const loader::ParsedSegment& seg : p.segments)
            if (seg.segname == "__LINKEDIT") { le = &seg; break; }
        if (le) {
            const auto* dict = reinterpret_cast<const uint8_t*>(p.slice_data()) + p.data_in_code.dataoff;
            for (uint32_t e = 0; e + 8 <= p.data_in_code.datasize; e += 8) {
                uint32_t off = 0, len_flags = 0;
                std::memcpy(&off, dict + e, 4);
                std::memcpy(&len_flags, dict + e + 4, 4);
                const uint32_t flags = len_flags & 0xFFFF0000u;
                const uint32_t len = len_flags & 0xFFFFu;
                if (flags != kDiceKindJumpTable32) continue;
                // File offset `off` -> host address through the segment that holds it.
                uint64_t table = 0;
                for (const loader::ParsedSegment& seg : p.segments) {
                    if (off >= seg.fileoff && off - seg.fileoff < seg.filesize) {
                        table = seg.vmaddr + (off - seg.fileoff) + static_cast<uint64_t>(slide);
                        break;
                    }
                }
                if (!table) continue;
                const auto* tab = reinterpret_cast<const int32_t*>(table);
                for (uint32_t j = 0; j + 4 <= len; j += 4) {
                    seed.push_back(table + static_cast<uint64_t>(static_cast<int64_t>(tab[j / 4])));
                }
                (void)le;
            }
        }
    }

    // 5. __DATA pointers that land in a code range (vtables, callbacks, computed-goto tables).
    for (const loader::ParsedSegment& seg : p.segments) {
        if (seg.segname.compare(0, 6, "__DATA") != 0 || seg.vmsize == 0) continue;
        const uint64_t lo = seg.vmaddr + static_cast<uint64_t>(slide);
        const uint64_t hi = lo + seg.vmsize;
        for (uint64_t a = (lo + 7) & ~7ull; a + 8 <= hi; a += 8) {
            uint64_t v = 0;
            std::memcpy(&v, reinterpret_cast<const void*>(static_cast<uintptr_t>(a)), 8);
            if (in_ranges(ranges, v)) seed.push_back(v);
        }
    }
    if (own.empty()) MLR_LOGW(kTag, "AOT: no code section found in %s", p.path.c_str());
}

}  // namespace machlator::x86
