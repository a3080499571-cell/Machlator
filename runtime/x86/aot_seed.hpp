// Ahead-of-time seed generation for the x86 translator: the addresses of the code it is about to run.
//
// ocerz_jit_aot (aarchx's src/jit.c) translates the blocks reachable from a list of entry addresses and keeps them
// in the translation store; the next launch finds them there instead of translating. What it does not do is say
// *where* to start: that is what this file is for, built from Machlator's own loader (not aarchx's dyld.c, whose
// Mach-O tables this runtime does not use).
#pragma once

#include <cstdint>
#include <utility>
#include <vector>

namespace machlator::loader {
struct LoadedImage;
}

namespace machlator::x86 {

// One range [lo, hi) of code that a seed address may land in, in host addresses.  Declared here, used by
// guest.hpp's translate_ahead too.
struct AotRange { uint64_t lo, hi; };

// Appends to `seed` every code entry of `img`: LC_FUNCTION_STARTS, the exports trie, the entry point, jump-table
// cases from LC_DATA_IN_CODE, and every pointer in __DATA that lands in one of `ranges`. Appends to `ranges` the
// image's code sections (so __DATA pointers of this or a later image can be checked against them).
void aot_seed_from_image(const loader::LoadedImage& img, std::vector<uint64_t>& seed,
                         std::vector<AotRange>& ranges);

}  // namespace machlator::x86
