#include "module.h"
#include "bitcoin2050_lib/bitcoin2050_lib.h"

namespace bitcoinfuzz {
namespace module {
Bitcoin2050::Bitcoin2050(void) : BaseModule("Bitcoin2050") {}

std::optional<bool>
Bitcoin2050::verify_script(const std::vector<uint8_t> &script_sig,
                           const std::vector<uint8_t> &script_pubkey) const {
  // The Bitcoin Core and libbitcoin modules leave an empty script out, and the
  // Go ones refuse it without asking their library.
  if (script_sig.empty() || script_pubkey.empty())
    return Skip();
  return bitcoin2050_verify_script(script_sig.data(), script_sig.size(),
                                   script_pubkey.data(), script_pubkey.size());
}
} // namespace module
} // namespace bitcoinfuzz
