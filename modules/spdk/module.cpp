#include "module.h"
#include "spdk_lib/spdk_lib.h"

namespace bitcoinfuzz {
namespace module {

Spdk::Spdk(void) : BaseModule("Spdk") {}

std::optional<std::string> Spdk::silentpayments_create_outputs(
    const SilentPaymentsCreateOutputsInput &input) const {
  const size_t num_inputs = input.input_seckeys.size() / 32;
  const size_t num_recipients = input.scan_seckeys.size() / 32;
  if (num_inputs == 0 || num_recipients == 0 ||
      input.input_seckeys.size() != num_inputs * 32 ||
      input.input_is_taproot.size() != num_inputs ||
      input.scan_seckeys.size() != num_recipients * 32 ||
      input.spend_seckeys.size() != num_recipients * 32 ||
      input.recipient_is_labeled.size() != num_recipients ||
      input.recipient_labels.size() != num_recipients) {
    return Skip();
  }

  // Returns the recipient ordered outputs as hex, or fails with
  // "INVALID_SECKEY" / "CREATE_FAIL" / "LABEL_FAIL", matching the secp256k1
  // module. It skips on malformed arguments, which the checks above already
  // rule out, and on a known upstream divergence.
  return TakeResult(::spdk_create_outputs(
      input.outpoint_smallest.data(), input.input_seckeys.data(),
      input.input_is_taproot.data(), num_inputs, input.scan_seckeys.data(),
      input.spend_seckeys.data(), input.recipient_is_labeled.data(),
      input.recipient_labels.data(), num_recipients));
}

std::optional<std::string> Spdk::silentpayments_scan_outputs(
    const SilentPaymentsScanOutputsInput &input) const {
  const size_t num_inputs = input.input_seckeys.size() / 32;
  if (num_inputs == 0 || input.input_outpoints.size() != num_inputs ||
      input.input_seckeys.size() != num_inputs * 32 ||
      input.input_is_taproot.size() != num_inputs || input.tx_outputs.empty()) {
    return Skip();
  }

  // Receiver::new unconditionally requires and registers the m = 0 change
  // label; there is no label-free scanning mode in spdk's API.
  if (!input.labels_enabled) {
    return Skip();
  }

  std::vector<uint8_t> flat_outpoints;
  flat_outpoints.reserve(num_inputs * 36);
  for (const auto &op : input.input_outpoints) {
    flat_outpoints.insert(flat_outpoints.end(), op.begin(), op.end());
  }

  std::vector<uint8_t> flat_tx_outputs;
  flat_tx_outputs.reserve(input.tx_outputs.size() * 32);
  for (const auto &out : input.tx_outputs) {
    flat_tx_outputs.insert(flat_tx_outputs.end(), out.begin(), out.end());
  }

  return TakeResult(::spdk_scan_outputs(
      flat_outpoints.data(), input.input_seckeys.data(),
      input.input_is_taproot.data(), num_inputs, input.scan_seckey.data(),
      input.spend_seckey.data(),
      input.extra_labels.empty() ? nullptr : input.extra_labels.data(),
      input.extra_labels.size(), flat_tx_outputs.data(),
      input.tx_outputs.size()));
}

} // namespace module
} // namespace bitcoinfuzz
