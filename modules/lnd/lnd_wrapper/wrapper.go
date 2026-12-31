package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"

	sphinx "github.com/lightningnetwork/lightning-onion"
	"github.com/lightningnetwork/lnd/bolt12"
	"github.com/lightningnetwork/lnd/htlcswitch/hop"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/record"
	"github.com/lightningnetwork/lnd/shachain"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/lightningnetwork/lnd/zpay32"
)

/*
#cgo CFLAGS: -I${SRCDIR}/../../../include
#include "bitcoinfuzz/ffi.h"
*/
import "C"

// bfOk, bfSkip and bfFail build the bf_result from include/bitcoinfuzz/ffi.h.
// C.CBytes copies the string straight into malloc'd memory, which the harness
// pairs with free.
func bfOk(s string) C.bf_result {
	return C.bf_result{
		status: C.BF_OK,
		data:   (*C.char)(C.CBytes(unsafe.Slice(unsafe.StringData(s), len(s)))),
		len:    C.size_t(len(s)),
	}
}

func bfSkip() C.bf_result {
	return C.bf_result{status: C.BF_SKIP}
}

func bfFail() C.bf_result {
	return C.bf_result{status: C.BF_FAIL}
}

//export LndDeserializeOffer
func LndDeserializeOffer(cOfferStr *C.char) C.bf_result {
	if cOfferStr == nil {
		return bfFail()
	}

	runtime.GC()

	offerStr := C.GoString(cOfferStr)

	// Decode the bech32 offer string (lno1...) through lnd's string codec,
	// which also checks the HRP and applies the spec reader gates. The
	// timestamp is pinned to the epoch so results don't depend on wall-clock
	// time (no offer is treated as expired), and the active chain is mainnet.
	activeChain := [32]byte(*chaincfg.MainNetParams.GenesisHash)

	offer, err := bolt12.DecodeOfferString(
		offerStr, time.Unix(0, 0), activeChain,
	)
	if err != nil {
		// Skip inputs only lnd rejects instead of reporting a false
		// mismatch.
		switch {
		// lnd applies these reader gates while decoding. The spec
		// scopes them to responding, which is where LDK applies them,
		// and the Eclair and CLN harnesses skip them.
		case errors.Is(err, bolt12.ErrUnknownEvenFeature),
			errors.Is(err, bolt12.ErrUnsupportedChain):
			return bfSkip()
		// lnd rejects non-minimal feature vectors; the others accept
		// them.
		// TODO: drop this once the others reject them too, see
		// https://github.com/lightning/bolts/pull/1341.
		case errors.Is(err, bolt12.ErrNonMinimalFeatures):
			return bfSkip()
		// lnd rejects text fields holding characters BOLT 1 bans (Cc,
		// Cf, Cs, Co, Zl, Zp); the others accept them. lnd returns the
		// same error for malformed UTF-8, so lnd also sits out those
		// inputs, which every module rejects.
		// TODO: drop this once the others reject them too, see
		// https://github.com/ACINQ/eclair/pull/3329 and
		// https://github.com/ElementsProject/lightning/pull/9398.
		case errors.Is(err, bolt12.ErrInvalidUTF8):
			return bfSkip()
		}
		return bfFail()
	}

	var sb strings.Builder

	// CHAINS. An absent or empty offer_chains means bitcoin mainnet, which
	// is what Eclair and LDK print, so fall back to the same hash here.
	sb.WriteString("CHAINS=")
	var chains [][32]byte
	offer.OfferChains.WhenSomeV(func(rec bolt12.ChainsRecord) {
		chains = rec.Chains
	})
	if len(chains) == 0 {
		chains = [][32]byte{activeChain}
	}
	for i, c := range chains {
		if i > 0 {
			sb.WriteString(";")
		}
		// VERIFY: byte order against Eclair's BlockHash.toString().
		// Eclair typically displays chain/block hashes reversed
		// (big-endian display of a little-endian-stored hash);
		// this writes the raw bytes as-is. Flip with a reversed
		// copy here if a differential run shows a mismatch.
		sb.WriteString(fmt.Sprintf("%x", c))
	}

	// METADATA
	sb.WriteString(";METADATA=")
	offer.OfferMetadata.WhenSomeV(func(metadata []byte) {
		sb.WriteString(fmt.Sprintf("%x", metadata))
	})

	// AMOUNT (only appended if present, matching Eclair)
	offer.OfferAmount.WhenSomeV(func(amount bolt12.TUint64) {
		sb.WriteString(";AMOUNT=")
		sb.WriteString(fmt.Sprintf("%d", uint64(amount)))
	})

	// CURRENCY (only appended if present, matching Eclair)
	offer.OfferCurrency.WhenSomeV(func(currency []byte) {
		sb.WriteString(";CURRENCY=")
		sb.WriteString(fmt.Sprintf("%x", currency))
	})

	// DESCRIPTION
	sb.WriteString(";DESCRIPTION=")
	offer.OfferDescription.WhenSomeV(func(desc []byte) {
		sb.WriteString(fmt.Sprintf("%x", desc))
	})

	// FEATURES
	sb.WriteString(";FEATURES=")
	offer.OfferFeatures.WhenSomeV(func(features lnwire.RawFeatureVector) {
		var buf bytes.Buffer
		if err := features.Encode(&buf); err == nil {
			sb.WriteString(fmt.Sprintf("%x", buf.Bytes()))
		}
	})

	// ABSOLUTE_EXPIRY
	sb.WriteString(";ABSOLUTE_EXPIRY=")
	offer.OfferAbsoluteExpiry.WhenSomeV(func(expiry bolt12.TUint64) {
		sb.WriteString(fmt.Sprintf("%d", uint64(expiry)))
	})

	// PATH_<i>_HOP=<blinded node id> - i indexes the path, every hop in
	// that path is written under the same index (matches Eclair, which
	// increments pathIndex once per BlindedPath, not once per hop).
	offer.OfferPaths.WhenSomeV(func(paths lnwire.BlindedPaths) {
		for i, path := range paths.Paths {
			for _, hop := range path.Hops {
				sb.WriteString(fmt.Sprintf(";PATH_%d_HOP=", i))
				// VERIFY: format against Eclair's PublicKey.toString().
				// This writes the 33-byte compressed pubkey as hex.
				sb.WriteString(
					fmt.Sprintf("%x", hop.BlindedNodeID.SerializeCompressed()),
				)
			}
		}
	})

	// ISSUER
	sb.WriteString(";ISSUER=")
	offer.OfferIssuer.WhenSomeV(func(issuer []byte) {
		sb.WriteString(fmt.Sprintf("%x", issuer))
	})

	// QUANTITY
	sb.WriteString(";QUANTITY=")
	offer.OfferQuantityMax.WhenSomeV(func(qty bolt12.TUint64) {
		sb.WriteString(fmt.Sprintf("%d", uint64(qty)))
	})

	// ISSUER_ID
	sb.WriteString(";ISSUER_ID=")
	offer.OfferIssuerID.WhenSomeV(func(key *btcec.PublicKey) {
		// VERIFY: same compressed-hex assumption as PATH_*_HOP above.
		sb.WriteString(fmt.Sprintf("%x", key.SerializeCompressed()))
	})

	return bfOk(sb.String())
}

//export LndDeserializeInvoice
func LndDeserializeInvoice(cInvoiceStr *C.char) C.bf_result {
	if cInvoiceStr == nil {
		return bfFail()
	}

	runtime.GC()

	// Convert C string to Go string
	invoiceStr := C.GoString(cInvoiceStr)

	network := &chaincfg.MainNetParams

	invoice, err := zpay32.Decode(invoiceStr, network)
	if err != nil {
		return bfFail()
	}

	var sb strings.Builder

	sb.WriteString("HASH=")
	if invoice.PaymentHash != nil {
		sb.WriteString(fmt.Sprintf("%x", *invoice.PaymentHash))
	}

	sb.WriteString(";PAYMENT_SECRET=")
	invoice.PaymentAddr.WhenSome(func(paymentAddr [32]byte) {
		sb.WriteString(fmt.Sprintf("%x", paymentAddr))
	})

	sb.WriteString(";AMOUNT=")
	if invoice.MilliSat != nil {
		// Simulate uint64 overflow behavior for compatibility with all implementations.
		// LND uses milliSatoshis (10^-11 BTC) and does not overflow when handling very large values.
		// However, other implementations like LDK, which use picoBTC (10^-12 BTC), may overflow when parsing
		// extremely large amounts (e.g., >95M BTC). To simulate this behavior, we multiply and divide by 10.
		// This cancels out the value mathematically but mimics the overflow behavior that would occur in those
		// implementations. This is especially relevant for values exceeding Bitcoin’s 21M BTC cap—
		// which should be considered invalid—but must be handled in a consistent way across implementations
		// to avoid parsing errors.
		amountOverflow := (*invoice.MilliSat * 10) / 10
		sb.WriteString(fmt.Sprintf("%d", amountOverflow))
	} else {
		sb.WriteString("0")
	}
	sb.WriteString(";DESCRIPTION=")
	if invoice.Description != nil {
		sb.WriteString(fmt.Sprintf("%x", *invoice.Description))
	}

	sb.WriteString(";METADATA=")
	if invoice.Metadata != nil {
		sb.WriteString(fmt.Sprintf("%x", invoice.Metadata))
	}

	sb.WriteString(";RECIPIENT=")
	if invoice.Destination != nil {
		sb.WriteString(fmt.Sprintf("%x", invoice.Destination.SerializeCompressed()))
	}

	sb.WriteString(";DESCRIPTION_HASH=")
	if invoice.DescriptionHash != nil {
		sb.WriteString(fmt.Sprintf("%x", *invoice.DescriptionHash))
	}

	// Convert expiry from time.Duration to seconds as uint64 to ensure consistent
	// overflow behavior across implementations. LND uses signed int64 for expiry in
	// nanoseconds, while other implementations use uint64.
	sb.WriteString(";EXPIRY=")
	sb.WriteString(fmt.Sprintf("%d", uint64(invoice.Expiry().Nanoseconds())/1000000000))

	sb.WriteString(";TIMESTAMP=")
	sb.WriteString(fmt.Sprintf("%d", invoice.Timestamp.Unix()))

	sb.WriteString(";FALLBACK_ADDRESS=")
	if invoice.FallbackAddr != nil {
		sb.WriteString(invoice.FallbackAddr.String())
	}

	for _, routeHint := range invoice.RouteHints {
		sb.WriteString(";PRIVATE_ROUTE=[")
		for i, hopHint := range routeHint {
			if i == 0 {
				sb.WriteString("(")
			} else {
				sb.WriteString(",(")
			}
			sb.WriteString("NODE_ID=")
			sb.WriteString(fmt.Sprintf("%x", hopHint.NodeID.SerializeCompressed()))
			sb.WriteString(",SHORT_CHANNEL_ID=")
			sb.WriteString(fmt.Sprintf("%d", hopHint.ChannelID))
			sb.WriteString(",FEES=")
			sb.WriteString(fmt.Sprintf("%d", hopHint.FeeBaseMSat))
			sb.WriteString(",CLTV_EXPIRY_DELTA=")
			sb.WriteString(fmt.Sprintf("%d", hopHint.CLTVExpiryDelta))
			sb.WriteString(",PROPORTIONAL_MILLIONTHS=")
			sb.WriteString(fmt.Sprintf("%d", hopHint.FeeProportionalMillionths))
			sb.WriteString(")")
		}
		sb.WriteString("]")
	}

	sb.WriteString(";MIN_CLTV=")
	sb.WriteString(fmt.Sprintf("%d", invoice.MinFinalCLTVExpiry()))

	sb.WriteString(";FEATURES=")
	var buf bytes.Buffer
	if err := invoice.Features.RawFeatureVector.EncodeBase256(&buf); err == nil {
		sb.WriteString(fmt.Sprintf("%x", buf.Bytes()))
	}

	return bfOk(sb.String())
}

//export LndParseP2pLightningMessage
func LndParseP2pLightningMessage(data *C.char, length C.int) C.bf_result {
	buffer := C.GoBytes(unsafe.Pointer(data), length)
	r := bytes.NewReader(buffer)

	message, err := lnwire.ReadMessage(r, 0)
	if err != nil {
		// Skip length validation errors to maintain compatibility with other
		// implementations (e.g., C-Lightning, LND) that don't enforce strict
		// address length checks during decoding.
		if strings.Contains(err.Error(), "bytes into addrBytes") {
			return bfSkip()
		}
		return bfFail()
	}
	sb := strings.Builder{}

	switch message.MsgType() {
	case 1:
		sb.WriteString("MSG_TYPE=warning;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", message.(*lnwire.Warning).ChanID[:]))
		sb.WriteString(";DATA=")
		sb.WriteString(fmt.Sprintf("%x", message.(*lnwire.Warning).Data))
	case 16:
		init := message.(*lnwire.Init)
		// LND doesn't parse the extra `init_tlvs` field
		if init.ExtraData != nil || len(init.CustomRecords) != 0 {
			return bfSkip()
		}
		sb.WriteString("MSG_TYPE=init;FEATURES=")
		// LND safely merges global and local features, whereas other
		// implementations use a bitwise OR operation, so this case is skipped.
		err := init.Features.Merge(init.GlobalFeatures)
		if err != nil {
			return bfSkip()
		}
		var buf bytes.Buffer
		if err := init.Features.EncodeBase256(&buf); err == nil {
			sb.WriteString(fmt.Sprintf("%x", buf.Bytes()))
		}
	case 17:
		sb.WriteString("MSG_TYPE=error;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", message.(*lnwire.Error).ChanID[:]))
		sb.WriteString(";DATA=")
		sb.WriteString(fmt.Sprintf("%x", message.(*lnwire.Error).Data))
	case 18:
		msg := message.(*lnwire.Ping)
		if msg.NumPongBytes > lnwire.MaxPongBytes {
			return bfFail()
		}
		fmt.Fprintf(&sb, "MSG_TYPE=ping;NUM_PONG_BYTES=%d", msg.NumPongBytes)
		fmt.Fprintf(&sb, ";IGNORED=%d", len(msg.PaddingBytes))
	case 19:
		sb.WriteString("MSG_TYPE=pong;IGNORED=")
		sb.WriteString(fmt.Sprintf("%d", len(message.(*lnwire.Pong).PongBytes)))
	case 32:
		openChannel := message.(*lnwire.OpenChannel)

		tlvMap, err := openChannel.ExtraData.ExtractRecords()
		if err != nil {
			return bfFail()
		}
		// LND supports extra even TLVs for simple taproot channels.
		// Since other implementations do not, we return an error to maintain
		// compatibility.
		for key := range tlvMap {
			if key%2 == 0 && key != 0 {
				return bfFail()
			}
		}

		// Both ChannelReserve, FundingAmount and DustLimit may overflow the int64 type
		if openChannel.ChannelReserve < 0 || openChannel.FundingAmount < 0 || openChannel.DustLimit < 0 {
			return bfSkip()
		}
		sb.WriteString("MSG_TYPE=open_channel")
		sb.WriteString(";CHAIN_HASH=")
		sb.WriteString(fmt.Sprintf("%x", openChannel.ChainHash[:]))
		sb.WriteString(";TEMPORARY_CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", openChannel.PendingChannelID[:]))
		sb.WriteString(";FUNDING_SATOSHIS=")
		sb.WriteString(fmt.Sprintf("%d", openChannel.FundingAmount))
		sb.WriteString(";PUSH_MSAT=")
		sb.WriteString(fmt.Sprintf("%d", openChannel.PushAmount))
		sb.WriteString(";DUST_LIMIT_SATOSHIS=")
		sb.WriteString(fmt.Sprintf("%d", openChannel.DustLimit))
		sb.WriteString(";MAX_HTLC_IN_FLIGHT_MSAT=")
		sb.WriteString(fmt.Sprintf("%d", openChannel.MaxValueInFlight))
		sb.WriteString(";CHANNEL_RESERVE_SATOSHIS=")
		sb.WriteString(fmt.Sprintf("%d", openChannel.ChannelReserve))
		sb.WriteString(";HTLC_MINIMUM_MSAT=")
		sb.WriteString(fmt.Sprintf("%d", openChannel.HtlcMinimum))
		sb.WriteString(";FEERATE_PER_KW=")
		sb.WriteString(fmt.Sprintf("%d", openChannel.FeePerKiloWeight))
		sb.WriteString(";TO_SELF_DELAY=")
		sb.WriteString(fmt.Sprintf("%d", openChannel.CsvDelay))
		sb.WriteString(";MAX_ACCEPTED_HTLCS=")
		sb.WriteString(fmt.Sprintf("%d", openChannel.MaxAcceptedHTLCs))
		sb.WriteString(";FUNDING_PUBKEY=")
		sb.WriteString(fmt.Sprintf("%x", openChannel.FundingKey.SerializeCompressed()))
		sb.WriteString(";REVOCATION_BASEPOINT=")
		sb.WriteString(fmt.Sprintf("%x", openChannel.RevocationPoint.SerializeCompressed()))
		sb.WriteString(";PAYMENT_BASEPOINT=")
		sb.WriteString(fmt.Sprintf("%x", openChannel.PaymentPoint.SerializeCompressed()))
		sb.WriteString(";DELAYED_PAYMENT_BASEPOINT=")
		sb.WriteString(fmt.Sprintf("%x", openChannel.DelayedPaymentPoint.SerializeCompressed()))
		sb.WriteString(";HTLC_BASEPOINT=")
		sb.WriteString(fmt.Sprintf("%x", openChannel.HtlcPoint.SerializeCompressed()))
		sb.WriteString(";FIRST_PER_COMMITMENT_POINT=")
		sb.WriteString(fmt.Sprintf("%x", openChannel.FirstCommitmentPoint.SerializeCompressed()))
		sb.WriteString(";CHANNEL_FLAGS=")
		sb.WriteString(fmt.Sprintf("%x", openChannel.ChannelFlags))

		if openChannel.UpfrontShutdownScript != nil {
			sb.WriteString(";UPFRONT_SHUTDOWN_SCRIPT=")
			sb.WriteString(fmt.Sprintf("%x", openChannel.UpfrontShutdownScript))
		}

		if openChannel.ChannelType != nil {
			sb.WriteString(";CHANNEL_TYPE=")
			var channelTypeBuf bytes.Buffer
			channelType := lnwire.RawFeatureVector(*openChannel.ChannelType)
			if err := channelType.EncodeBase256(&channelTypeBuf); err == nil {
				sb.WriteString(fmt.Sprintf("%x", channelTypeBuf.Bytes()))
			}
		}
	case 34:
		fc := message.(*lnwire.FundingCreated)
		// LND doesn't check the signature when parsing the message,
		// but we do, otherwise the fuzzer will crash all the time.
		_, err := fc.CommitSig.ToSignature()
		if err != nil {
			return bfFail()
		}

		// Skip messages that have extra data. (more than 132 bytes)
		// Since rust-lightning returns an error for messages that are too big.
		if fc.ExtraData != nil {
			return bfSkip()
		}
		sb.WriteString("MSG_TYPE=funding_created;TEMPORARY_CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", fc.PendingChannelID))
		sb.WriteString(";FUNDING_TXID=")
		sb.WriteString(fc.FundingPoint.Hash.String())
		sb.WriteString(";FUNDING_OUTPUT_INDEX=")
		sb.WriteString(fmt.Sprintf("%d", fc.FundingPoint.Index))
		sb.WriteString(";SIGNATURE=")
		sb.WriteString(fmt.Sprintf("%x", fc.CommitSig.ToSignatureBytes()))
	case 35:
		fs := message.(*lnwire.FundingSigned)
		_, err := fs.CommitSig.ToSignature()
		if err != nil {
			return bfFail()
		}
		// If there is any extra data (a message with more than 98 bytes) we will
		// skip the message, because rust-lightning will return an error for
		// messages that are too big.
		if fs.ExtraData != nil {
			return bfSkip()
		}
		sb.WriteString("MSG_TYPE=funding_signed;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", fs.ChanID[:]))
		sb.WriteString(";SIGNATURE=")
		sb.WriteString(fmt.Sprintf("%x", fs.CommitSig.ToSignatureBytes()))
	case 36:
		channelReadyMsg := message.(*lnwire.ChannelReady)
		tlvMap, err := channelReadyMsg.ExtraData.ExtractRecords()
		if err != nil {
			return bfFail()
		}
		// LND supports extra even TLVs for simple taproot channels and gossip v2.
		// Since other implementations do not, we return an error to maintain
		// compatibility.
		for key := range tlvMap {
			if key%2 == 0 {
				return bfFail()
			}
		}
		sb.WriteString("MSG_TYPE=channel_ready;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", channelReadyMsg.ChanID[:]))
		sb.WriteString(";POINT=")
		sb.WriteString(fmt.Sprintf("%x", channelReadyMsg.NextPerCommitmentPoint.SerializeCompressed()))
		if channelReadyMsg.AliasScid != nil {
			sb.WriteString(";ALIAS=")
			sb.WriteString(fmt.Sprintf("%d", channelReadyMsg.AliasScid.ToUint64()))
		}
	case 38:
		messageShutdown := message.(*lnwire.Shutdown)
		if messageShutdown.ExtraData != nil || messageShutdown.CustomRecords != nil || messageShutdown.ShutdownNonce.IsSome() {
			return bfSkip()
		}
		sb.WriteString("MSG_TYPE=shutdown;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", messageShutdown.ChannelID[:]))
		sb.WriteString(";SCRIPTPUBKEY=")
		sb.WriteString(fmt.Sprintf("%x", messageShutdown.Address))
	case 39:
		messageClosingSigned := message.(*lnwire.ClosingSigned)

		// LND actually doesn't check the signature when parsing the message,
		// but we do, otherwise the fuzzer will crash all the time.
		_, err := messageClosingSigned.Signature.ToSignature()
		if err != nil {
			return bfFail()
		}
		// FeeSatoshis should be u64 but it's i64 in LND
		if messageClosingSigned.FeeSatoshis < 0 {
			return bfSkip()
		}
		// If there is any extra data skip.
		if messageClosingSigned.ExtraData != nil {
			return bfSkip()
		}
		sb.WriteString("MSG_TYPE=closing_signed;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", messageClosingSigned.ChannelID[:]))
		sb.WriteString(";FEE_SATOSHIS=")
		sb.WriteString(fmt.Sprintf("%d", messageClosingSigned.FeeSatoshis))
		sb.WriteString(";SIGNATURE=")
		sb.WriteString(fmt.Sprintf("%x", messageClosingSigned.Signature.ToSignatureBytes()))
	case 40:
		messageClosingComplete := message.(*lnwire.ClosingComplete)
		// FeeSatoshis should be u64 but it's i64 in LND
		if messageClosingComplete.FeeSatoshis < 0 {
			return bfSkip()
		}
		sb.WriteString("MSG_TYPE=closing_complete;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", messageClosingComplete.ChannelID[:]))
		sb.WriteString(";CLOSER_SCRIPTPUBKEY=")
		sb.WriteString(fmt.Sprintf("%x", messageClosingComplete.CloserScript))
		sb.WriteString(";CLOSEE_SCRIPTPUBKEY=")
		sb.WriteString(fmt.Sprintf("%x", messageClosingComplete.CloseeScript))
		sb.WriteString(";FEE_SATOSHIS=")
		sb.WriteString(fmt.Sprintf("%d", messageClosingComplete.FeeSatoshis))
		sb.WriteString(";LOCKTIME=")
		sb.WriteString(fmt.Sprintf("%d", messageClosingComplete.LockTime))

		// LND actually doesn't check the signature when parsing the message,
		// but we do, otherwise the fuzzer will crash all the time.
		if messageClosingComplete.ClosingSigs.CloserAndClosee.IsSome() {
			sig := messageClosingComplete.ClosingSigs.CloserAndClosee.UnsafeFromSome().Val
			_, err := sig.ToSignature()
			if err != nil {
				return bfFail()
			}

			sb.WriteString(";CLOSER_AND_CLOSEE_OUTPUTS_SIG=")
			sb.WriteString(fmt.Sprintf("%x", sig.ToSignatureBytes()))
		}

		if messageClosingComplete.ClosingSigs.CloserNoClosee.IsSome() {
			sig := messageClosingComplete.ClosingSigs.CloserNoClosee.UnsafeFromSome().Val
			_, err := sig.ToSignature()
			if err != nil {
				return bfFail()
			}

			sb.WriteString(";CLOSER_OUTPUT_SIG=")
			sb.WriteString(fmt.Sprintf("%x", sig.ToSignatureBytes()))
		}

		if messageClosingComplete.ClosingSigs.NoCloserClosee.IsSome() {
			sig := messageClosingComplete.ClosingSigs.NoCloserClosee.UnsafeFromSome().Val
			_, err := sig.ToSignature()
			if err != nil {
				return bfFail()
			}

			sb.WriteString(";CLOSEE_OUTPUT_SIG=")
			sb.WriteString(fmt.Sprintf("%x", sig.ToSignatureBytes()))
		}

		tlvMap, err := messageClosingComplete.ExtraData.ExtractRecords()
		if err != nil {
			return bfFail()
		}
		// LND supports extra even TLVs for simple taproot channels and gossip v2.
		// Since other implementations do not, we return an error to maintain
		// compatibility.
		for key := range tlvMap {
			if key%2 == 0 && key != 2 {
				return bfFail()
			}
		}
	case 128:
		messageUpdateAddHTLC := message.(*lnwire.UpdateAddHTLC)

		var onion sphinx.OnionPacket
		err := onion.Decode(bytes.NewReader(messageUpdateAddHTLC.OnionBlob[:]))
		if err != nil {
			return bfFail()
		}

		tlvMap, err := messageUpdateAddHTLC.ExtraData.ExtractRecords()
		if err != nil {
			return bfFail()
		}
		// LND doesn't reject even length TLVs, even if the spec says they should be
		// rejected. So we'll return an error.
		for key := range tlvMap {
			if key%2 == 0 {
				return bfFail()
			}
		}

		sb.WriteString("MSG_TYPE=update_add_htlc;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", messageUpdateAddHTLC.ChanID[:]))
		sb.WriteString(";ID=")
		sb.WriteString(fmt.Sprintf("%d", messageUpdateAddHTLC.ID))
		sb.WriteString(";AMOUNT=")
		sb.WriteString(fmt.Sprintf("%d", messageUpdateAddHTLC.Amount))
		sb.WriteString(";PAYMENT_HASH=")
		sb.WriteString(fmt.Sprintf("%x", messageUpdateAddHTLC.PaymentHash[:]))
		sb.WriteString(";EXPIRY=")
		sb.WriteString(fmt.Sprintf("%d", messageUpdateAddHTLC.Expiry))
		sb.WriteString(";ONION_ROUTING_PACKET=[VERSION=")
		sb.WriteString(fmt.Sprintf("%d", onion.Version))
		sb.WriteString(";PUBLIC_KEY=")
		sb.WriteString(fmt.Sprintf("%x", onion.EphemeralKey.SerializeCompressed()))
		sb.WriteString(";HOP_DATA=")
		sb.WriteString(fmt.Sprintf("%x", onion.RoutingInfo))
		sb.WriteString(";HMAC=")
		sb.WriteString(fmt.Sprintf("%x", onion.HeaderMAC))
		sb.WriteString("]")

		if messageUpdateAddHTLC.BlindingPoint.IsSome() {
			blindingPoint := messageUpdateAddHTLC.BlindingPoint.UnsafeFromSome().Val
			sb.WriteString(";BLINDED_PATH=")
			sb.WriteString(fmt.Sprintf("%x", blindingPoint.SerializeCompressed()))
		}

	case 130:
		messageUpdateFulfillHTLC := message.(*lnwire.UpdateFulfillHTLC)

		// TODO: When LND supports the attribution_data field, we should add it
		// to the final output.
		// https://github.com/lightningnetwork/lnd/pull/9888
		if messageUpdateFulfillHTLC.ExtraData != nil {
			return bfSkip()
		}

		sb.WriteString("MSG_TYPE=update_fulfill_htlc;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", messageUpdateFulfillHTLC.ChanID[:]))
		sb.WriteString(";ID=")
		sb.WriteString(fmt.Sprintf("%d", messageUpdateFulfillHTLC.ID))
		sb.WriteString(";PAYMENT_PREIMAGE=")
		sb.WriteString(fmt.Sprintf("%x", messageUpdateFulfillHTLC.PaymentPreimage[:]))

	case 131:
		messageUpdateFailHTLC := message.(*lnwire.UpdateFailHTLC)

		// TODO: When LND supports the attribution_data field, we should add it
		// to the final output.
		// https://github.com/lightningnetwork/lnd/pull/9888
		if len(messageUpdateFailHTLC.ExtraData) > 0 {
			return bfSkip()
		}

		sb.WriteString("MSG_TYPE=update_fail_htlc;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", messageUpdateFailHTLC.ChanID[:]))
		sb.WriteString(";ID=")
		sb.WriteString(fmt.Sprintf("%d", messageUpdateFailHTLC.ID))
		sb.WriteString(";REASON=")
		sb.WriteString(fmt.Sprintf("%x", messageUpdateFailHTLC.Reason[:]))

	case 135:
		messageUpdateFaiMalformedlHTLC := message.(*lnwire.UpdateFailMalformedHTLC)

		if len(messageUpdateFaiMalformedlHTLC.ExtraData) > 0 {
			return bfSkip()
		}

		sb.WriteString("MSG_TYPE=update_fail_malformed_htlc;CHANNEL_ID=")
		sb.WriteString(fmt.Sprintf("%x", messageUpdateFaiMalformedlHTLC.ChanID[:]))
		sb.WriteString(";ID=")
		sb.WriteString(fmt.Sprintf("%d", messageUpdateFaiMalformedlHTLC.ID))
		// TODO: Uncomment when rust-lightning exports public API for sha256 of onion
		// sb.WriteString(";SHA256_OF_ONION=")
		// sb.WriteString(fmt.Sprintf("%x", messageUpdateFaiMalformedlHTLC.ShaOnionBlob[:]))
		sb.WriteString(";FAILURE_CODE=")
		sb.WriteString(fmt.Sprintf("%d", messageUpdateFaiMalformedlHTLC.FailureCode))
	}

	return bfOk(sb.String())
}

// NoOpReplayLog is a replay log that does nothing, for use in fuzzing.
type NoOpReplayLog struct{}

func (n *NoOpReplayLog) Start() error                           { return nil }
func (n *NoOpReplayLog) Stop() error                            { return nil }
func (n *NoOpReplayLog) Get(*sphinx.HashPrefix) (uint32, error) { return 0, nil }
func (n *NoOpReplayLog) Put(*sphinx.HashPrefix, uint32) error   { return nil }
func (n *NoOpReplayLog) Delete(*sphinx.HashPrefix) error        { return nil }
func (n *NoOpReplayLog) PutBatch(*sphinx.Batch) (*sphinx.ReplaySet, error) {
	return sphinx.NewReplaySet(), nil
}

// A compile time asserting *NoOpReplayLog implements the RelayLog interface.
var _ sphinx.ReplayLog = (*NoOpReplayLog)(nil)

//export LndDecodeOnion
func LndDecodeOnion(data *C.char, length C.int) C.bf_result {
	buffer := C.GoBytes(unsafe.Pointer(data), length)
	if len(buffer) < 32 {
		return bfFail()
	}
	priv, _ := btcec.PrivKeyFromBytes(buffer[:32])

	// A BOLT 4 onion packet is always 1366 bytes; trailing bytes must be
	// ignored rather than passed to onion.Decode (which reads until EOF).
	const maxOnionSize = 1366
	packet := buffer[32:]
	if len(packet) > maxOnionSize {
		packet = packet[:maxOnionSize]
	}

	r := bytes.NewReader(packet)

	var onion sphinx.OnionPacket
	err := onion.Decode(r)
	if err != nil {
		return bfFail()
	}

	keychain := &keychain.PrivKeyECDH{PrivKey: priv}
	associateData := []byte{}
	incomingCltv := uint32(0)

	router := sphinx.NewRouter(keychain, &NoOpReplayLog{})
	processedPacket, err := router.ProcessOnionPacket(&onion, associateData, incomingCltv)
	if err != nil {
		return bfFail()
	}

	// lnd still decodes the pre-TLV legacy hop payload (a leading 0x00 byte),
	// which BOLT 4 reserves and CLN and LDK reject.
	if processedPacket.Payload.Type == sphinx.PayloadLegacy {
		return bfSkip()
	}

	// btcec reduces a private key >= N modulo N and accepts zero, while CLN
	// and LDK reject both.
	var keyScalar btcec.ModNScalar
	if keyScalar.SetByteSlice(buffer[:32]) || keyScalar.IsZero() {
		return bfSkip()
	}

	var sb strings.Builder

	// TLV onion payload
	if processedPacket.Payload.Type == sphinx.PayloadTLV {
		payload, parsed, err := hop.ParseTLVPayload(bytes.NewReader(processedPacket.Payload.Payload))
		if err != nil {
			return bfFail()
		}
		err = hop.ValidateTLVPayload(parsed, processedPacket.Action == sphinx.ExitNode, false)
		if err != nil {
			// We will skip this error for now to avoid crashing the fuzzer, since the Core Lightning does not perform this check.
			if err.Error() == "onion payload for intermediate hop included record with type 8" {
				return bfSkip()
			}
			return bfFail()
		}

		for tlvType := range parsed {
			allowed := map[tlv.Type]bool{
				2: true, 4: true, 6: true, 8: true,
				10: true, 12: true, 16: true, 18: true, 5482373484: true,
			}

			// We will skip parsing any unknown even TLV types because LND doesn't
			// return an error for them.
			if tlvType%2 == 0 && !allowed[tlvType] {
				return bfSkip()
			}
		}

		// TODO: Try to decrypt the route blinding encrypted data for now let skip
		if payload.EncryptedData() != nil {
			return bfSkip()
		}
		sb.WriteString(fmt.Sprintf("AMT_TO_FORWARD=%d", payload.FwdInfo.AmountToForward))
		if processedPacket.Action == sphinx.MoreHops {
			sb.WriteString(fmt.Sprintf(";SHORT_CHANNEL_ID=%d", payload.FwdInfo.NextHop.UnwrapLeftOr(lnwire.ShortChannelID{}).ToUint64()))
		}
		sb.WriteString(fmt.Sprintf(";OUTGOING_CLTV_VALUE=%d", payload.FwdInfo.OutgoingCLTV))

		if payload.CustomRecords().IsKeysend() {
			preimage, err := lntypes.MakePreimage(payload.CustomRecords()[record.KeySendType])
			if err != nil {
				return bfFail()
			}
			if processedPacket.Action == sphinx.ExitNode {
				sb.WriteString(";KEYSEND_PREIMAGE=" + preimage.String())
			}
		}

		if payload.MPP != nil {
			sb.WriteString(";PAYMENT_SECRET=")
			sb.WriteString(fmt.Sprintf("%x", payload.MPP.PaymentAddr()))
			sb.WriteString(";TOTAL_MSAT=")
			sb.WriteString(fmt.Sprintf("%d", payload.MPP.TotalMsat()))
		}

		if payload.Metadata() != nil {
			sb.WriteString(";PAYMENT_METADATA=")
			sb.WriteString(fmt.Sprintf("%x", payload.Metadata()))
		}

		if payload.TotalAmtMsat() != 0 {
			sb.WriteString(";BLINDED_TOTAL_AMOUNT_MSAT=")
			sb.WriteString(fmt.Sprintf("%d", payload.TotalAmtMsat()))
		}

	}

	if processedPacket.Action == sphinx.MoreHops {
		nextPacket := processedPacket.NextPacket
		sb.WriteString(";NEXT_HMAC=")
		sb.WriteString(fmt.Sprintf("%x", nextPacket.HeaderMAC[:]))
		sb.WriteString(";NEXT_VERSION=")
		sb.WriteString(fmt.Sprintf("%d", nextPacket.Version))
		sb.WriteString(";NEXT_PUBLIC_KEY=")
		sb.WriteString(fmt.Sprintf("%x", nextPacket.EphemeralKey.SerializeCompressed()))
		sb.WriteString(";NEXT_HOP_PAYLOADS=")
		sb.WriteString(fmt.Sprintf("%x", nextPacket.RoutingInfo))
	}

	return bfOk(sb.String())
}

func main() {}

// shachainMaxIndex is the BOLT3 index of the first per-commitment secret.
const shachainMaxIndex = (1 << 48) - 1

// shachainHeight turns a shachain op's 6-byte big-endian BOLT3 index into the
// commitment height lnd's store and producer take.
func shachainHeight(index []byte) uint64 {
	var be [8]byte
	copy(be[2:], index)
	return shachainMaxIndex - binary.BigEndian.Uint64(be[:])
}

// LndShachain runs shachain ops (see BaseModule::shachain in basemodule.h)
// against lnd's BOLT3 per-commitment secret store.
//
//export LndShachain
func LndShachain(data *C.char, length C.int) C.bf_result {
	ops := C.GoBytes(unsafe.Pointer(data), length)
	store := shachain.NewRevocationStore()
	var results []string
	for len(ops) > 0 {
		switch ops[0] {
		case 0:
			var hash chainhash.Hash
			copy(hash[:], ops[1:33])
			if store.AddNextEntry(&hash) != nil {
				results = append(results, "ERR")
			} else {
				results = append(results, "OK")
			}
			ops = ops[33:]
		case 1:
			secret, err := store.LookUp(shachainHeight(ops[1:7]))
			if err != nil {
				results = append(results, "NONE")
			} else {
				results = append(results, hex.EncodeToString(secret[:]))
			}
			ops = ops[7:]
		case 2:
			// Through bytes, the way the channel state persists the store.
			var stored bytes.Buffer
			if err := store.Encode(&stored); err != nil {
				panic(err)
			}
			restored, err := shachain.NewRevocationStoreFromBytes(&stored)
			if err != nil {
				results = append(results, "ERR")
			} else {
				store = restored
				results = append(results, "OK")
			}
			ops = ops[1:]
		case 3:
			var seed chainhash.Hash
			copy(seed[:], ops[1:33])
			producer := shachain.NewRevocationProducer(seed)
			secret, err := producer.AtIndex(shachainHeight(ops[33:39]))
			if err != nil {
				results = append(results, "ERR")
			} else {
				results = append(results, hex.EncodeToString(secret[:]))
			}
			ops = ops[39:]
		default:
			panic("the driver passes only whole ops")
		}
	}
	return bfOk(strings.Join(results, ";"))
}
