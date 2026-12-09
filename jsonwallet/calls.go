package jsonwallet

import (
	"context"

	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/bsv-blockchain/go-sdk/wallet"
)

// The calls below complete wallet.Interface over the SDK's JSON client. The
// originator a caller passes is not used: the one given to Dial is sent on
// every call, as the wallet's permissions are kept by it.

// CreateAction is the BRC-100 call of that name.
func (c *client) CreateAction(ctx context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	// An action that was made answers a transaction, its id, one to sign,
	// or what became of the ones sent with it.
	return filled("createAction", func(r *wallet.CreateActionResult) bool {
		return r.Txid != (chainhash.Hash{}) || len(r.Tx) > 0 || r.SignableTransaction != nil || len(r.SendWithResults) > 0 || len(r.NoSendChange) > 0
	})(c.j.CreateAction(ctx, args))
}

// SignAction is the BRC-100 call of that name.
func (c *client) SignAction(ctx context.Context, args wallet.SignActionArgs, _ string) (*wallet.SignActionResult, error) {
	return filled("signAction", func(r *wallet.SignActionResult) bool {
		return r.Txid != (chainhash.Hash{}) || len(r.Tx) > 0 || len(r.SendWithResults) > 0
	})(c.j.SignAction(ctx, &args))
}

// AbortAction is the BRC-100 call of that name.
func (c *client) AbortAction(ctx context.Context, args wallet.AbortActionArgs, _ string) (*wallet.AbortActionResult, error) {
	return answer(c.j.AbortAction(ctx, args))
}

// ListActions is the BRC-100 call of that name.
func (c *client) ListActions(ctx context.Context, args wallet.ListActionsArgs, _ string) (*wallet.ListActionsResult, error) {
	return answer(c.j.ListActions(ctx, args))
}

// InternalizeAction is the BRC-100 call of that name.
func (c *client) InternalizeAction(ctx context.Context, args wallet.InternalizeActionArgs, _ string) (*wallet.InternalizeActionResult, error) {
	// The one member is "accepted", and the interface defines it as true:
	// an answer without it, or with false, is no acceptance.
	return filled("internalizeAction", func(r *wallet.InternalizeActionResult) bool { return r.Accepted })(c.j.InternalizeAction(ctx, args))
}

// ListOutputs is the BRC-100 call of that name.
func (c *client) ListOutputs(ctx context.Context, args wallet.ListOutputsArgs, _ string) (*wallet.ListOutputsResult, error) {
	// A TypeScript wallet validates the mode and takes no empty one.
	if args.TagQueryMode == "" {
		args.TagQueryMode = wallet.QueryModeAny
	}
	if args.Tags == nil {
		args.Tags = []string{}
	}
	return answer(c.j.ListOutputs(ctx, args))
}

// RelinquishOutput is the BRC-100 call of that name.
func (c *client) RelinquishOutput(ctx context.Context, args wallet.RelinquishOutputArgs, _ string) (*wallet.RelinquishOutputResult, error) {
	return answer(c.j.RelinquishOutput(ctx, &args))
}

// GetPublicKey is the BRC-100 call of that name.
func (c *client) GetPublicKey(ctx context.Context, args wallet.GetPublicKeyArgs, _ string) (*wallet.GetPublicKeyResult, error) {
	return filled("getPublicKey", func(r *wallet.GetPublicKeyResult) bool { return r.PublicKey != nil })(c.j.GetPublicKey(ctx, args))
}

// RevealCounterpartyKeyLinkage is the BRC-100 call of that name.
func (c *client) RevealCounterpartyKeyLinkage(ctx context.Context, args wallet.RevealCounterpartyKeyLinkageArgs, _ string) (*wallet.RevealCounterpartyKeyLinkageResult, error) {
	return answer(c.j.RevealCounterpartyKeyLinkage(ctx, args))
}

// RevealSpecificKeyLinkage is the BRC-100 call of that name.
func (c *client) RevealSpecificKeyLinkage(ctx context.Context, args wallet.RevealSpecificKeyLinkageArgs, _ string) (*wallet.RevealSpecificKeyLinkageResult, error) {
	return answer(c.j.RevealSpecificKeyLinkage(ctx, args))
}

// Encrypt is the BRC-100 call of that name.
func (c *client) Encrypt(ctx context.Context, args wallet.EncryptArgs, _ string) (*wallet.EncryptResult, error) {
	return filled("encrypt", func(r *wallet.EncryptResult) bool { return len(r.Ciphertext) > 0 })(c.j.Encrypt(ctx, args))
}

// Decrypt is the BRC-100 call of that name.
func (c *client) Decrypt(ctx context.Context, args wallet.DecryptArgs, _ string) (*wallet.DecryptResult, error) {
	return answer(c.j.Decrypt(ctx, args))
}

// CreateHMAC is the BRC-100 call of that name.
func (c *client) CreateHMAC(ctx context.Context, args wallet.CreateHMACArgs, _ string) (*wallet.CreateHMACResult, error) {
	// An absent hmac decodes as 32 zero bytes, which no key gives.
	return filled("createHmac", func(r *wallet.CreateHMACResult) bool { return r.HMAC != [32]byte{} })(c.j.CreateHMAC(ctx, args))
}

// VerifyHMAC is the BRC-100 call of that name.
func (c *client) VerifyHMAC(ctx context.Context, args wallet.VerifyHMACArgs, _ string) (*wallet.VerifyHMACResult, error) {
	return answer(c.j.VerifyHMAC(ctx, args))
}

// CreateSignature is the BRC-100 call of that name.
func (c *client) CreateSignature(ctx context.Context, args wallet.CreateSignatureArgs, _ string) (*wallet.CreateSignatureResult, error) {
	// The SDK decodes an absent signature as one with no R and no S.
	return filled("createSignature", func(r *wallet.CreateSignatureResult) bool {
		return r.Signature != nil && r.Signature.R != nil && r.Signature.S != nil
	})(c.j.CreateSignature(ctx, args))
}

// VerifySignature is the BRC-100 call of that name.
func (c *client) VerifySignature(ctx context.Context, args wallet.VerifySignatureArgs, _ string) (*wallet.VerifySignatureResult, error) {
	return answer(c.j.VerifySignature(ctx, args))
}

// AcquireCertificate is the BRC-100 call of that name.
func (c *client) AcquireCertificate(ctx context.Context, args wallet.AcquireCertificateArgs, _ string) (*wallet.Certificate, error) {
	return answer(c.j.AcquireCertificate(ctx, &args))
}

// ListCertificates is the BRC-100 call of that name.
func (c *client) ListCertificates(ctx context.Context, args wallet.ListCertificatesArgs, _ string) (*wallet.ListCertificatesResult, error) {
	return answer(c.j.ListCertificates(ctx, args))
}

// ProveCertificate is the BRC-100 call of that name.
func (c *client) ProveCertificate(ctx context.Context, args wallet.ProveCertificateArgs, _ string) (*wallet.ProveCertificateResult, error) {
	return answer(c.j.ProveCertificate(ctx, &args))
}

// RelinquishCertificate is the BRC-100 call of that name.
func (c *client) RelinquishCertificate(ctx context.Context, args wallet.RelinquishCertificateArgs, _ string) (*wallet.RelinquishCertificateResult, error) {
	return answer(c.j.RelinquishCertificate(ctx, &args))
}

// DiscoverByIdentityKey is the BRC-100 call of that name.
func (c *client) DiscoverByIdentityKey(ctx context.Context, args wallet.DiscoverByIdentityKeyArgs, _ string) (*wallet.DiscoverCertificatesResult, error) {
	return answer(c.j.DiscoverByIdentityKey(ctx, &args))
}

// DiscoverByAttributes is the BRC-100 call of that name.
func (c *client) DiscoverByAttributes(ctx context.Context, args wallet.DiscoverByAttributesArgs, _ string) (*wallet.DiscoverCertificatesResult, error) {
	return answer(c.j.DiscoverByAttributes(ctx, args))
}

// IsAuthenticated is the BRC-100 call of that name.
func (c *client) IsAuthenticated(ctx context.Context, args any, _ string) (*wallet.AuthenticatedResult, error) {
	return answer(c.j.IsAuthenticated(ctx, args))
}

// WaitForAuthentication is the BRC-100 call of that name.
func (c *client) WaitForAuthentication(ctx context.Context, args any, _ string) (*wallet.AuthenticatedResult, error) {
	return answer(c.j.WaitForAuthentication(ctx, args))
}

// GetHeight is the BRC-100 call of that name.
func (c *client) GetHeight(ctx context.Context, args any, _ string) (*wallet.GetHeightResult, error) {
	return answer(c.j.GetHeight(ctx, args))
}

// GetHeaderForHeight is the BRC-100 call of that name.
func (c *client) GetHeaderForHeight(ctx context.Context, args wallet.GetHeaderArgs, _ string) (*wallet.GetHeaderResult, error) {
	return answer(c.j.GetHeaderForHeight(ctx, args))
}

// GetNetwork is the BRC-100 call of that name.
func (c *client) GetNetwork(ctx context.Context, args any, _ string) (*wallet.GetNetworkResult, error) {
	return answer(c.j.GetNetwork(ctx, args))
}

// GetVersion is the BRC-100 call of that name.
func (c *client) GetVersion(ctx context.Context, args any, _ string) (*wallet.GetVersionResult, error) {
	return answer(c.j.GetVersion(ctx, args))
}
