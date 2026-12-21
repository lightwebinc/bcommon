package wirewallet

import (
	"context"

	"github.com/bsv-blockchain/go-sdk/wallet"
)

// reached is the wallet Serve answers for, noting whether the processor
// reached it: an error before any wallet method ran is the processor's (a
// request it could not read); one after is the wallet's own answer. One is
// made per request, so the flag needs no lock.
type reached struct {
	w       wallet.Interface
	entered bool
}

var _ wallet.Interface = (*reached)(nil)

func (x *reached) GetPublicKey(ctx context.Context, args wallet.GetPublicKeyArgs, originator string) (*wallet.GetPublicKeyResult, error) {
	x.entered = true
	return x.w.GetPublicKey(ctx, args, originator)
}

func (x *reached) Encrypt(ctx context.Context, args wallet.EncryptArgs, originator string) (*wallet.EncryptResult, error) {
	x.entered = true
	return x.w.Encrypt(ctx, args, originator)
}

func (x *reached) Decrypt(ctx context.Context, args wallet.DecryptArgs, originator string) (*wallet.DecryptResult, error) {
	x.entered = true
	return x.w.Decrypt(ctx, args, originator)
}

func (x *reached) CreateHMAC(ctx context.Context, args wallet.CreateHMACArgs, originator string) (*wallet.CreateHMACResult, error) {
	x.entered = true
	return x.w.CreateHMAC(ctx, args, originator)
}

func (x *reached) VerifyHMAC(ctx context.Context, args wallet.VerifyHMACArgs, originator string) (*wallet.VerifyHMACResult, error) {
	x.entered = true
	return x.w.VerifyHMAC(ctx, args, originator)
}

func (x *reached) CreateSignature(ctx context.Context, args wallet.CreateSignatureArgs, originator string) (*wallet.CreateSignatureResult, error) {
	x.entered = true
	return x.w.CreateSignature(ctx, args, originator)
}

func (x *reached) VerifySignature(ctx context.Context, args wallet.VerifySignatureArgs, originator string) (*wallet.VerifySignatureResult, error) {
	x.entered = true
	return x.w.VerifySignature(ctx, args, originator)
}

func (x *reached) AcquireCertificate(ctx context.Context, args wallet.AcquireCertificateArgs, originator string) (*wallet.Certificate, error) {
	x.entered = true
	return x.w.AcquireCertificate(ctx, args, originator)
}

func (x *reached) ListCertificates(ctx context.Context, args wallet.ListCertificatesArgs, originator string) (*wallet.ListCertificatesResult, error) {
	x.entered = true
	return x.w.ListCertificates(ctx, args, originator)
}

func (x *reached) ProveCertificate(ctx context.Context, args wallet.ProveCertificateArgs, originator string) (*wallet.ProveCertificateResult, error) {
	x.entered = true
	return x.w.ProveCertificate(ctx, args, originator)
}

func (x *reached) RelinquishCertificate(ctx context.Context, args wallet.RelinquishCertificateArgs, originator string) (*wallet.RelinquishCertificateResult, error) {
	x.entered = true
	return x.w.RelinquishCertificate(ctx, args, originator)
}

func (x *reached) CreateAction(ctx context.Context, args wallet.CreateActionArgs, originator string) (*wallet.CreateActionResult, error) {
	x.entered = true
	return x.w.CreateAction(ctx, args, originator)
}

func (x *reached) SignAction(ctx context.Context, args wallet.SignActionArgs, originator string) (*wallet.SignActionResult, error) {
	x.entered = true
	return x.w.SignAction(ctx, args, originator)
}

func (x *reached) AbortAction(ctx context.Context, args wallet.AbortActionArgs, originator string) (*wallet.AbortActionResult, error) {
	x.entered = true
	return x.w.AbortAction(ctx, args, originator)
}

func (x *reached) ListActions(ctx context.Context, args wallet.ListActionsArgs, originator string) (*wallet.ListActionsResult, error) {
	x.entered = true
	return x.w.ListActions(ctx, args, originator)
}

func (x *reached) InternalizeAction(ctx context.Context, args wallet.InternalizeActionArgs, originator string) (*wallet.InternalizeActionResult, error) {
	x.entered = true
	return x.w.InternalizeAction(ctx, args, originator)
}

func (x *reached) ListOutputs(ctx context.Context, args wallet.ListOutputsArgs, originator string) (*wallet.ListOutputsResult, error) {
	x.entered = true
	return x.w.ListOutputs(ctx, args, originator)
}

func (x *reached) RelinquishOutput(ctx context.Context, args wallet.RelinquishOutputArgs, originator string) (*wallet.RelinquishOutputResult, error) {
	x.entered = true
	return x.w.RelinquishOutput(ctx, args, originator)
}

func (x *reached) RevealCounterpartyKeyLinkage(ctx context.Context, args wallet.RevealCounterpartyKeyLinkageArgs, originator string) (*wallet.RevealCounterpartyKeyLinkageResult, error) {
	x.entered = true
	return x.w.RevealCounterpartyKeyLinkage(ctx, args, originator)
}

func (x *reached) RevealSpecificKeyLinkage(ctx context.Context, args wallet.RevealSpecificKeyLinkageArgs, originator string) (*wallet.RevealSpecificKeyLinkageResult, error) {
	x.entered = true
	return x.w.RevealSpecificKeyLinkage(ctx, args, originator)
}

func (x *reached) DiscoverByIdentityKey(ctx context.Context, args wallet.DiscoverByIdentityKeyArgs, originator string) (*wallet.DiscoverCertificatesResult, error) {
	x.entered = true
	return x.w.DiscoverByIdentityKey(ctx, args, originator)
}

func (x *reached) DiscoverByAttributes(ctx context.Context, args wallet.DiscoverByAttributesArgs, originator string) (*wallet.DiscoverCertificatesResult, error) {
	x.entered = true
	return x.w.DiscoverByAttributes(ctx, args, originator)
}

func (x *reached) IsAuthenticated(ctx context.Context, args any, originator string) (*wallet.AuthenticatedResult, error) {
	x.entered = true
	return x.w.IsAuthenticated(ctx, args, originator)
}

func (x *reached) WaitForAuthentication(ctx context.Context, args any, originator string) (*wallet.AuthenticatedResult, error) {
	x.entered = true
	return x.w.WaitForAuthentication(ctx, args, originator)
}

func (x *reached) GetHeight(ctx context.Context, args any, originator string) (*wallet.GetHeightResult, error) {
	x.entered = true
	return x.w.GetHeight(ctx, args, originator)
}

func (x *reached) GetHeaderForHeight(ctx context.Context, args wallet.GetHeaderArgs, originator string) (*wallet.GetHeaderResult, error) {
	x.entered = true
	return x.w.GetHeaderForHeight(ctx, args, originator)
}

func (x *reached) GetNetwork(ctx context.Context, args any, originator string) (*wallet.GetNetworkResult, error) {
	x.entered = true
	return x.w.GetNetwork(ctx, args, originator)
}

func (x *reached) GetVersion(ctx context.Context, args any, originator string) (*wallet.GetVersionResult, error) {
	x.entered = true
	return x.w.GetVersion(ctx, args, originator)
}
