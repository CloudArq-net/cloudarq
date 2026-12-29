package aws

import (
	"context"
	"errors"
	"fmt"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go"
)

// The calls the account's SAML sign-in providers are read with.
const (
	listProviders = "iam:ListSAMLProviders"
	getProvider   = "iam:GetSAMLProvider"
)

// providers reads the account's SAML sign-in providers and what the metadata
// of each says it is (identityIn). The document itself holds its contact
// people's names and addresses, and is kept nowhere: not in the bundle, not in
// a refusal, not in a reason.
//
// ListSAMLProviders answers every provider at once, with no page to ask for.
// One provider refused says nothing of the next, so the rest are asked still,
// until mostRefused in a row or the run's end; each of them leaves with its
// keys or with why it has none, in words that name no person.
func (r Reader) providers(ctx context.Context, bundle *Bundle, words func(string) string) {
	r.explain(listProviders, "the account's SAML sign-in providers")
	listed, err := r.IAM.ListSAMLProviders(ctx, &iam.ListSAMLProvidersInput{})
	if err != nil {
		bundle.Refused = append(bundle.Refused, refusal(listProviders, err))
		return
	}
	if listed.SAMLProviderList == nil {
		bundle.Refused = append(bundle.Refused, Refused{Call: listProviders, Code: unanswered, Message: "AWS answered without a list of providers"})
		return
	}
	read := make([]SAMLProvider, len(listed.SAMLProviderList))
	bundle.SAMLProviders = &read
	inARow, unasked := 0, ""
	for i, entry := range listed.SAMLProviderList {
		provider := &read[i]
		provider.Arn = sdk.ToString(entry.Arn)
		if unasked != "" {
			provider.KeysNotRead = unasked
			continue
		}
		r.explain(getProvider, fmt.Sprintf("the keys provider %d of %d signs with", i+1, len(read)))
		answer, err := r.IAM.GetSAMLProvider(ctx, &iam.GetSAMLProviderInput{SAMLProviderArn: entry.Arn})
		var gone *types.NoSuchEntityException
		if errors.As(err, &gone) {
			provider.KeysNotRead = "IAM no longer held this provider when " + getProvider + " was asked of it"
			inARow = 0
			continue
		}
		document := ""
		if err == nil {
			document = sdk.ToString(answer.SAMLMetadataDocument)
		}
		if document == "" {
			line := Refused{Call: getProvider, Code: unanswered, Message: "AWS answered without this provider's document"}
			if err != nil {
				line = refusal(getProvider, err)
			}
			// the SDK quotes an answer it could not decode, and this one holds
			// the document
			var undecoded *smithy.DeserializationError
			if errors.As(err, &undecoded) {
				line.Message = "AWS's answer could not be read"
			}
			bundle.Refused = append(bundle.Refused, line)
			provider.KeysNotRead = refusedWhy(line, words)
			inARow++
			switch {
			case ctx.Err() != nil:
				unasked = "the run ended before " + getProvider + " was asked of this provider"
			case inARow == mostRefused:
				unasked = fmt.Sprintf("%s failed for %d providers in a row before this one, so it was not asked of this provider", getProvider, mostRefused)
			}
			continue
		}
		inARow = 0
		is, err := identityIn(document)
		if err != nil {
			provider.KeysNotRead = err.Error()
			continue
		}
		provider.EntityID, provider.SignInHost, provider.Keys, provider.OtherKeys = is.entityID, is.host, is.keys, is.others
	}
}
