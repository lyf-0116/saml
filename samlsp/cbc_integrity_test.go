package samlsp

import (
	"crypto/rsa"
	"encoding/xml"
	"errors"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/golden"

	"github.com/crewjam/saml"
)

// DefaultServiceProvider requires a signed Response before decrypting a
// CBC-encrypted assertion, as saml-core errata E93 recommends.
func TestOptionsRequireSignedResponseForCBC(t *testing.T) {
	opts := Options{URL: mustParseURL("https://sp.example.com/")}
	assert.Check(t, DefaultServiceProvider(opts).RequireSignedResponseForCBC)
}

// An IdP that signs only its assertions can be allowed explicitly, and the
// downgrade is logged.
func TestWithServiceProviderCanDisableCBCIntegrity(t *testing.T) {
	m, err := New(Options{URL: mustParseURL("https://sp.example.com/")},
		WithServiceProvider(func(sp *saml.ServiceProvider) {
			sp.RequireSignedResponseForCBC = false
		}))
	assert.NilError(t, err)
	assert.Check(t, !m.ServiceProvider.RequireSignedResponseForCBC)
}

// The default must refuse an unsigned Response carrying a CBC-encrypted
// assertion before it decrypts anything.
func TestDefaultServiceProviderRejectsUnsignedCBCResponse(t *testing.T) {
	var metadata saml.EntityDescriptor
	assert.NilError(t, xml.Unmarshal(golden.Get(t, "idp_metadata.xml"), &metadata))

	sp := DefaultServiceProvider(Options{
		URL:         mustParseURL("https://15661444.ngrok.io/"),
		Key:         mustParsePrivateKey(golden.Get(t, "key.pem")).(*rsa.PrivateKey),
		Certificate: mustParseCertificate(golden.Get(t, "cert.pem")),
		IDPMetadata: &metadata,
	})
	sp.AcsURL.Path = "/saml2/acs"

	_, err := sp.ParseXMLResponse(golden.Get(t, "saml_response.xml"), []string{"id-9e61753d64e928af5a7a341a97f420c9"}, sp.AcsURL)
	var parseErr *saml.InvalidResponseError
	assert.Assert(t, errors.As(err, &parseErr), "%v", err)
	assert.Check(t, errors.Is(parseErr.PrivateErr, saml.ErrInvalidSignature), "%v", parseErr.PrivateErr)
	assert.Check(t, is.ErrorContains(parseErr.PrivateErr, "RequireSignedResponseForCBC"))
}
