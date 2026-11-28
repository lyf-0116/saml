package saml

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// Requested attribute names in the basic or unspecified format, or with no
// NameFormat (which means unspecified, saml-core §2.7.3.1), are matched
// with punctuation removed but case-sensitively (saml-core §1.3.1).
func TestDefaultAssertionMakerRequestedAttributeNames(t *testing.T) {
	const basic = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	test := NewIdentityProviderTest(t, applyKey)
	authReq, err := test.SP.MakeAuthenticationRequest(test.IDP.SSOURL.String(), HTTPPostBinding, HTTPPostBinding)
	assert.NilError(t, err)
	validated, err := NewIdpAuthnRequest(&test.IDP, postForm(t, authReq.Post("")))
	assert.NilError(t, err)
	assert.NilError(t, validated.Validate())
	validated.SPSSODescriptor.AttributeConsumingServices = []AttributeConsumingService{{
		RequestedAttributes: []RequestedAttribute{
			{Attribute: Attribute{Name: "email", NameFormat: basic}},
			{Attribute: Attribute{Name: "firstname"}},
			{Attribute: Attribute{Name: "last_name", NameFormat: basic}},
			{Attribute: Attribute{Name: "Email", NameFormat: basic}},
			{Attribute: Attribute{Name: "Email", NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"}},
		},
	}}

	session := &Session{ID: "s", UserEmail: "alice@example.com", UserGivenName: "Alice", UserSurname: "Smith"}
	assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(validated, session))

	got := map[string]string{}
	for _, statement := range validated.Assertion.AttributeStatements {
		for _, attr := range statement.Attributes {
			if len(attr.Values) == 1 {
				got[attr.Name+"|"+attr.NameFormat] = attr.Values[0].Value
			}
		}
	}
	assert.Check(t, is.Equal("alice@example.com", got["email|"+basic]))
	assert.Check(t, is.Equal("Alice", got["firstname|"]), "no NameFormat means unspecified")
	assert.Check(t, is.Equal("Smith", got["last_name|"+basic]), "punctuation is removed")
	_, upperEmail := got["Email|"+basic]
	assert.Check(t, !upperEmail, "names are compared case-sensitively")
	_, uriEmail := got["Email|urn:oasis:names:tc:SAML:2.0:attrname-format:uri"]
	assert.Check(t, !uriEmail, "a uri-format name is not guessed at")
}

// A request that names an AttributeConsumingService gets only the
// attributes that service asks for: not those of the default service, and
// not the Session's usual attributes. An index that the metadata does not
// list is refused rather than replaced by the default service.
func TestDefaultAssertionMakerAttributeConsumingServiceIndex(t *testing.T) {
	const basic = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	isDefault := true
	test := NewIdentityProviderTest(t, applyKey)
	authReq, err := test.SP.MakeAuthenticationRequest(test.IDP.SSOURL.String(), HTTPPostBinding, HTTPPostBinding)
	assert.NilError(t, err)
	validated, err := NewIdpAuthnRequest(&test.IDP, postForm(t, authReq.Post("")))
	assert.NilError(t, err)
	assert.NilError(t, validated.Validate())
	validated.SPSSODescriptor.AttributeConsumingServices = []AttributeConsumingService{
		{
			Index: 1,
			RequestedAttributes: []RequestedAttribute{
				{Attribute: Attribute{Name: "email", NameFormat: basic}},
			},
		},
		{
			Index:     2,
			IsDefault: &isDefault,
			RequestedAttributes: []RequestedAttribute{
				{Attribute: Attribute{Name: "firstname", NameFormat: basic}},
			},
		},
	}
	session := &Session{
		ID:             "s",
		UserName:       "alice",
		UserEmail:      "alice@example.com",
		UserGivenName:  "Alice",
		UserCommonName: "Alice Smith",
		Groups:         []string{"admins"},
	}

	validated.Request.AttributeConsumingServiceIndex = "1"
	assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(validated, session))
	assert.Check(t, is.Len(validated.Assertion.AttributeStatements, 1))
	attrs := validated.Assertion.AttributeStatements[0].Attributes
	assert.Check(t, is.Len(attrs, 1))
	assert.Check(t, is.Equal("email", attrs[0].Name))
	assert.Check(t, is.Equal(basic, attrs[0].NameFormat))
	assert.Check(t, is.Len(attrs[0].Values, 1))
	assert.Check(t, is.Equal("alice@example.com", attrs[0].Values[0].Value))

	validated.Request.AttributeConsumingServiceIndex = "2"
	validated.Assertion = nil
	assert.NilError(t, DefaultAssertionMaker{}.MakeAssertion(validated, session))
	attrs = validated.Assertion.AttributeStatements[0].Attributes
	assert.Check(t, is.Len(attrs, 1))
	assert.Check(t, is.Equal("firstname", attrs[0].Name))
	assert.Check(t, is.Equal("Alice", attrs[0].Values[0].Value))

	validated.Request.AttributeConsumingServiceIndex = "9"
	validated.Assertion = nil
	err = DefaultAssertionMaker{}.MakeAssertion(validated, session)
	assert.Check(t, errors.Is(err, ErrUnknownAttributeConsumingService))
	statusErr := &StatusError{}
	assert.Assert(t, errors.As(err, &statusErr))
	assert.Check(t, is.Equal(StatusRequester, statusErr.TopLevel))
	assert.Check(t, is.Equal(StatusRequestUnsupported, statusErr.SecondLevel))
	assert.Check(t, validated.Assertion == nil)
}

// If the SP's metadata is refreshed while the user logs in, the assertion
// uses the AttributeConsumingService of the current metadata, not the
// descriptor that arrived with the request.
func TestDefaultAssertionMakerRefreshesServiceMetadataAfterLogin(t *testing.T) {
	const basic = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	test := NewIdentityProviderTest(t, applyKey)
	oldMetadata := test.SP.Metadata()
	oldMetadata.SPSSODescriptors[0].AttributeConsumingServices = []AttributeConsumingService{{
		Index: 1,
		RequestedAttributes: []RequestedAttribute{
			{Attribute: Attribute{Name: "email", NameFormat: basic}},
		},
	}}
	newMetadata := test.SP.Metadata()
	newMetadata.SPSSODescriptors[0].AttributeConsumingServices = []AttributeConsumingService{{
		Index: 1,
		RequestedAttributes: []RequestedAttribute{
			{Attribute: Attribute{Name: "firstname", NameFormat: basic}},
		},
	}}
	currentMetadata := oldMetadata
	test.IDP.ServiceProviderProvider = &mockServiceProviderProvider{
		GetServiceProviderFunc: func(_ *http.Request, serviceProviderID string) (*EntityDescriptor, error) {
			if serviceProviderID != test.SP.MetadataURL.String() {
				return nil, os.ErrNotExist
			}
			return currentMetadata, nil
		},
	}
	test.IDP.SessionProvider = &mockSessionProvider{
		GetSessionFunc: func(http.ResponseWriter, *http.Request, *IdpAuthnRequest) *Session {
			currentMetadata = newMetadata
			return &Session{
				ID:            "s",
				UserName:      "alice",
				UserEmail:     "alice@example.com",
				UserGivenName: "Alice",
			}
		},
	}

	authReq, err := test.SP.MakeAuthenticationRequest(test.IDP.SSOURL.String(), HTTPPostBinding, HTTPPostBinding)
	assert.NilError(t, err)
	authReq.AttributeConsumingServiceIndex = "1"
	var captured *IdpAuthnRequest
	test.IDP.ResponseWriter = responseWriterFunc(func(_ http.ResponseWriter, req *IdpAuthnRequest) error {
		captured = req
		return nil
	})
	test.IDP.ServeSSO(httptest.NewRecorder(), postForm(t, authReq.Post("")))
	assert.Assert(t, captured != nil)
	assert.Check(t, is.Len(captured.Assertion.AttributeStatements, 1))
	attrs := captured.Assertion.AttributeStatements[0].Attributes
	assert.Check(t, is.Len(attrs, 1))
	assert.Check(t, is.Equal("firstname", attrs[0].Name))
	assert.Check(t, is.Equal("Alice", attrs[0].Values[0].Value))
}
