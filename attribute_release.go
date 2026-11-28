package saml

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/crewjam/saml/attrname"
)

// ErrUnknownAttributeConsumingService matches the error of a request whose
// AttributeConsumingServiceIndex names no AttributeConsumingService of the
// service provider's metadata (saml-core §3.4.1, saml-metadata §2.4.4.1).
var ErrUnknownAttributeConsumingService = errors.New("saml: unknown attribute consuming service")

// SelectAttributeConsumingService returns the AttributeConsumingService of
// d that index names, or d's default one if index is empty (saml-metadata
// §2.4.4.1): the first marked isDefault="true", else the first. It returns
// nil, and no error, if index is empty and d lists none.
//
// An index that d does not list is an error that matches both
// ErrUnknownAttributeConsumingService and a *StatusError, with
// StatusRequester and StatusRequestUnsupported. It does not fall back to the
// default service: the index is the SP's choice of which attributes it
// needs, and the default may ask for others (saml-core §3.4.1).
func SelectAttributeConsumingService(d *SPSSODescriptor, entityID, index string) (*AttributeConsumingService, error) {
	var services []AttributeConsumingService
	if d != nil {
		services = d.AttributeConsumingServices
	}
	if index == "" {
		if len(services) == 0 {
			return nil, nil
		}
		return defaultAttributeConsumingService(d), nil
	}

	// The index is an xs:unsignedShort (saml-core §3.4.1), whose
	// whitespace is collapsed, and which may have a leading "+".
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.Trim(index, " \t\r\n"), "+"), 10, 16)
	if err == nil {
		for i := range services {
			if services[i].Index == int(n) {
				return &services[i], nil
			}
		}
	}
	return nil, fmt.Errorf("saml: service provider %q has no attribute consuming service with index %q: %w: %w",
		entityID, index, ErrUnknownAttributeConsumingService, &StatusError{
			TopLevel:    StatusRequester,
			SecondLevel: StatusRequestUnsupported,
			Message:     "the requested attribute consuming service is not in the service provider's metadata",
		})
}

// attributeConsumingService returns the AttributeConsumingService whose
// RequestedAttributes DefaultAssertionMaker releases, and whether the
// request named it by index. A named service is used strictly: only the
// attributes it asks for are released, and an unknown index is an error.
// Without an index, the default service is used as before, and the
// Session's usual attributes are released as well.
func (req *IdpAuthnRequest) attributeConsumingService() (*AttributeConsumingService, bool, error) {
	index := req.Request.AttributeConsumingServiceIndex
	if index == "" {
		return defaultAttributeConsumingService(req.SPSSODescriptor), false, nil
	}
	entityID := ""
	if req.ServiceProviderMetadata != nil {
		entityID = req.ServiceProviderMetadata.EntityID
	}
	service, err := SelectAttributeConsumingService(req.SPSSODescriptor, entityID, index)
	if err != nil {
		return nil, true, err
	}
	if service == nil {
		service = &AttributeConsumingService{}
	}
	return service, true, nil
}

// auditAttributeRelease logs which attributes DefaultAssertionMaker
// released for a selected AttributeConsumingService. It names attributes,
// never their values.
func auditAttributeRelease(idp *IdentityProvider, md *EntityDescriptor, index string, requested []RequestedAttribute, released []Attribute) {
	if idp == nil || idp.Logger == nil {
		return
	}
	entityID := ""
	if md != nil {
		entityID = md.EntityID
	}
	idp.Logger.Printf("saml: attribute release to %q for attribute consuming service %q: requested [%s], released [%s]",
		entityID, index, attributeReleaseRequestedNames(requested), attributeReleaseReleasedNames(released))
}

// attributeReleaseRequestedNames returns the names of attrs, comma-separated.
func attributeReleaseRequestedNames(attrs []RequestedAttribute) string {
	names := make([]string, len(attrs))
	for i := range attrs {
		names[i] = attrs[i].Name
	}
	return strings.Join(names, ", ")
}

// attributeReleaseReleasedNames returns the names of attrs, comma-separated.
func attributeReleaseReleasedNames(attrs []Attribute) string {
	names := make([]string, len(attrs))
	for i := range attrs {
		names[i] = attrs[i].Name
	}
	return strings.Join(names, ", ")
}

// FilterAttributes returns those of attrs that one of requested asks for,
// in their order, each with only the values that it asks for.
//
// An attribute is asked for by a RequestedAttribute with the same Name,
// compared exactly (saml-core §1.3.1), and the same NameFormat, an empty
// one being urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified
// (saml-core §2.7.3.1). A RequestedAttribute whose NameFormat is
// unspecified asks for the attribute of that Name with any NameFormat; one
// of another NameFormat asks only for the attribute of that NameFormat.
//
// A RequestedAttribute that lists AttributeValues asks only for those
// values (saml-metadata §2.4.4.2): the attribute keeps only the values
// equal to one of them, and is left out if it has none. One that lists none
// asks for every value. If several RequestedAttributes ask for an
// attribute, it keeps the values that any of them asks for.
func FilterAttributes(requested []RequestedAttribute, attrs []Attribute) []Attribute {
	var out []Attribute
	for _, attr := range attrs {
		if released, ok := filterRequestedAttribute(requested, attr); ok {
			out = append(out, released)
		}
	}
	return out
}

// filterRequestedAttribute returns attr with the values that requested asks
// for, and whether requested asks for attr at all with those values.
func filterRequestedAttribute(requested []RequestedAttribute, attr Attribute) (Attribute, bool) {
	asked, anyValue := false, false
	allowed := map[string]bool{}
	for i := range requested {
		ra := &requested[i]
		if !requestedAttributeMatches(ra, attr) {
			continue
		}
		asked = true
		if len(ra.Values) == 0 {
			anyValue = true
		}
		for _, v := range ra.Values {
			allowed[v.Value] = true
		}
	}
	switch {
	case !asked:
		return Attribute{}, false
	case anyValue:
		return attr, true
	}
	var values []AttributeValue
	for _, v := range attr.Values {
		if allowed[v.Value] {
			values = append(values, v)
		}
	}
	if len(values) == 0 {
		return Attribute{}, false
	}
	attr.Values = values
	return attr, true
}

// requestedAttributeMatches reports whether ra asks for attr by Name and
// NameFormat, regardless of values.
func requestedAttributeMatches(ra *RequestedAttribute, attr Attribute) bool {
	if ra.Name != attr.Name {
		return false
	}
	want := attributeNameFormat(ra.NameFormat)
	return want == attrname.FormatUnspecified || want == attributeNameFormat(attr.NameFormat)
}

// attributeNameFormat returns format, or the unspecified NameFormat if it
// is empty (saml-core §2.7.3.1).
func attributeNameFormat(format string) string {
	if format == "" {
		return attrname.FormatUnspecified
	}
	return format
}
