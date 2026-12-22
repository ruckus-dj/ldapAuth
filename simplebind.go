package ldapAuth

import (
	"errors"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"io"
	"net"
)

// A fresh connection with one outstanding RFC 4511 section 4.2 request
// needs no asynchronous message dispatcher under Yaegi.
func simpleBind(c net.Conn, dn, password string) error {
	if dn == "" || password == "" {
		return ldap.NewError(ldap.ErrorEmptyPassword, errors.New("empty credentials"))
	}
	msg := ber.NewSequence("LDAPMessage")
	msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, "messageID"))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindRequest, nil, "BindRequest")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "version"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "name"))
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, password, "simple"))
	msg.AppendChild(op)
	if _, err := c.Write(msg.Bytes()); err != nil {
		return err
	}
	reply, err := ber.ReadPacket(io.LimitReader(c, 65536))
	if err != nil {
		return err
	}
	return bindResult(reply)
}

func bindResult(p *ber.Packet) error {
	bad := errors.New("invalid LDAP BindResponse")
	if p.ClassType != ber.ClassUniversal || p.TagType != ber.TypeConstructed || p.Tag != ber.TagSequence || len(p.Children) < 2 {
		return bad
	}
	id, op := p.Children[0], p.Children[1]
	if id.ClassType != ber.ClassUniversal || id.Tag != ber.TagInteger || id.Value != int64(1) || op.ClassType != ber.ClassApplication || op.TagType != ber.TypeConstructed || op.Tag != ldap.ApplicationBindResponse || len(op.Children) < 3 {
		return bad
	}
	for i, tag := range []ber.Tag{ber.TagEnumerated, ber.TagOctetString, ber.TagOctetString} {
		field := op.Children[i]
		if field.ClassType != ber.ClassUniversal || field.TagType != ber.TypePrimitive || field.Tag != tag {
			return bad
		}
	}
	code, ok := op.Children[0].Value.(int64)
	if !ok || code < 0 || code > 65535 || op.Children[0].Data.Len() == 0 || op.Children[0].Data.Len() > 3 {
		return bad
	}
	if code != 0 {
		return ldap.NewError(uint16(code), errors.New("LDAP bind rejected"))
	}
	return nil
}
