// Package direct is the direct delivery adapter (TDD-06 §8.2, SDD D-16): it resolves a delivery
// row's references in process, renders the message from mounted templates by type and locale,
// and sends it by SMTP with mandatory TLS or by a generic HTTP SMS gateway. Neither the rendered
// message nor a resolved value is logged or kept in an outcome's reason.
package direct
