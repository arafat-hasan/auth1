// Package eventtest checks event bodies against api/asyncapi.yaml (TDD-06 §4, TDD-08 §9): a
// CloudEvent validates against the payload of the message named by its type and dataversion.
// Only test files import it.
package eventtest
