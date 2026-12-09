// Package amqp publishes events to the broker with publisher confirms (TDD-06 §3, §4).
//
// Envelope maps an outbox event row to a CloudEvent in structured JSON mode. Publisher owns one
// connection and one confirm-mode channel: Run dials, declares events.exchange (topic, durable)
// and reconnects after a loss; Publish waits for the confirm, the channel's loss or the publish
// timeout. The broker URL is read from amqp.url_file and never appears in an error or a log line.
package amqp
