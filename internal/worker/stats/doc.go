// Package stats reads the gauges of TDD-08 §5.2 that no other worker reads with its work. Every
// replica runs it, so that a stalled leader does not hide what it stopped doing.
package stats
