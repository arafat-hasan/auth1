# Prometheus rules

`recording.rules.yaml` has the SLIs and `alerts.rules.yaml` the alerts of TDD-08 §5.4. Load both as
`rule_files`. They need:

- a scrape of every replica's metrics port (`telemetry.metrics_listen`) at least every 30 s, all of
  them in one Prometheus, which keeps at least 7 days;
- the labels as auth1 exposes them. Where one Prometheus scrapes several deployments of auth1, add a
  selector for one, or a `by` label, to each rule.

`severity` is `critical` (act now) or `warning` (act today); route on it. `runbook` is a path in this
repository; the runbooks themselves come with work package WP-85, and TDD-08 §6 has their outline.
The thresholds are defaults.

`make check-alerts` checks the rules and
runs `tests/`, where each alert has a case that fires and one that does not; `test/deploy` checks them
against the metric catalogue and TDD-08.
