// Package botdefence implements the app.BotDefence port (TDD-07 §9, SDD O-8). Its only adapter in
// 1.0 allows every request; a deployment that needs a CAPTCHA or risk scoring adds one here.
package botdefence
