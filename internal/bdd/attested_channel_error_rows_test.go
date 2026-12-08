package bdd

import (
	"context"

	"github.com/cucumber/godog"
)

// The attested-channel row ZT-33, Error Message (docs/attested-channel.md, "The error message on
// the wire"). It runs in the strict mode, like ZT-29, ZT-30 and ZT-32: the steps run the wire tests
// of internal/atls, in which a real listener and a real dialer meet every error case of the
// attestation exchange with a hand-made peer that reads the raw frames.
//
// The tests show, at both ends: a machine-readable handshake-complete message with success false
// and a human-readable error; the message received as an error and refused with a typed refusal; no
// channel and no application data after it; the message smaller than the report of its handshake,
// or within 512 bytes; and the connection closed by the end itself, at once on an error and at the
// handshake timeout against a silent peer. What CMC v0.9.15 does not do (N6, the two closes without
// a message, the relayed text) is pinned by tests of its own and declared in
// docs/specifications.md; the decision names it.
var zt33Tests = []string{
	"TestErrorMessageFromListener", "TestErrorMessageFromDialer",
	"TestErrorMessageListenerSilentPeer", "TestErrorMessageDialerSilentPeer",
	"TestErrorMessageDialerClosesOnSilentPeer", "TestDialerClosesAfterRefusal",
	"TestErrorMessageReceived", "TestErrorMessageOwnAttesterDown", "TestErrorMessageRelaysPeerText",
	"TestCMCFindingN6ErrorBeforeRequest", "TestErrorMessageSilentCloses", "TestDialerWireUnchanged",
}

// zt33Deviation is what the decision records as declared, with its approval; the close is not part
// of it, the tests above prove it.
var zt33Deviation = []string{
	"close: met at both ends by the tests (at once on an error; at the handshake timeout, default 10 s, against a silent peer)",
	"declared deviation, approved by the project lead on 8 December 2026: an error before the request is not received as an error (N6); a handshake timeout and a listener's connection whose validity ends after success true close with no message; text relayed from the peer is repeated without a bound",
}

func registerAttestedChannelErrorRows(ctx *godog.ScenarioContext, dryRun bool) {
	c := &channelRows{}
	ctx.Before(func(cx context.Context, _ *godog.Scenario) (context.Context, error) {
		*c = channelRows{servicesProof: servicesProof{dryRun: dryRun}}
		return cx, nil
	})

	ctx.Step(exact("an error occurs at any defined step of the attestation protocol"), func() error {
		if err := c.setUpWith("bdd-zt-033"); err != nil {
			return err
		}
		c.report = append(c.report, zt33Deviation...)
		return nil
	})
	ctx.Step(exact("the peer handles the error"), func(cx context.Context) error { return c.run(cx, pkgATLS, zt33Tests) })
	ctx.Step(exact("it emits a machine-readable error containing a useful human-readable diagnostic and closes the TLS connection AND no application-layer communication continues after the error."),
		func() error { return c.decide(func() error { return c.passed(zt33Tests...) }) })
}
