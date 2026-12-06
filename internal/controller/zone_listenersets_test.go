package controller

import (
	"testing"

	authv1 "github.com/w6d-io/site-operator/api/v1alpha1"
	"github.com/w6d-io/site-operator/internal/config"
)

// TestZoneListenerSetsDisabled: without the ListenerSet CRD (--enable-listenersets=false)
// a Zone that brings its own listener is refused; one on a Gateway listener is fine.
func TestZoneListenerSetsDisabled(t *testing.T) {
	c := config.Default()
	c.EnableGatewayAPI = true
	c.EnableListenerSets = false
	c.Gateways = []string{egNamespace + "/eg"}
	r := &ZoneReconciler{Config: c}

	own := gatewayZoneObj("own-off", "own-off.example.com", authv1.ZoneIngressNone)
	own.Spec.TLS = authv1.ZoneTLS{Mode: authv1.ZoneTLSSecret, SecretName: "own-wildcard"}
	if reason, _ := r.checkGateway(own); reason != "ListenerSetsDisabled" {
		t.Fatalf("own-listener zone: reason %q, want ListenerSetsDisabled", reason)
	}
	shared := gatewayZoneObj("shared-off", "shared-off.example.com", authv1.ZoneIngressNone)
	shared.Spec.Gateway.SectionName = "https"
	if reason, msg := r.checkGateway(shared); reason != "" {
		t.Fatalf("gateway-listener zone refused: %s %s", reason, msg)
	}
}
