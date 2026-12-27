// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build android

package libtailscale

import (
	"encoding/json"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

func TestProtonLogicalsAPISharedRequest(t *testing.T) {
	var calls atomic.Int32
	a := &protonAPI{session: protonSession{UID: "metadata-test-account", AccessToken: "metadata-test-token"}}
	a.http = &http.Client{Transport: acceleratorRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		if req.Method != http.MethodGet || req.URL.Path != "/vpn/v1/logicals" || req.URL.Query().Get("WithEntriesForProtocols") != "WireGuardUDP" || req.Header.Get("Authorization") != "Bearer metadata-test-token" {
			t.Error("metadata fetch changed protocol or authentication")
		}
		return acceleratorResponse(200, `{"Code":1000,"LogicalServers":[{"ID":"test-server","ExitCountry":"NL","Features":16,"Servers":[{"EntryPerProtocol":{"WireGuardUDP":{"IPv4":"192.0.2.1","Ports":[51820]}},"X25519PublicKey":"test-server-key"}]}]}`), nil
	})}
	var wg sync.WaitGroup
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := a.GetLogicals()
			if err != nil || out == nil || len(out.LogicalServers) != 1 {
				t.Errorf("metadata unavailable: %v", err)
				return
			}
			s := out.LogicalServers[0]
			if s.ID != "test-server" || s.Features != 16 || s.Servers[0].entryIP() != "192.0.2.1" || s.Servers[0].port() != 51820 {
				t.Error("metadata fields lost")
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("full server list requests = %d, want 1", calls.Load())
	}
	a.mu.Lock()
	a.session.UID = "different-test-account"
	a.mu.Unlock()
	if _, err := a.GetLogicals(); err != nil || calls.Load() != 2 {
		t.Fatal("API cache was not account-scoped")
	}
}

// Secure Core and Tor servers are only used when the user picks them.
func TestProtonLogicalsAPISecureCore(t *testing.T) {
	previous := protonAPIClient
	t.Cleanup(func() { protonAPIClient = previous })
	a := &protonAPI{maxTier: 2, session: protonSession{UID: "metadata-test-account", AccessToken: "metadata-test-token", loggedIn: true}}
	a.http = &http.Client{Transport: acceleratorRoundTripper(func(*http.Request) (*http.Response, error) {
		up := `"Status":1,"Servers":[{"EntryIP":"192.0.2.1","Domain":"test","Status":1,"X25519PublicKey":"key"}]}`
		return acceleratorResponse(200, `{"Code":1000,"LogicalServers":[
			{"ID":"is-nl","EntryCountry":"IS","ExitCountry":"NL","Features":1,"Score":1,"Tier":2,`+up+`,
			{"ID":"nl-tor","EntryCountry":"NL","ExitCountry":"NL","Features":2,"Score":2,"Tier":2,`+up+`,
			{"ID":"ch-nl","EntryCountry":"CH","ExitCountry":"NL","Features":17,"Score":3,"Tier":2,`+up+`,
			{"ID":"nl","EntryCountry":"NL","ExitCountry":"NL","Features":16,"Score":4,"Tier":2,`+up+`,
			{"ID":"nl-staff","EntryCountry":"SE","ExitCountry":"NL","Features":1,"Score":0,"Tier":3,`+up+`,
			{"ID":"be","EntryCountry":"BE","ExitCountry":"BE","Features":0,"Score":5,"Tier":2,`+up+`]}`), nil
	})}
	protonAPIClient = a

	decode := func(raw string, err error) (out []map[string]any) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	field := func(list []map[string]any, name string) (out []any) {
		for _, m := range list {
			out = append(out, m[name])
		}
		return out
	}
	check := func(what string, got []any, want ...any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v, want %v", what, got, want)
		}
	}
	countries := decode(ProtonListCountries())
	check("countries", field(countries, "code"), "BE", "NL")
	check("Secure Core servers per country", field(countries, "secureCore"), 0.0, 3.0)
	entries := decode(ProtonListEntries("NL"))
	check("ways to NL", field(entries, "entry"), "", "CH", "IS")
	check("servers per way", field(entries, "count"), 2.0, 1.0, 1.0)
	check("direct servers", field(decode(ProtonListServers("NL", "")), "id"), "nl-tor", "nl")
	check("Tor servers", field(decode(ProtonListServers("NL", "")), "tor"), true, false)
	check("servers via IS", field(decode(ProtonListServers("NL", "IS")), "id"), "is-nl")

	logicals, maxTier, err := protonLogicals()
	if err != nil {
		t.Fatal(err)
	}
	for entry, want := range map[string]string{"": "nl", "IS": "is-nl", "CH": "ch-nl"} {
		if ls, _ := pickServer(logicals, "NL", protonRoute{entry: entry}, maxTier); ls == nil || ls.ID != want {
			t.Errorf("fastest in NL via %q = %+v, want %s", entry, ls, want)
		}
	}
	if ls, _ := pickServer(logicals, "NL", protonRoute{entry: "SE"}, maxTier); ls != nil {
		t.Errorf("picked %s, which the plan does not include", ls.ID)
	}
	// Auto-connect and the tile.
	for _, tc := range []struct{ country, entry, last, want string }{
		{country: "NL", want: "nl"},
		{country: "NL", last: "nl", want: "nl"},
		{want: "nl"},
		{last: "nl", want: "be"},
		{country: "NL", entry: "CH", want: "ch-nl"},
		{country: "NL", entry: "CH", last: "ch-nl", want: "ch-nl"},
		{country: "NL", entry: "SE", want: "is-nl"}, // Not included in the plan.
	} {
		if ls, _ := pickFreshServer(logicals, maxTier, tc.country, protonRoute{entry: tc.entry}, tc.last); ls == nil || ls.ID != tc.want {
			t.Errorf("auto-connect %+v = %+v", tc, ls)
		}
	}
	if ls, _ := pickFreshServer(logicals, maxTier, "BE", protonRoute{entry: "IS"}, ""); ls != nil {
		t.Errorf("auto-connect replaced Secure Core with normal server %s", ls.ID)
	}
	// A lost connection keeps the protection that the user chose.
	for _, tc := range []struct {
		route protonRoute
		avoid string
		want  string
	}{
		{want: "nl"},
		{avoid: "nl", want: "nl"},
		{route: protonRoute{entry: "CH"}, want: "ch-nl"},
		{route: protonRoute{entry: "IS"}, avoid: "is-nl", want: "ch-nl"},
		{route: protonRoute{tor: true}, avoid: "nl-tor", want: "nl-tor"},
	} {
		ls, _, _ := pickReconnectServer(logicals, maxTier, protonReconnectPlan{country: "NL", route: tc.route, avoid: map[string]bool{tc.avoid: true}})
		if ls == nil || ls.ID != tc.want {
			t.Errorf("reconnect %+v without %q = %+v, want %s", tc.route, tc.avoid, ls, tc.want)
		}
	}
	if ls, _, _ := pickReconnectServer(logicals, maxTier, protonReconnectPlan{country: "BE", route: protonRoute{entry: "IS"}}); ls != nil {
		t.Errorf("reconnected Secure Core to normal server %s", ls.ID)
	}
}
