package geo

import "testing"

// Networks many people browse through by an app or a setting on their phone.
func TestIsShared(t *testing.T) {
	for _, ip := range []string{"104.28.0.1", "104.28.255.9/32", "104.30.130.1", "172.224.226.3", "172.225.10.1", "172.226.200.0/24", "146.75.130.1", "140.248.3.4",
		"::ffff:104.28.7.7", "2a09:bac5::1/64", "2606:54c3:0:1::/64", "2a02:26f7:c::9", "2a04:4e41:12::1"} {
		if !IsShared(ip) {
			t.Errorf("%s: not shared", ip)
		}
	}
	// the same companies' servers, and others next to them
	for _, ip := range []string{"104.16.1.1", "104.23.5.5", "104.30.1.1", "172.70.1.1", "162.158.4.4", "172.232.1.1", "172.224.10.1", "146.75.1.1", "140.248.70.1",
		"2606:4700::1", "2a09:bb00::1", "2a02:26f0::1", "203.0.113.5", "", "no address"} {
		if IsShared(ip) {
			t.Errorf("%s: shared", ip)
		}
	}
}
