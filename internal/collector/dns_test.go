package collector

import "testing"

func TestIsFakeIP(t *testing.T) {
	fakes := []string{"127.0.0.1", "127.255.0.253", "127.255.1.21", "198.18.0.1", "198.19.255.254", "0.0.0.0"}
	for _, ip := range fakes {
		if !IsFakeIP(ip) {
			t.Fatalf("expected %s to be detected as FakeIP", ip)
		}
	}
	reals := []string{"198.51.120.1", "192.0.2.132", "114.114.114.114", "198.20.1.1"}
	for _, ip := range reals {
		if IsFakeIP(ip) {
			t.Fatalf("expected %s to be treated as real public IP", ip)
		}
	}
}
