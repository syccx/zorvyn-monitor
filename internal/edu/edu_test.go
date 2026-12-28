package edu

import (
	"net"
	"testing"
)

func TestTitleMatchesSchool(t *testing.T) {
	if !titleMatchesSchool("某省示例市第一中学官网", "某省示例市第一中学") {
		t.Fatal("expected exact school name in title to match")
	}
	if !titleMatchesSchool("幼教特教师范学校 - 首页", "某省幼教特教师范") {
		t.Fatal("expected stripped province prefix to match")
	}
	if titleMatchesSchool("某省教育招生考试院官网", "某省幼教特教师范") {
		t.Fatal("expected unrelated provincial exam portal NOT to match")
	}
}

func TestIsFakeIPForEdu(t *testing.T) {
	if !isFakeIPForEdu(net.ParseIP("127.255.1.2")) {
		t.Fatal("expected 127.255.1.2 to be detected as Fake-IP")
	}
	if !isFakeIPForEdu(net.ParseIP("198.18.0.1")) {
		t.Fatal("expected 198.18.0.1 to be detected as Fake-IP")
	}
	if isFakeIPForEdu(net.ParseIP("127.0.0.1")) {
		t.Fatal("127.0.0.1 must NOT be treated as Fake-IP")
	}
	if isFakeIPForEdu(net.ParseIP("202.197.120.1")) {
		t.Fatal("public IP must NOT be treated as Fake-IP")
	}
}
