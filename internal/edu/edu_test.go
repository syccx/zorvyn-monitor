package edu

import "testing"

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
