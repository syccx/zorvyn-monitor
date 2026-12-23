package edu

import "testing"

func TestTitleMatchesSchool(t *testing.T) {
	if !titleMatchesSchool("福建省福州第一中学官网", "福建省福州第一中学") {
		t.Fatal("expected exact school name in title to match")
	}
	if !titleMatchesSchool("潍坊幼教特教师范学校 - 首页", "山东省潍坊幼教特教师范") {
		t.Fatal("expected stripped province prefix to match")
	}
	if titleMatchesSchool("山东省教育招生考试院官网", "山东省潍坊幼教特教师范") {
		t.Fatal("expected unrelated provincial exam portal NOT to match")
	}
}
