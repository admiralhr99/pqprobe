package check

import "testing"

func TestFailsOn(t *testing.T) {
	cases := []struct {
		p         Posture
		threshold string
		want      bool
	}{
		{PosturePQ, "classical", false},
		{PostureClassical, "classical", true},
		{PosturePartial, "classical", false},
		{PosturePartial, "partial", true},
		{PostureClassical, "partial", true},
		{PostureUnknown, "partial", false}, // unknown is not a violation of "partial"
		{PostureUnknown, "unknown", true},  // but is for the strictest gate
		{PosturePQ, "unknown", false},
		{PostureClassical, "none", false},
		{PostureClassical, "", false},
		{PostureClassical, "CLASSICAL", true},
	}
	for _, c := range cases {
		if got := FailsOn(c.p, c.threshold); got != c.want {
			t.Errorf("FailsOn(%s,%q) = %v, want %v", c.p, c.threshold, got, c.want)
		}
	}
}

func TestValidFailOn(t *testing.T) {
	for _, good := range []string{"", "none", "classical", "partial", "unknown", "NONE", " Partial "} {
		if !ValidFailOn(good) {
			t.Errorf("ValidFailOn(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"clasical", "pq", "all", "fail"} {
		if ValidFailOn(bad) {
			t.Errorf("ValidFailOn(%q) = true, want false", bad)
		}
	}
}

func TestFind(t *testing.T) {
	r := New("tls", "x")
	r.Add(Result{ID: "A", Status: Pass})
	r.Add(Result{ID: "B", Status: Fail})
	if r.Find("B") == nil || r.Find("B").Status != Fail || r.Find("Z") != nil {
		t.Fatal("Find broken")
	}
	if r.Posture != PostureUnknown {
		t.Fatal("new reports must start unknown")
	}
}
