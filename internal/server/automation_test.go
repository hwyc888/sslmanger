package server

import "testing"

func TestExpiryNotificationStage(t *testing.T) {
	cases := []struct {
		days int
		stage int
		due bool
	}{
		{days: 45, due: false},
		{days: 30, stage: 30, due: true},
		{days: 20, stage: 30, due: true},
		{days: 15, stage: 15, due: true},
		{days: 10, stage: 15, due: true},
		{days: 7, stage: 7, due: true},
		{days: 4, stage: 7, due: true},
		{days: 3, stage: 3, due: true},
		{days: 2, stage: 3, due: true},
		{days: 1, stage: 1, due: true},
		{days: 0, stage: 0, due: true},
		{days: -3, stage: 0, due: true},
	}
	for _, test := range cases {
		stage, due := expiryNotificationStage(test.days)
		if stage != test.stage || due != test.due {
			t.Errorf("expiryNotificationStage(%d) = (%d,%v), want (%d,%v)", test.days, stage, due, test.stage, test.due)
		}
	}
}

func TestRenewalRetryDelay(t *testing.T) {
	cases := []struct {
		failures int
		wantHours int
	}{
		{0, 1},
		{1, 6},
		{2, 12},
		{3, 24},
		{8, 24},
	}
	for _, test := range cases {
		if got := renewalRetryDelay(test.failures); got.Hours() != float64(test.wantHours) {
			t.Errorf("renewalRetryDelay(%d) = %v, want %d hours", test.failures, got, test.wantHours)
		}
	}
}
