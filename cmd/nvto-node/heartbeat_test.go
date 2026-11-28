package main

import (
	"encoding/json"
	"testing"
)

func TestHeartbeatRemeasure(t *testing.T) {
	for _, c := range []struct {
		body string
		want bool
	}{
		{`{"status":"active","lease":null}`, false},
		{`{"status":"active","lease":null,"remeasure":true}`, true},
	} {
		var res heartbeatResponse
		if err := json.Unmarshal([]byte(c.body), &res); err != nil {
			t.Fatalf("%s: %v", c.body, err)
		}
		if res.Remeasure != c.want {
			t.Errorf("%s: remeasure = %v, want %v", c.body, res.Remeasure, c.want)
		}
	}
}

func TestHeartbeatUpdate(t *testing.T) {
	var res heartbeatResponse
	if err := json.Unmarshal([]byte(`{"status":"active","lease":null,"update":{"min_version":"0.1.28","urgent":true}}`), &res); err != nil {
		t.Fatal(err)
	}
	if res.Update == nil || res.Update.MinVersion != "0.1.28" || !res.Update.Urgent {
		t.Errorf("update = %+v", res.Update)
	}
	res = heartbeatResponse{}
	if err := json.Unmarshal([]byte(`{"status":"active","lease":null}`), &res); err != nil || res.Update != nil {
		t.Errorf("no update asked: %+v %v", res.Update, err)
	}
}
