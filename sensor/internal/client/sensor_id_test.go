package client

import (
	"runtime"
	"testing"
)

func TestSensorIDForHostTrimsOnlySurroundingWhitespace(t *testing.T) {
	suffix := "-" + runtime.GOOS + "-" + runtime.GOARCH
	for hostname, want := range map[string]string{
		"sensor-host":     "sensor-host" + suffix,
		"\t sensor-host":  "sensor-host" + suffix,
		"Sensor-Host":     "Sensor-Host" + suffix,
		"old sensor-host": "old sensor-host" + suffix,
	} {
		if got := sensorIDForHost(hostname); got != want {
			t.Errorf("sensorIDForHost(%q) = %q, want %q", hostname, got, want)
		}
	}
}
