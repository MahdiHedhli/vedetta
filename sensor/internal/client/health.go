package client

// SensorHealth reports what the sensor observed and what it had to discard. Every
// counter is cumulative for one process, identified by Epoch, so Core can difference
// successive reports and tolerate lost or reordered heartbeats.
type SensorHealth struct {
	Epoch         string        `json:"epoch"` // 32 hex characters, new for every process
	UptimeSeconds int64         `json:"uptime_seconds"`
	DNS           DNSHealth     `json:"dns"`
	Hosts         HostHealth    `json:"hosts"`
	Capture       CaptureHealth `json:"capture"`
}

// DNSHealth covers the path from the capture callback to accepted delivery.
type DNSHealth struct {
	Captured        uint64 `json:"captured"`         // observations handed over by the capture backend
	QueueDropped    uint64 `json:"queue_dropped"`    // capture queue was full
	DeliveryDropped uint64 `json:"delivery_dropped"` // shed or abandoned while Core was unavailable
	UnpairedEvicted uint64 `json:"unpaired_evicted"` // forwarded early, without waiting for the matching half
}

// HostHealth covers discovered-host delivery.
type HostHealth struct {
	QueueDropped uint64 `json:"queue_dropped"`
}

// CaptureHealth covers packets lost before the sensor could read them. Supported is
// false when no capture handle can measure that, in which case zero means unknown.
type CaptureHealth struct {
	Supported        bool   `json:"supported"`
	KernelDropped    uint64 `json:"kernel_dropped"`
	InterfaceDropped uint64 `json:"interface_dropped"`
}

type heartbeatRequest struct {
	Health SensorHealth `json:"health"`
}
