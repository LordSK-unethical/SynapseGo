package capture

import "time"

// Options holds configuration settings for the live packet sniffer session.
type Options struct {
	// SnapLen specifies the maximum number of bytes to read per packet.
	// Typically set to 65535 bytes to capture full Ethernet frames.
	SnapLen int32

	// Promiscuous puts the interface in Promiscuous Mode when enabled.
	// This instructs the network controller to pass all frames it receives
	// to the CPU, instead of only those addressed to the controller itself.
	Promiscuous bool

	// Timeout is the pcap read buffer timeout. Using a short positive timeout
	// (like 1 second) ensures that the packet source regularly flushes packets
	// and allows the main loop to check for context cancellation.
	Timeout time.Duration
}

// DefaultOptions returns the standard, recommended capture configuration
// designed for real-time interactive CLI sniffing.
func DefaultOptions() Options {
	return Options{
		SnapLen:     65535,
		Promiscuous: true,
		Timeout:     1 * time.Second,
	}
}
