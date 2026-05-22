package capture

import (
	"context"
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

// Start initiates the packet capture on the selected device with the given options.
// It stream packets into the provided packetHandler function.
// It will run until the context is cancelled or a fatal capture error occurs.
func Start(ctx context.Context, device string, opts Options, packetHandler func(gopacket.Packet)) error {
	// Open the network interface card for live capture.
	// Parameters:
	// - device: System name of the interface (e.g. \Device\NPF_...)
	// - SnapLen: Max packet size to grab
	// - Promiscuous: True to see traffic not sent specifically to us
	// - Timeout: Buffering duration; helps prevent high CPU polling and unblocks reads
	handle, err := pcap.OpenLive(device, opts.SnapLen, opts.Promiscuous, opts.Timeout)
	if err != nil {
		return fmt.Errorf("failed to open live capture on interface %q: %w", device, err)
	}
	
	// Ensure the pcap handle is closed on termination, releasing OS-level file descriptors
	// and restoring normal operational mode for the network interface card.
	defer handle.Close()

	// Initialize the packet source using the active pcap handle.
	// We extract the LinkType (e.g. LinkTypeEthernet) so the decoder knows how to parse
	// the outermost layer (e.g. Ethernet header).
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	// Channel to receive packets from gopacket packet source.
	// gopacket spawns a goroutine internally to populate this channel from the handle.
	packetsChan := packetSource.Packets()

	fmt.Printf("[*] Capturing live packets on device: %s\n", device)
	fmt.Println("[*] Press Ctrl+C to stop sniffing...")
	fmt.Println()

	for {
		select {
		case <-ctx.Done():
			// Main thread triggered a shutdown.
			// Returning from this function will trigger the deferred handle.Close(),
			// which breaks the internal gopacket capture loop and shuts down the capture cleanly.
			return nil

		case packet, ok := <-packetsChan:
			if !ok {
				// The packet channel was closed, meaning the underlying pcap session has stopped.
				return fmt.Errorf("underlying packet source channel closed unexpectedly")
			}

			// Forward the raw packet to the caller's handler (e.g. our parser & printer)
			// in a safe, non-panicking execution environment.
			safelyHandlePacket(packet, packetHandler)
		}
	}
}

// safelyHandlePacket wraps the packet processing in a recover block to ensure that
// even if a malformed packet or standard processing error triggers a panic, the sniffer
// continues running instead of crashing.
func safelyHandlePacket(packet gopacket.Packet, handler func(gopacket.Packet)) {
	defer func() {
		if r := recover(); r != nil {
			// Catch panics, print a subtle warning, and keep the sniffer alive.
			fmt.Printf("\n\033[31m[!] Recovered from unexpected packet parsing panic: %v\033[0m\n\n", r)
		}
	}()

	handler(packet)
}
