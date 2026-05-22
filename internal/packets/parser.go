package packets

import (
	"fmt"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ParsedPacket represents the extracted, terminal-ready network packet details.
type ParsedPacket struct {
	Timestamp   time.Time
	Protocol    string // TCP, UDP, ICMP, or IP (for other IP protocols)
	SrcIP       string
	DstIP       string
	Length      int    // Length of the packet in bytes
}

// Parse takes a raw gopacket.Packet, verifies that it is an IP packet,
// extracts the core network details (source, destination, protocol, length, timestamp),
// and returns a ParsedPacket.
// If the packet is non-IP, it returns (nil, nil) so that the sniffer can silently ignore it.
func Parse(packet gopacket.Packet) (*ParsedPacket, error) {
	if packet == nil {
		return nil, fmt.Errorf("cannot parse nil packet")
	}

	// Graceful handling of decodes. If a packet has an error layer, it means it's partially
	// corrupt or malformed, but if we can successfully read the network and transport layers,
	// we will still report it. This matches the "do not panic/crash on malformed packets" goal.
	
	var srcIP, dstIP string
	var hasIP bool

	// 1. Detect IPv4
	if ip4Layer := packet.Layer(layers.LayerTypeIPv4); ip4Layer != nil {
		ip4, ok := ip4Layer.(*layers.IPv4)
		if ok && ip4 != nil {
			srcIP = ip4.SrcIP.String()
			dstIP = ip4.DstIP.String()
			hasIP = true
		}
	} else if ip6Layer := packet.Layer(layers.LayerTypeIPv6); ip6Layer != nil {
		// 2. Detect IPv6
		ip6, ok := ip6Layer.(*layers.IPv6)
		if ok && ip6 != nil {
			srcIP = ip6.SrcIP.String()
			dstIP = ip6.DstIP.String()
			hasIP = true
		}
	}

	// Requirements check: "Ignore non-IP packets."
	// If it doesn't contain an IPv4/IPv6 layer, we return nil, nil so it is ignored.
	if !hasIP {
		return nil, nil
	}

	// 3. Detect Transport/Control Protocols (TCP, UDP, ICMP)
	var protocol string
	if packet.Layer(layers.LayerTypeTCP) != nil {
		protocol = "TCP"
	} else if packet.Layer(layers.LayerTypeUDP) != nil {
		protocol = "UDP"
	} else if packet.Layer(layers.LayerTypeICMPv4) != nil || packet.Layer(layers.LayerTypeICMPv6) != nil {
		protocol = "ICMP"
	} else {
		// It is an IP packet, but encapsulating another protocol (like IGMP, GRE, SCTP, etc.)
		// We'll classify it generally as "IP" rather than discarding, because it is indeed an IP packet.
		protocol = "IP"
	}

	// 4. Capture metadata details
	timestamp := time.Now()
	length := len(packet.Data())

	if metadata := packet.Metadata(); metadata != nil {
		if !metadata.Timestamp.IsZero() {
			timestamp = metadata.Timestamp
		}
		if metadata.Length > 0 {
			length = metadata.Length
		}
	}

	return &ParsedPacket{
		Timestamp: timestamp,
		Protocol:  protocol,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		Length:    length,
	}, nil
}
