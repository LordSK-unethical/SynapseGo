package packets

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Helper function to serialize layers into a decoded packet structure
func createTestPacket(t *testing.T, firstLayer gopacket.SerializableLayer, otherLayers ...gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: false,
	}

	allLayers := append([]gopacket.SerializableLayer{firstLayer}, otherLayers...)
	err := gopacket.SerializeLayers(buf, opts, allLayers...)
	if err != nil {
		t.Fatalf("Failed to serialize mock packet layers: %v", err)
	}

	// Figure out decode type of first layer
	var decodeType gopacket.Decoder
	switch firstLayer.LayerType() {
	case layers.LayerTypeIPv4:
		decodeType = layers.LayerTypeIPv4
	case layers.LayerTypeIPv6:
		decodeType = layers.LayerTypeIPv6
	case layers.LayerTypeARP:
		decodeType = layers.LayerTypeARP
	default:
		decodeType = layers.LayerTypeEthernet
	}

	return gopacket.NewPacket(buf.Bytes(), decodeType, gopacket.Default)
}

func TestParse_TCP(t *testing.T) {
	ipLayer := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.ParseIP("192.168.1.10"),
		DstIP:    net.ParseIP("8.8.8.8"),
	}
	tcpLayer := &layers.TCP{
		SrcPort: layers.TCPPort(54321),
		DstPort: layers.TCPPort(443),
		SYN:     true,
	}

	packet := createTestPacket(t, ipLayer, tcpLayer)

	parsed, err := Parse(packet)
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}
	if parsed == nil {
		t.Fatal("Expected parsed packet, got nil")
	}

	if parsed.Protocol != "TCP" {
		t.Errorf("Expected protocol 'TCP', got '%s'", parsed.Protocol)
	}
	if parsed.SrcIP != "192.168.1.10" {
		t.Errorf("Expected SrcIP '192.168.1.10', got '%s'", parsed.SrcIP)
	}
	if parsed.DstIP != "8.8.8.8" {
		t.Errorf("Expected DstIP '8.8.8.8', got '%s'", parsed.DstIP)
	}
	if parsed.Length <= 0 {
		t.Errorf("Expected positive length, got %d", parsed.Length)
	}
}

func TestParse_UDP(t *testing.T) {
	ipLayer := &layers.IPv6{
		Version:    6,
		HopLimit:   64,
		NextHeader: layers.IPProtocolUDP,
		SrcIP:      net.ParseIP("fe80::1"),
		DstIP:      net.ParseIP("fe80::2"),
	}
	udpLayer := &layers.UDP{
		SrcPort: layers.UDPPort(12345),
		DstPort: layers.UDPPort(53),
	}

	packet := createTestPacket(t, ipLayer, udpLayer)

	parsed, err := Parse(packet)
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}
	if parsed == nil {
		t.Fatal("Expected parsed packet, got nil")
	}

	if parsed.Protocol != "UDP" {
		t.Errorf("Expected protocol 'UDP', got '%s'", parsed.Protocol)
	}
	if parsed.SrcIP != "fe80::1" {
		t.Errorf("Expected SrcIP 'fe80::1', got '%s'", parsed.SrcIP)
	}
	if parsed.DstIP != "fe80::2" {
		t.Errorf("Expected DstIP 'fe80::2', got '%s'", parsed.DstIP)
	}
}

func TestParse_ICMP(t *testing.T) {
	ipLayer := &layers.IPv4{
		Version:  4,
		TTL:      128,
		Protocol: layers.IPProtocolICMPv4,
		SrcIP:    net.ParseIP("10.0.0.1"),
		DstIP:    net.ParseIP("10.0.0.2"),
	}
	icmpLayer := &layers.ICMPv4{
		TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0),
		Id:       1,
		Seq:      2,
	}

	packet := createTestPacket(t, ipLayer, icmpLayer)

	parsed, err := Parse(packet)
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}
	if parsed == nil {
		t.Fatal("Expected parsed packet, got nil")
	}

	if parsed.Protocol != "ICMP" {
		t.Errorf("Expected protocol 'ICMP', got '%s'", parsed.Protocol)
	}
	if parsed.SrcIP != "10.0.0.1" {
		t.Errorf("Expected SrcIP '10.0.0.1', got '%s'", parsed.SrcIP)
	}
	if parsed.DstIP != "10.0.0.2" {
		t.Errorf("Expected DstIP '10.0.0.2', got '%s'", parsed.DstIP)
	}
}

func TestParse_NonIPPacketsIgnored(t *testing.T) {
	// Construct a non-IP packet like an ARP packet
	arpLayer := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		SourceProtAddress: []byte{192, 168, 1, 1},
		DstHwAddress:      net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		DstProtAddress:    []byte{192, 168, 1, 2},
	}

	packet := createTestPacket(t, arpLayer)

	parsed, err := Parse(packet)
	if err != nil {
		t.Fatalf("Expected no error for non-IP, got: %v", err)
	}

	// Requirement validation: Ignore non-IP packets
	if parsed != nil {
		t.Errorf("Expected non-IP packet to be ignored (parsed == nil), but got: %+v", parsed)
	}
}

func TestParse_NilPacket(t *testing.T) {
	_, err := Parse(nil)
	if err == nil {
		t.Fatal("Expected error when parsing nil packet, got none")
	}
}
