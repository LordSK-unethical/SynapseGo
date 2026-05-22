package packets

import (
	"fmt"
)

// FormatColorized returns a beautifully styled CLI representation of a ParsedPacket
// using high-contrast ANSI colors for a premium terminal appearance.
func FormatColorized(p *ParsedPacket) string {
	if p == nil {
		return ""
	}

	// ANSI terminal styling tokens
	const (
		reset   = "\033[0m"
		bold    = "\033[1m"
		gray    = "\033[90m"
		green   = "\033[32m"
		cyan    = "\033[36m"   // For TCP (connected, stream)
		magenta = "\033[35m"   // For UDP (datagram)
		yellow  = "\033[33m"   // For ICMP (ping/control)
		blue    = "\033[34m"   // For other IP protocols
	)

	// Select color scheme based on protocol
	protoColor := bold
	switch p.Protocol {
	case "TCP":
		protoColor += cyan
	case "UDP":
		protoColor += magenta
	case "ICMP":
		protoColor += yellow
	default:
		protoColor += blue
	}

	timeStr := p.Timestamp.Format("2006-01-02 15:04:05")

	return fmt.Sprintf(
		"[%s%s%s]\n"+
			"%s%s%s %s->%s %s%s%s\n"+
			"%sLength:%s %d bytes\n"+
			"%sTime:%s   %s\n",
		protoColor, p.Protocol, reset,
		bold, p.SrcIP, reset, green, reset, bold, p.DstIP, reset,
		gray, reset, p.Length,
		gray, reset, timeStr,
	)
}

// FormatPlain returns the raw text-only representation of a ParsedPacket, exactly
// matching the requested schema without any ANSI terminal escape characters.
func FormatPlain(p *ParsedPacket) string {
	if p == nil {
		return ""
	}
	timeStr := p.Timestamp.Format("2006-01-02 15:04:05")
	return fmt.Sprintf(
		"[%s]\n"+
			"%s -> %s\n"+
			"Length: %d bytes\n"+
			"Time: %s\n",
		p.Protocol,
		p.SrcIP,
		p.DstIP,
		p.Length,
		timeStr,
	)
}
