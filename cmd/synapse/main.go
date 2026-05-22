package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/google/gopacket"

	"synapse/internal/capture"
	"synapse/internal/interfaces"
	"synapse/internal/packets"
)

const (
	colorReset  = "\033[0m"
	colorCyan   = "\033[36m"
	colorYellow = "\033[33m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorBold   = "\033[1m"
	colorDim    = "\033[2m"
)

func main() {
	// 1. Parse command-line flags
	plainMode := flag.Bool("plain", false, "Disable colorized terminal output (ANSI escape sequences)")
	flag.BoolVar(plainMode, "p", false, "Disable colorized terminal output (shorthand)")
	flag.Parse()

	// 2. Display premium ASCII art banner
	printBanner(*plainMode)

	// 3. Set up signal handling using context for graceful shutdown.
	// This captures Ctrl+C (os.Interrupt) or SIGTERM and automatically cancels the context.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 4. Retrieve network interfaces
	fmt.Printf("%s[*] Detecting network interfaces...%s\n", colorCyan, colorReset)
	list, err := interfaces.ListInterfaces()
	if err != nil {
		printPrivilegeWarning(err)
		os.Exit(1)
	}

	// 5. Allow user to select interface
	selected, err := interfaces.SelectInterface(list)
	if err != nil {
		log.Fatalf("%s[!] Interface selection failed: %v%s", colorRed, err, colorReset)
	}

	// Double check if context was cancelled during selection
	if ctx.Err() != nil {
		fmt.Printf("\n%s[*] Capture aborted before starting.%s\n", colorYellow, colorReset)
		return
	}

	// 6. Print sniffer start parameters
	if !*plainMode {
		fmt.Printf("%s[+] Sniffing Interface:%s %s%s%s\n", colorGreen, colorReset, colorBold, selected.Name, colorReset)
		fmt.Printf("%s[+] Mode:%s              %sPromiscuous%s\n", colorGreen, colorReset, colorYellow, colorReset)
		fmt.Printf("%s[+] Protocol Filters:%s  %sTCP, UDP, ICMP%s\n", colorGreen, colorReset, colorCyan, colorReset)
	} else {
		fmt.Printf("[+] Sniffing Interface: %s\n", selected.Name)
		fmt.Printf("[+] Mode:              Promiscuous\n")
		fmt.Printf("[+] Protocol Filters:  TCP, UDP, ICMP\n")
	}
	fmt.Println()

	// 7. Define packet callback handler.
	// Translates raw packets to ParsedPackets, formats them, and writes them to stdout.
	packetHandler := func(packet gopacket.Packet) {
		parsed, err := packets.Parse(packet)
		if err != nil {
			// Malformed or decoding error (ignored to remain robust)
			return
		}
		if parsed == nil {
			// Non-IP packet (silently ignored as per requirements)
			return
		}

		var formatted string
		if *plainMode {
			formatted = packets.FormatPlain(parsed)
		} else {
			formatted = packets.FormatColorized(parsed)
		}

		fmt.Print(formatted)
	}

	// 8. Start packet capture in the foreground.
	// It runs blockingly and respects ctx cancellation.
	opts := capture.DefaultOptions()
	err = capture.Start(ctx, selected.Name, opts, packetHandler)
	if err != nil {
		printPrivilegeWarning(err)
		os.Exit(1)
	}

	// 9. Shutdown message
	fmt.Println()
	if !*plainMode {
		fmt.Printf("%s[*] Sniffer stopped cleanly. Resources released. Goodbye!%s\n", colorYellow+colorBold, colorReset)
	} else {
		fmt.Println("[*] Sniffer stopped cleanly. Resources released. Goodbye!")
	}
}

// printBanner outputs a sleek retro-futuristic ASCII banner to the terminal.
func printBanner(plain bool) {
	banner := `
     _____                               
    / ___/__  ______  ____ _____  _______
    \__ \/ / / / __ \/ __ '/ __ \/ ___/ _ \
   ___/ / /_/ / / / / /_/ / /_/ (__  )  __/
  /____/\__, /_/ /_/\__,_/ .___/____/\___/ 
       /____/           /_/                `

	if !plain {
		fmt.Printf("%s%s%s\n", colorCyan, banner, colorReset)
		fmt.Printf("   %s>> %sSynapse Packet Sniffer %s| %sPhase 1 CLI %s<<%s\n\n", colorCyan, colorBold, colorReset, colorGreen, colorDim, colorReset)
	} else {
		fmt.Println(banner)
		fmt.Println("   >> Synapse Packet Sniffer | Phase 1 CLI <<\n")
	}
}

// printPrivilegeWarning provides helpful platform-specific hints when capture permissions are lacking.
func printPrivilegeWarning(err error) {
	fmt.Printf("\n%s[!] FATAL ERROR: %v%s\n\n", colorRed+colorBold, err, colorReset)
	fmt.Printf("%s====================== TROUBLESHOOTING PERMISSIONS ======================%s\n", colorYellow, colorReset)
	fmt.Println("Packet capture drivers require low-level raw network socket interfaces.")
	fmt.Println()
	fmt.Println("Windows Users (Npcap):")
	fmt.Println("  1. Ensure Npcap is installed from: https://npcap.com/")
	fmt.Println("  2. Verify you checked 'Install Npcap in WinPcap API-compatible Mode'.")
	fmt.Println("  3. Run your Command Prompt or PowerShell terminal as 'Administrator'.")
	fmt.Println()
	fmt.Println("Linux Users (libpcap):")
	fmt.Println("  1. Run the binary using sudo: 'sudo ./synapse'")
	fmt.Println("  2. Alternatively, grant capture capabilities directly to the binary:")
	fmt.Println("     'sudo setcap cap_net_raw,cap_net_admin=eip ./synapse'")
	fmt.Printf("%s=========================================================================%s\n\n", colorYellow, colorReset)
}
