package interfaces

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/google/gopacket/pcap"
)

// NetworkInterface represents a customized local network interface device details
// geared for displaying useful information in a terminal-friendly manner.
type NetworkInterface struct {
	ID          int
	Name        string
	Description string
	Addresses   []string
	IsLoopback  bool
}

// ListInterfaces queries the system using Npcap/libcap to fetch all active or inactive
// network interface devices and maps them to our clean NetworkInterface struct.
func ListInterfaces() ([]NetworkInterface, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve network interfaces: %w. Make sure you have admin/root permissions and Npcap/libpcap installed", err)
	}

	var list []NetworkInterface
	id := 1

	for _, dev := range devices {
		var addrs []string
		isLoopback := false

		for _, addr := range dev.Addresses {
			if addr.IP != nil {
				addrs = append(addrs, addr.IP.String())
				if addr.IP.IsLoopback() {
					isLoopback = true
				}
			}
		}

		// Also check device flags or name for loopback indicators (common on Linux/Unix systems)
		nameLower := strings.ToLower(dev.Name)
		if strings.Contains(nameLower, "loopback") || nameLower == "lo" || nameLower == "lo0" {
			isLoopback = true
		}

		description := dev.Description
		if description == "" {
			description = "No description provided"
		}

		list = append(list, NetworkInterface{
			ID:          id,
			Name:        dev.Name,
			Description: description,
			Addresses:   addrs,
			IsLoopback:  isLoopback,
		})
		id++
	}

	return list, nil
}

// SelectInterface displays the retrieved network interfaces to the terminal
// and interacts with the user via standard input to select an interface by number.
func SelectInterface(list []NetworkInterface) (NetworkInterface, error) {
	if len(list) == 0 {
		return NetworkInterface{}, fmt.Errorf("no network interfaces were detected on this machine")
	}

	// ANSI Colors for premium look
	const (
		colorReset  = "\033[0m"
		colorCyan   = "\033[36m"
		colorYellow = "\033[33m"
		colorGreen  = "\033[32m"
		colorGray   = "\033[90m"
		colorBold   = "\033[1m"
	)

	fmt.Printf("\n%s=== Available Network Interfaces ===%s\n", colorCyan+colorBold, colorReset)
	for _, dev := range list {
		loopbackTag := ""
		if dev.IsLoopback {
			loopbackTag = fmt.Sprintf(" %s[Loopback]%s", colorYellow, colorReset)
		}

		// Render ID, Name and Loopback status
		fmt.Printf("[%s%2d%s] %s%s%s%s\n", colorGreen, dev.ID, colorReset, colorBold, dev.Name, colorReset, loopbackTag)
		// Render Description
		fmt.Printf("     %sDescription:%s %s\n", colorGray, colorReset, dev.Description)
		
		// Render IP Addresses
		if len(dev.Addresses) > 0 {
			fmt.Printf("     %sAddresses:%s   %s\n", colorGray, colorReset, strings.Join(dev.Addresses, ", "))
		} else {
			fmt.Printf("     %sAddresses:%s   None\n", colorGray, colorReset)
		}
		fmt.Println()
	}

	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Printf("%sSelect interface number [1-%d]:%s ", colorCyan+colorBold, len(list), colorReset)
		input, err := reader.ReadString('\n')
		if err != nil {
			return NetworkInterface{}, fmt.Errorf("failed to read user input: %w", err)
		}

		input = strings.TrimSpace(input)
		if input == "" {
			continue
		}

		choice, err := strconv.Atoi(input)
		if err != nil || choice < 1 || choice > len(list) {
			fmt.Printf("%s[!] Invalid selection. Please enter a number between 1 and %d.%s\n", "\033[31m", len(list), colorReset)
			continue
		}

		// Return selected interface (0-indexed adjustment)
		return list[choice-1], nil
	}
}
