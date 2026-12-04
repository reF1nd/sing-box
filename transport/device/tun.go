package device

import (
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/sagernet/sing-tun"
)

var (
	autoNameAccess            sync.Mutex
	reservedAutoInterfaceName = make(map[string]struct{})
)

func reserveAutoInterfaceNameLocked(prefix string) string {
	candidate := tun.CalculateInterfaceName(prefix)
	if candidate == "" {
		return ""
	}
	return reserveAutoInterfaceNameFromCandidateLocked(prefix, candidate)
}

func reserveAutoInterfaceNameFromCandidateLocked(prefix string, candidate string) string {
	if candidate == "" {
		return ""
	}
	basePrefix := prefix
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		if basePrefix == "" {
			basePrefix = "utun"
		}
	} else if basePrefix == "" {
		basePrefix = "tun"
	}
	index := 0
	if suffix, ok := strings.CutPrefix(candidate, basePrefix); ok {
		if parsed, err := strconv.Atoi(suffix); err == nil && parsed > index {
			index = parsed
		}
	}
	for {
		name := basePrefix + strconv.Itoa(index)
		if _, exists := reservedAutoInterfaceName[name]; !exists {
			if _, err := net.InterfaceByName(name); err != nil {
				reservedAutoInterfaceName[name] = struct{}{}
				return name
			}
		}
		index++
	}
}

func ReleaseAutoInterfaceName(name string) {
	if name == "" {
		return
	}
	autoNameAccess.Lock()
	delete(reservedAutoInterfaceName, name)
	autoNameAccess.Unlock()
}

func OpenTun(options *tun.Options, namePrefix, previousName string) (tun.Tun, error) {
	tunInterface, _, err := openTunWithReservation(options, namePrefix, previousName, false)
	return tunInterface, err
}

func openTunWithReservation(options *tun.Options, namePrefix, previousName string, keepReservation bool) (tun.Tun, string, error) {
	var reservedNewName string
	if options.Name == "" {
		autoNameAccess.Lock()
		defer autoNameAccess.Unlock()
		candidate := tun.CalculateInterfaceName(namePrefix)
		if candidate != "" {
			if previousName != "" {
				if _, err := net.InterfaceByName(previousName); err != nil {
					options.Name = previousName
					if keepReservation {
						if _, exists := reservedAutoInterfaceName[previousName]; !exists {
							reservedAutoInterfaceName[previousName] = struct{}{}
							reservedNewName = previousName
						}
					}
				}
			}
			if options.Name == "" {
				options.Name = reserveAutoInterfaceNameFromCandidateLocked(namePrefix, candidate)
				reservedNewName = options.Name
			}
		}
	}
	device, err := tun.New(*options)
	if err != nil {
		if reservedNewName != "" {
			delete(reservedAutoInterfaceName, reservedNewName)
		}
		return nil, "", err
	}
	if reservedNewName != "" && !keepReservation {
		delete(reservedAutoInterfaceName, reservedNewName)
		reservedNewName = ""
	}
	if options.Name == "" {
		options.Name, err = device.Name()
		if err != nil {
			device.Close()
			if reservedNewName != "" {
				delete(reservedAutoInterfaceName, reservedNewName)
			}
			return nil, "", err
		}
	}
	return device, reservedNewName, nil
}
