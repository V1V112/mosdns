package utils

import (
	"errors"

	"github.com/cilium/ebpf"
)

// ClearEBPFFastDNSCache removes the entries while preserving the map used by XDP and TC.
func ClearEBPFFastDNSCache(m *ebpf.Map) error {
	var key uint32
	err := m.NextKey(nil, &key)
	for err == nil {
		var next uint32
		// Fetch the next key before deleting this one. Starting from a deleted
		// key would restart the kernel's scan at the beginning of the map.
		err = m.NextKey(&key, &next)
		if deleteErr := m.Delete(&key); deleteErr != nil && !errors.Is(deleteErr, ebpf.ErrKeyNotExist) {
			return deleteErr
		}
		key = next
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}
