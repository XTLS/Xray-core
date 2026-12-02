package geodata

// ReloadAll rebuilds both registries before applying either update.
func ReloadAll() error {
	// Always acquire the IP registry lock before the domain registry lock.
	IPReg.mu.Lock()
	defer IPReg.mu.Unlock()
	DomainReg.mu.Lock()
	defer DomainReg.mu.Unlock()

	commitIP, err := IPReg.prepareReload()
	if err != nil {
		return err
	}
	commitDomain, err := DomainReg.prepareReload()
	if err != nil {
		return err
	}
	commitIP()
	commitDomain()
	return nil
}
