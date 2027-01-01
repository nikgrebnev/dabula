package main

import (
	"fmt"
	"log"
	"os"

	"github.com/kardianos/service"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/localapi"
	"github.com/slackhq/nebula/logging"
)

var serviceLogger service.Logger

type program struct {
	configPath *string
	build      string
	control    *nebula.Control
	local      *localapi.Endpoints
}

func (p *program) Start(s service.Service) error {
	// Start should not block.
	_ = serviceLogger.Info("Nebula service starting.")

	l := newPlatformLogger()

	if recovered, rErr := recoverPendingRollbackIfBootFails(l, *p.configPath, p.build); rErr != nil {
		l.Warn("Pre-boot pending rollback recovery check failed", "error", rErr)
	} else if recovered {
		l.Warn("Restored last_known_good config from pending rollback before startup", "config", *p.configPath)
	}

	c := config.NewC(l)
	err := c.Load(*p.configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %s", err)
	}

	if err := logging.ApplyConfig(l, c); err != nil {
		return fmt.Errorf("failed to apply logging config: %s", err)
	}
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		if err := logging.ApplyConfig(l, c); err != nil {
			l.Error("Failed to reconfigure logger on reload", "error", err)
			r.Failed()
		}
	})

	p.control, err = nebula.Main(c, false, p.build, l, nil)
	if err != nil {
		return err
	}

	if err := p.control.Start(); err != nil {
		return err
	}

	p.local = localapi.Wire(p.control.Context(), l, c, p.control.Commands(), p.control.InfoHandler())
	notifyReady(l)

	go func() {
		if err := p.control.Wait(); err != nil {
			_ = serviceLogger.Error(fmt.Sprintf("Nebula stopped due to fatal error: %v", err))
			p.local.Stop()
			os.Exit(2)
		}
	}()

	return nil
}

func (p *program) Stop(s service.Service) error {
	_ = serviceLogger.Info("Nebula service stopping.")

	if p.local != nil {
		p.local.Stop()
	}

	if p.control == nil {
		return nil
	}

	p.control.Stop()
	_ = p.control.Wait()
	return nil
}

func doService(configPath *string, build string, serviceFlag *string) error {
	if *configPath == "" {
		p, err := config.DefaultPath()
		if err != nil {
			return err
		}
		*configPath = p
	}

	svcConfig := &service.Config{
		Name:        "Nebula",
		DisplayName: "Nebula Network Service",
		Description: "Nebula network connectivity daemon for encrypted communications",
		Arguments:   []string{"-service", "run", "-config", *configPath},
	}

	prg := &program{
		configPath: configPath,
		build:      build,
	}

	s, err := service.New(prg, svcConfig)
	if err != nil {
		return err
	}

	errs := make(chan error, 5)
	serviceLogger, err = s.Logger(errs)
	if err != nil {
		return err
	}

	go func() {
		for err := range errs {
			if err != nil {
				log.Print(err)
			}
		}
	}()

	switch *serviceFlag {
	case "run":
		if err := s.Run(); err != nil {
			_ = serviceLogger.Error(err)
			return err
		}
	default:
		if err := service.Control(s, *serviceFlag); err != nil {
			log.Printf("Valid actions: %q\n", service.ControlAction)
			return err
		}
	}

	return nil
}
