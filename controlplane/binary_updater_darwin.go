//go:build darwin && !ios

package controlplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const darwinPrepareTimeout = 30 * time.Second

// prepareNewBinary clears macOS quarantine/xattrs (best-effort) and applies
// an ad-hoc Mach-O code signature via codesign (required on Apple Silicon).
func prepareNewBinary(ctx context.Context, path string) error {
	if err := os.Chmod(path, 0o755); err != nil {
		return fmt.Errorf("chmod new binary %s: %w", path, err)
	}

	prepCtx, cancel := context.WithTimeout(ctx, darwinPrepareTimeout)
	defer cancel()

	// Best-effort removal of quarantine / extended attributes (mirrors deploy-mac-bin.sh).
	xattrCmd := exec.CommandContext(prepCtx, "xattr", "-cr", path)
	_ = xattrCmd.Run()

	var stderr bytes.Buffer
	signCmd := exec.CommandContext(prepCtx, "codesign", "--force", "--sign", "-", path)
	signCmd.Stderr = &stderr
	if err := signCmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return fmt.Errorf("codesign new binary %s: %w: %s", path, err, detail)
		}
		return fmt.Errorf("codesign new binary %s: %w", path, err)
	}
	return nil
}

// swapBinaryFiles atomically replaces exePath with newPath, preserving the previous
// binary at prevPath for Dead Man's Switch rollback.
func swapBinaryFiles(exePath, newPath, prevPath string) error {
	if err := removeIfExists(prevPath); err != nil {
		return fmt.Errorf("clear stale backup %s: %w", prevPath, err)
	}
	usedRenameBackup := false
	if err := os.Link(exePath, prevPath); err != nil {
		if !errors.Is(err, syscall.EXDEV) && !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.ENOTSUP) {
			return fmt.Errorf("backup running binary %s -> %s: %w", exePath, prevPath, err)
		}
		if renErr := os.Rename(exePath, prevPath); renErr != nil {
			return fmt.Errorf("backup running binary %s -> %s: %w", exePath, prevPath, renErr)
		}
		usedRenameBackup = true
	}
	if err := os.Rename(newPath, exePath); err != nil {
		if usedRenameBackup {
			_ = os.Rename(prevPath, exePath)
		} else {
			_ = os.Remove(prevPath)
		}
		return fmt.Errorf("install new binary %s -> %s: %w", newPath, exePath, err)
	}
	if err := syncDir(filepath.Dir(exePath)); err != nil {
		return fmt.Errorf("sync binary directory %s: %w", filepath.Dir(exePath), err)
	}
	return nil
}

// restoreBinaryFile atomically swaps prevPath back to exePath during rollback.
func restoreBinaryFile(_ context.Context, exePath, prevPath string) error {
	if _, err := os.Stat(prevPath); err != nil {
		return fmt.Errorf("previous binary %s unavailable: %w", prevPath, err)
	}
	if err := os.Rename(prevPath, exePath); err != nil {
		return fmt.Errorf("restore previous binary %s -> %s: %w", prevPath, exePath, err)
	}
	if err := os.Chmod(exePath, 0o755); err != nil {
		return fmt.Errorf("chmod restored binary %s: %w", exePath, err)
	}
	if err := syncDir(filepath.Dir(exePath)); err != nil {
		return fmt.Errorf("sync binary directory %s: %w", filepath.Dir(exePath), err)
	}
	return nil
}
