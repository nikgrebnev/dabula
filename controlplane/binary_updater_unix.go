//go:build (unix && !darwin) || ios

package controlplane

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// prepareNewBinary ensures the staged binary has executable permissions (0755).
func prepareNewBinary(_ context.Context, path string) error {
	if err := os.Chmod(path, 0o755); err != nil {
		return fmt.Errorf("chmod new binary %s: %w", path, err)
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
func restoreBinaryFile(ctx context.Context, exePath, prevPath string) error {
	if _, err := os.Stat(prevPath); err != nil {
		return fmt.Errorf("previous binary %s unavailable: %w", prevPath, err)
	}
	if err := os.Rename(prevPath, exePath); err != nil {
		return fmt.Errorf("restore previous binary %s -> %s: %w", prevPath, exePath, err)
	}
	if err := prepareNewBinary(ctx, exePath); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(exePath)); err != nil {
		return fmt.Errorf("sync binary directory %s: %w", filepath.Dir(exePath), err)
	}
	return nil
}
