//go:build windows

package controlplane

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// prepareNewBinary ensures the staged binary is readable/executable before pre-flight.
func prepareNewBinary(_ context.Context, path string) error {
	if err := os.Chmod(path, 0o755); err != nil {
		return fmt.Errorf("chmod new binary %s: %w", path, err)
	}
	return nil
}

// swapBinaryFiles moves the running executable aside to prevPath (Windows permits
// renaming a running .exe, though not overwriting it in place) and renames newPath -> exePath.
func swapBinaryFiles(exePath, newPath, prevPath string) error {
	if err := removeIfExists(prevPath); err != nil {
		// If a previous .prev is still locked by an older process, move it aside.
		staleFallback := fmt.Sprintf("%s.stale.%d", prevPath, os.Getpid())
		if renErr := os.Rename(prevPath, staleFallback); renErr != nil {
			return fmt.Errorf("clear stale backup %s: %w", prevPath, err)
		}
	}
	if err := os.Rename(exePath, prevPath); err != nil {
		return fmt.Errorf("move running binary %s -> %s: %w", exePath, prevPath, err)
	}
	if err := os.Rename(newPath, exePath); err != nil {
		_ = os.Rename(prevPath, exePath)
		return fmt.Errorf("install new binary %s -> %s: %w", newPath, exePath, err)
	}
	_ = syncDir(filepath.Dir(exePath))
	return nil
}

// restoreBinaryFile moves the currently running failed binary aside and restores
// prevPath back to exePath during Dead Man's Switch rollback.
func restoreBinaryFile(ctx context.Context, exePath, prevPath string) error {
	if _, err := os.Stat(prevPath); err != nil {
		return fmt.Errorf("previous binary %s unavailable: %w", prevPath, err)
	}
	failedPath := exePath + ".failed"
	if err := removeIfExists(failedPath); err != nil {
		failedPath = fmt.Sprintf("%s.failed.%d", exePath, os.Getpid())
	}
	if _, err := os.Stat(exePath); err == nil {
		if err := os.Rename(exePath, failedPath); err != nil {
			return fmt.Errorf("move failed binary %s -> %s: %w", exePath, failedPath, err)
		}
	}
	if err := os.Rename(prevPath, exePath); err != nil {
		_ = os.Rename(failedPath, exePath)
		return fmt.Errorf("restore previous binary %s -> %s: %w", prevPath, exePath, err)
	}
	if err := prepareNewBinary(ctx, exePath); err != nil {
		return err
	}
	_ = syncDir(filepath.Dir(exePath))
	_ = os.Remove(failedPath)
	return nil
}
