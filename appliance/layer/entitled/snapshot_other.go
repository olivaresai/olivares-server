// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

//go:build !linux

package entitled

import (
	"errors"
	"os"
)

func lockDirectory(*os.File) error { return nil }
func filesystemCapacity(string) (uint64, uint64, error) {
	return 0, 0, errors.New("consumer_unavailable")
}

func chownToDirOwner(*os.File, string) error { return nil }
