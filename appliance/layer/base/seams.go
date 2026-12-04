// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

// ProductConsolePort is the port of the product's console and API listener
// (cmd/olivares/binddefaults.go).
const ProductConsolePort = "8443/tcp"

// ProductPorts are the listeners the product declares (cmd/olivares/binddefaults.go): the
// console and API on 8443 and gRPC on 8444. The firewalld service olivares, which the product package ships
// (packaging/firewalld/olivares.xml), opens these.
var ProductPorts = []string{ProductConsolePort, "8444/tcp"}
