// Copyright 2024 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build !unix || (!cgo && !android && !ios)

package smart

import (
	"context"
	"net"
)

// lookupCNAME uses Go's resolver, on non-unix systems and in unix builds
// without cgo. Android and iOS are left out: Go's resolver doesn't work there
// (see cname_unix.go), so a build of either without cgo must fail.
func lookupCNAME(ctx context.Context, domain string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, domain)
}
