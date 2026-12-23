// Package listen registers the TCP listener (tcp.ListenTCP) for inbounds. It is a package of its own so that a
// program that only dials over TCP, as the Rantau VPN engine does, links neither the listener nor the server
// sides of REALITY and TLS that it brings in. main/distro/all imports it, so Xray itself listens as before.
package listen

import (
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tcp"
)

func init() {
	common.Must(internet.RegisterTransportListener("tcp", tcp.ListenTCP))
}
