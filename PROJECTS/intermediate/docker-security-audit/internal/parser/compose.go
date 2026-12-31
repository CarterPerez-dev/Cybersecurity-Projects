/*
©AngelaMos | 2026
compose.go

Published ports of a compose service

Compose accepts a port as a string ("127.0.0.1:8080:80/tcp") or as a
mapping with target, published, host_ip, and protocol. ParsePorts turns
both into the same PortMapping, with the line it was written on.

Docker opens a port on every interface of the host if the mapping names no
address. In "${PORT}:80" nobody can tell, because PORT can be
127.0.0.1:8080. The long form has a key of its own for the address, so a
variable in published says nothing about it.

Key exports:
  ParsePorts - reads a ports list in short and long syntax
  PortMapping - one entry, with ranges kept as written
  PortMapping.IsOnEveryInterface - whether other machines can reach it

Connects to:
  composetree.go - resolves the nodes ParsePorts reads
  analyzer/compose.go - checks published ports
*/

package parser

import (
	"net"
	"strings"

	"gopkg.in/yaml.v3"
)

const defaultProtocol = "tcp"

type PortMapping struct {
	HostIP           string
	HostPort         string
	ContainerPort    string
	Protocol         string
	Line             int
	IsAddressUnknown bool
}

func (p PortMapping) HostAddress() string {
	switch {
	case p.HostIP == "":
		return p.HostPort
	case p.HostPort == "":
		return p.HostIP
	default:
		return net.JoinHostPort(p.HostIP, p.HostPort)
	}
}

func (p PortMapping) Published() string {
	return p.withProtocol(p.HostAddress())
}

func (p PortMapping) String() string {
	mapping := p.ContainerPort
	switch {
	case p.HostIP != "":
		mapping = net.JoinHostPort(p.HostIP, p.HostPort) + ":" + mapping
	case p.HostPort != "":
		mapping = p.HostPort + ":" + mapping
	}
	return p.withProtocol(mapping)
}

func (p PortMapping) IsOnEveryInterface() bool {
	if p.HostIP == "" {
		return p.ContainerPort != "" && !p.IsAddressUnknown
	}
	return net.ParseIP(p.HostIP).IsUnspecified()
}

func (p PortMapping) withProtocol(port string) string {
	if p.Protocol == defaultProtocol {
		return port
	}
	return port + "/" + p.Protocol
}

func ParsePorts(node *yaml.Node) []PortMapping {
	var ports []PortMapping

	if node == nil || node.Kind != yaml.SequenceNode {
		return ports
	}

	for _, item := range node.Content {
		pm := PortMapping{Line: item.Line}

		switch item.Kind {
		case yaml.ScalarNode:
			pm = parsePortString(item.Value, item.Line)
		case yaml.MappingNode:
			pm = parsePortMapping(item)
		}

		ports = append(ports, pm)
	}

	return ports
}

func parsePortString(s string, line int) PortMapping {
	pm := PortMapping{Line: line, Protocol: defaultProtocol}

	if idx := strings.LastIndex(s, "/"); idx != -1 {
		pm.Protocol = s[idx+1:]
		s = s[:idx]
	}

	parts := strings.Split(s, ":")
	last := len(parts) - 1

	pm.ContainerPort = parts[last]
	if last >= 1 {
		pm.HostPort = parts[last-1]
	}
	if last >= 2 {
		pm.HostIP = strings.Trim(strings.Join(parts[:last-1], ":"), "[]")
	}
	pm.IsAddressUnknown = pm.HostIP == "" &&
		unknownVariable.MatchString(parts[0])

	return pm
}

func parsePortMapping(node *yaml.Node) PortMapping {
	pm := PortMapping{Line: node.Line, Protocol: defaultProtocol}

	for i := 0; i < len(node.Content); i += 2 {
		if i+1 >= len(node.Content) {
			break
		}
		key := node.Content[i].Value
		value := node.Content[i+1].Value

		switch key {
		case "target":
			pm.ContainerPort = value
		case "published":
			pm.HostPort = value
		case "host_ip":
			pm.HostIP = value
		case "protocol":
			pm.Protocol = value
		}
	}

	return pm
}
