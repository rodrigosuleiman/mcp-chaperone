# Security policy

## Supported versions

No version has been released yet. Once releases exist, only
the latest release receives security fixes.

## Reporting a vulnerability

Please do **not** open a public issue, discussion or pull request for a suspected vulnerability.

Report it privately through GitHub:
<https://github.com/rodrigosuleiman/mcp-chaperone/security/advisories/new>

Include, as far as you can:

- what an attacker can achieve (for example: a denied tool call reaches the server, an approval
  is bypassed or replayed, an audit record is altered without detection);
- the steps or a minimal input that reproduces it;
- the version or commit you tested.

You should get an acknowledgement within 7 days. Please allow time for a fix before disclosing
publicly; credit is given in the release notes unless you prefer otherwise.

## Before you report

Read [docs/limitations.md](docs/limitations.md) and the
[threat model](docs/threat-model.md). What is listed there as a known gap or as out of reach
of the gateway is documented behavior, not a vulnerability: an idea for closing one is
welcome as an ordinary issue. Anything that contradicts those documents is a vulnerability,
and so is a way past one of the example policies that they do not list.

## Scope

In scope: anything that lets a tool call be forwarded without the policy allowing it, bypasses
or forges a human approval, tampers with the audit trail undetected, leaks secrets handled by
the gateway, or crashes or stalls the gateway with crafted input.

Out of scope by design: a local user who edits the client configuration to remove the gateway,
and weaknesses of the MCP server placed behind it.
