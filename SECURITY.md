# Security policy

## Supported versions

The project is in early development and has no released version yet. Once releases exist, only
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

## Scope

In scope: anything that lets a tool call be forwarded without the policy allowing it, bypasses
or forges a human approval, tampers with the audit trail undetected, leaks secrets handled by
the gateway, or crashes or stalls the gateway with crafted input.

Out of scope by design: a local user who edits the client configuration to remove the gateway,
and weaknesses of the MCP server placed behind it.
