# policy

Rules the Policy Checker (`agt-white-policy`) applies to a proposal before the
console will let you approve it. Read-only config in git; `core-mcp` style function
`Test-PolicyCompliance` reads `policy.yaml` and the proposal, and returns pass/fail
with the rule that failed. Changing policy is a reviewed git change, never a runtime
edit.
