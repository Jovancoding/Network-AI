/**
 * @name Math.random in security-critical code
 * @description Identifiers, nonces and keys in the security modules must come from
 *              crypto.randomBytes / randomUUID. Math.random is predictable.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision high
 * @id network-ai/insecure-random-in-security-code
 * @tags security
 *       external/cwe/cwe-338
 */

import javascript

predicate securityCritical(File f) {
  f.getRelativePath()
      .regexpMatch("(security\\.ts|lib/(defence|assurance|perpetual|asi)/.*|lib/(agent-channel|pq-crypto|auth-guardian|claude-hooks|server-guards|mcp-tool-consumer|locked-blackboard|agent-runtime)\\.ts)")
}

from DataFlow::CallNode call
where
  call = DataFlow::globalVarRef("Math").getAMemberCall("random") and
  securityCritical(call.getFile())
select call, "Math.random is predictable; use crypto.randomBytes or crypto.randomUUID in security code."